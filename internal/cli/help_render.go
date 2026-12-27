package cli

import (
	"cmp"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"golang.org/x/term"

	"fileparcel/internal/buildinfo"
)

// How the help looks (DESIGN §12.2): commands in the order of importance,
// colours and wrapped flag texts on a terminal, plain unwrapped text
// everywhere else, and the short front page of "fileparcel" alone.

// Limits of the text width on a terminal.
const (
	minTextWidth = 60
	maxTextWidth = 110
)

// textWidth is the width to wrap texts at; 0 (do not wrap) when stdout is no
// terminal, so that scripts and grep see whole lines.
var textWidth = func() int {
	fd := int(os.Stdout.Fd())
	if !term.IsTerminal(fd) {
		return 0
	}
	w, _, err := term.GetSize(fd)
	if err != nil || w <= 0 {
		return 80
	}
	return min(max(w, minTextWidth), maxTextWidth)
}

// wrapText breaks s into lines of at most width characters at spaces (a
// longer word gets its own line); one line when width is 0.
func wrapText(s string, width int) []string {
	if width <= 0 {
		return []string{s}
	}
	var out []string
	line, n := "", 0
	for _, word := range strings.Fields(s) {
		l := utf8.RuneCountInString(word)
		if n > 0 && n+1+l > width {
			out = append(out, line)
			line, n = "", 0
		}
		if n > 0 {
			line, n = line+" ", n+1
		}
		line, n = line+word, n+l
	}
	return append(out, line)
}

// helpName pads a command name to width and colours it (in this order: the
// invisible codes must not count).
func helpName(name string, width int) string {
	return Cyan(name) + strings.Repeat(" ", max(0, width-utf8.RuneCountInString(name)))
}

// orderedCommands returns the commands c's help lists, the most useful first
// (rootSections, subGroups, commandOrder), the others after them by name.
func orderedCommands(c *cobra.Command) []*cobra.Command {
	var order []string
	key := commandKey(c)
	sections := subGroups[key]
	if !c.HasParent() {
		sections = rootSections
	}
	for _, s := range sections {
		order = append(order, s.Commands...)
	}
	order = append(order, commandOrder[key]...)
	rank := func(x *cobra.Command) int {
		if i := slices.Index(order, x.Name()); i >= 0 {
			return i
		}
		return len(order)
	}
	var out []*cobra.Command
	for _, s := range c.Commands() {
		if s.IsAvailableCommand() || s.Name() == "help" {
			out = append(out, s)
		}
	}
	slices.SortStableFunc(out, func(a, b *cobra.Command) int {
		return cmp.Or(cmp.Compare(rank(a), rank(b)), strings.Compare(a.Name(), b.Name()))
	})
	return out
}

// commandRows lists the commands of c in one group ("": the ones without),
// each on a new line.
func commandRows(c *cobra.Command, group string) string {
	var b strings.Builder
	for _, s := range orderedCommands(c) {
		if s.GroupID == group {
			b.WriteString("\n  " + helpName(s.Name(), s.NamePadding()) + " " + s.Short)
		}
	}
	return b.String()
}

// flagStart matches the flag at the start of a line of pflag's usage text.
var flagStart = regexp.MustCompile(`(?m)^( +)((?:-\w, )?--[\w-]+)`)

// flagRows is pflag's flag list, wrapped and coloured on a terminal.
func flagRows(fs *pflag.FlagSet) string {
	s := strings.TrimRight(fs.FlagUsagesWrapped(textWidth()), " \n")
	if !colorOn() {
		return s
	}
	return flagStart.ReplaceAllStringFunc(s, func(m string) string {
		name := strings.TrimLeft(m, " ")
		return m[:len(m)-len(name)] + Cyan(name)
	})
}

// frontPageExamples are the examples of the front page.
var frontPageExamples = [][2]string{
	{`fileparcel open --qr`, "Open it on a phone: show QR codes"},
	{`fileparcel files put ./photos "/My files"`, "Upload a folder"},
	{`fileparcel share create "/My files/a.pdf"`, "Share a file with a link"},
	{`fileparcel invite create --qr`, "Let someone create their own account"},
	{`fileparcel backup create --wait`, "Back up everything now"},
}

// renderFrontPage prints what "fileparcel" alone shows: the everyday commands
// with their explanation, the names of the others and a few examples, short
// enough for one screen. "fileparcel --help" explains everything.
func renderFrontPage(w io.Writer, root *cobra.Command) error {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s · self-hosted, encrypted file sharing\n", Bold("FileParcel"), buildinfo.Get().Version)
	cmds := orderedCommands(root)
	var more [][2]string
	width := 0
	for _, s := range rootSections {
		var shown, named []string
		for _, c := range cmds {
			switch {
			case c.GroupID != s.ID || c.Name() == "help":
			case slices.Contains(frontPage, c.Name()):
				shown = append(shown, "  "+helpName(c.Name(), 11)+" "+c.Short)
			default:
				named = append(named, Cyan(c.Name()))
			}
		}
		title := strings.TrimSuffix(s.Title, ":")
		if len(shown) > 0 {
			fmt.Fprintf(&b, "\n%s\n%s\n", Bold(title), strings.Join(shown, "\n"))
		}
		if len(named) > 0 {
			more = append(more, [2]string{title, strings.Join(named, ", ")})
			width = max(width, utf8.RuneCountInString(title))
		}
	}
	fmt.Fprintf(&b, "\n%s\n", Bold("More commands"))
	for _, m := range more {
		fmt.Fprintf(&b, "  %-*s  %s\n", width, m[0], m[1])
	}
	fmt.Fprintf(&b, "\n%s\n", Bold("Examples"))
	for _, e := range frontPageExamples {
		fmt.Fprintf(&b, "  %-41s  %s\n", e[0], Dim(e[1]))
	}
	fmt.Fprintf(&b, "\n%s   what a command does, with examples\n", Cyan("fileparcel <command> --help"))
	fmt.Fprintf(&b, "%s             all commands explained, global flags and help topics\n", Cyan("fileparcel --help"))
	_, err := io.WriteString(w, b.String())
	return err
}
