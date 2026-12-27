package cli

import (
	"bytes"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

// "fileparcel" alone explains the everyday commands, names every other one
// and fits on a screen.
func TestFrontPage(t *testing.T) {
	res := runArgs(t, "")
	if res.code != 0 || res.stderr != "" {
		t.Fatalf("%+v", res)
	}
	out := res.stdout
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	if len(lines) > 50 {
		t.Errorf("%d lines: too long for one screen", len(lines))
	}
	for _, l := range lines {
		if utf8.RuneCountInString(l) > 100 {
			t.Errorf("long line: %q", l)
		}
	}
	if strings.Contains(out, "--passphrase-stdin") {
		t.Error("the front page lists the global flags")
	}
	root := NewRootCmd()
	for _, name := range frontPage {
		c := findCommand(root, name)
		if c == nil || !strings.Contains(out, "\n  "+helpName(name, 11)+" "+c.Short+"\n") {
			t.Errorf("%s is not explained", name)
		}
	}
	words := strings.FieldsFunc(out, func(r rune) bool { return r == ' ' || r == ',' || r == '\n' })
	for _, c := range root.Commands() {
		if c.IsAvailableCommand() && c.Name() != "help" && !slices.Contains(words, c.Name()) {
			t.Errorf("%s is not on the front page", c.Name())
		}
	}
	for _, e := range frontPageExamples {
		if c, _, err := root.Find(shellWords(t, strings.TrimPrefix(e[0], "fileparcel "))); err != nil || c == root {
			t.Errorf("example %q does not run a command (%v)", e[0], err)
		}
	}
	if full := runArgs(t, "", "--help"); full.stdout == out || !strings.Contains(full.stdout, "Help topics:") {
		t.Error("--help must explain everything")
	}
}

// The orders of the help name commands that exist, and name all of them:
// a new command must get its place.
func TestCommandOrder(t *testing.T) {
	root := NewRootCmd()
	for path, names := range commandOrder {
		parent := findCommand(root, path)
		if parent == nil {
			t.Errorf("order of %q: no such command", path)
			continue
		}
		if subGroups[path] != nil {
			t.Errorf("%q has sections: they give the order", path)
		}
		for _, n := range names {
			if c := childCommand(parent, n); c == nil || !c.IsAvailableCommand() {
				t.Errorf("order of %q: no command %q", path, n)
			}
		}
		for _, c := range parent.Commands() {
			if c.IsAvailableCommand() && !slices.Contains(names, c.Name()) {
				t.Errorf("order of %q lacks %q", path, c.Name())
			}
		}
	}
	index := func(out, name string) int { return strings.Index(out, "\n  "+name+" ") }
	for _, c := range []struct{ path, first, second string }{
		{"", "status", "doctor"}, {"", "user", "access"}, {"share", "create", "delete"}, {"files", "put", "ls"},
		{"service", "status", "disable-boot"},
	} {
		out := runArgs(t, "", append(strings.Fields(c.path), "--help")...).stdout
		if a, b := index(out, c.first), index(out, c.second); a < 0 || b < 0 || a > b {
			t.Errorf("%q --help: %s must come before %s", c.path, c.first, c.second)
		}
	}
}

func TestHelpColours(t *testing.T) {
	old := colorOn
	defer func() { colorOn = old }()
	plain := runArgs(t, "", "share", "create", "--help").stdout
	if strings.Contains(plain, "\x1b") {
		t.Fatal("colours without a terminal")
	}
	colorOn = func() bool { return true }
	coloured := runArgs(t, "", "share", "create", "--help").stdout
	if !strings.Contains(coloured, "\x1b[1mUsage:\x1b[0m") || !strings.Contains(coloured, "\x1b[36m--expires\x1b[0m") {
		t.Errorf("no colours:\n%q", coloured)
	}
	// Only the colours differ: the columns stay aligned.
	if got := strings.NewReplacer("\x1b[0m", "", "\x1b[1m", "", "\x1b[36m", "").Replace(coloured); got != plain {
		t.Errorf("the text differs with colours:\n%s\n---\n%s", got, plain)
	}
}

func TestWrapText(t *testing.T) {
	for _, c := range []struct {
		in    string
		width int
		want  string
	}{
		{"one two three", 0, "one two three"},
		{"one two three", 7, "one two|three"},
		{"a https://very.long.example/ b", 6, "a|https://very.long.example/|b"},
		{"äöü äöü", 7, "äöü äöü"},
		{"", 10, ""},
	} {
		if got := strings.Join(wrapText(c.in, c.width), "|"); got != c.want {
			t.Errorf("wrapText(%q, %d) = %q, want %q", c.in, c.width, got, c.want)
		}
	}
}

// On a terminal long messages and hints wrap below their own column.
func TestRenderDoctorWraps(t *testing.T) {
	NewRootCmd()
	old := textWidth
	defer func() { textWidth = old }()
	textWidth = func() int { return 60 }
	rep := &lcDoctorReport{Warnings: 1, Checks: []lcCheck{
		{Name: "Disk space", Status: lcOK, Message: "fine"},
		{Name: "Funnel", Status: lcWarn, Message: strings.Repeat("word ", 20), Hint: strings.Repeat("hint ", 20)}}}
	var b bytes.Buffer
	if err := lcRenderDoctor(&b, rep); err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(b.String(), "\n") {
		if utf8.RuneCountInString(l) > 60 {
			t.Errorf("not wrapped: %q", l)
		}
	}
	if !strings.Contains(b.String(), "\n! Funnel      word word") || !strings.Contains(b.String(), "\n              word") ||
		!strings.Contains(b.String(), "\n      hint") {
		t.Errorf("not aligned:\n%s", b.String())
	}
}

func TestKVGap(t *testing.T) {
	kv := NewKV()
	kv.Gap()
	kv.Add("A", "1")
	kv.Gap()
	kv.Gap()
	kv.Add("Long", "2")
	kv.Gap()
	var b strings.Builder
	if err := kv.Render(&b); err != nil {
		t.Fatal(err)
	}
	if want := "A:    1\n\nLong: 2\n"; b.String() != want {
		t.Errorf("got %q, want %q", b.String(), want)
	}
}

// Global flags are listed in the order of use with a speaking placeholder.
func TestGlobalFlagOrder(t *testing.T) {
	out := runArgs(t, "", "--help").stdout
	last := -1
	for _, want := range []string{"--json ", "--yes ", "--as USER", "--home DIR", "--server URL", "--token TOKEN", "--passphrase-stdin "} {
		i := strings.LastIndex(out, want)
		if i <= last {
			t.Errorf("%q missing or out of order", want)
		}
		last = i
	}
}
