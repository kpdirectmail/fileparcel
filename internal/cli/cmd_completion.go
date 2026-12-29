package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"fileparcel/internal/cli/clikit"
)

func init() {
	Register(newCompletionCmd)
	Register(newDocsCmd)
}

func newCompletionCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "completion <bash|zsh|fish|powershell>",
		Short: "Set up tab completion for your shell",
		Long: `Print a completion script for your shell to standard output. Tab then
completes commands, flags and the values of flags with fixed choices, and
while the server runs (admin socket or --server) also names and ids from it:
users, groups, roles, permissions, setting keys, links, backups, jobs and
remote paths. It never opens a stopped installation and never completes a
secret.

Bash (needs the bash-completion package):
  mkdir -p ~/.local/share/bash-completion/completions
  fileparcel completion bash > ~/.local/share/bash-completion/completions/fileparcel
  # system-wide: fileparcel completion bash | sudo tee /etc/bash_completion.d/fileparcel

Zsh (a folder of your own for completion functions):
  mkdir -p ~/.zfunc
  fileparcel completion zsh > ~/.zfunc/_fileparcel
  # and in ~/.zshrc, before "autoload -U compinit; compinit":
  #   fpath=(~/.zfunc $fpath)

Fish:
  mkdir -p ~/.config/fish/completions
  fileparcel completion fish > ~/.config/fish/completions/fileparcel.fish

PowerShell:
  fileparcel completion powershell | Out-String | Invoke-Expression
  # permanently: add the line above to your $PROFILE

Start a new shell afterwards.`,
		Example: `  mkdir -p ~/.local/share/bash-completion/completions && fileparcel completion bash > ~/.local/share/bash-completion/completions/fileparcel
  mkdir -p ~/.zfunc && fileparcel completion zsh > ~/.zfunc/_fileparcel
  mkdir -p ~/.config/fish/completions && fileparcel completion fish > ~/.config/fish/completions/fileparcel.fish`,
		Args:                  cobra.ExactArgs(1),
		ValidArgs:             []string{"bash", "zsh", "fish", "powershell"},
		DisableFlagsInUseLine: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			root, w := cmd.Root(), cmd.OutOrStdout()
			switch args[0] {
			case "bash":
				script, err := bashCompletion(root)
				if err != nil {
					return err
				}
				_, err = io.WriteString(w, script)
				return err
			case "zsh":
				return root.GenZshCompletion(w)
			case "fish":
				script, err := fishCompletion(root)
				if err != nil {
					return err
				}
				_, err = io.WriteString(w, script)
				return err
			case "powershell", "pwsh":
				return root.GenPowerShellCompletionWithDesc(w)
			}
			return UsageError("unsupported shell %q (bash, zsh, fish or powershell)", args[0])
		},
	}
	return cmd
}

// completionQuotedEnv tells "__complete" that the script which asks quotes
// everything it inserts (bashCompletion); scripts made by a version before
// v6 do not set it (withoutShellSyntax).
const (
	completionQuotedEnv = "FILEPARCEL_COMPLETION"
	completionQuoted    = "quoted"
)

// bashCompletion returns cobra's bash script, changed in one point. bash
// puts what several candidates have in common into the command line, and
// cobra's script escapes only a single candidate. The files
// "$(command)1" and "$(command)2", which any guest or visitor of a file
// request can upload, would put $(command) into the line of whoever
// completes a path there, and the next Tab would run it (the script
// evaluates the line); a plain space ("/My files/") broke the line. The
// common part is found without regard to case and to "-" or "_", as readline
// may do (completion-ignore-case, completion-map-case).
func bashCompletion(root *cobra.Command) (string, error) {
	var b strings.Builder
	if err := root.GenBashCompletionV2(&b, true); err != nil {
		return "", err
	}
	s := b.String()
	name := root.Name()
	for _, r := range [][2]string{
		{"requestComp=\"${words[0]} ", "requestComp=\"" + completionQuotedEnv + "=" + completionQuoted + " ${words[0]} "},
		{"        __" + name + "_handle_standard_completion_case\n", "        __" + name + "_handle_standard_completion_case\n" +
			"        __" + name + "_quote_common_part\n"},
		{"__" + name + "_handle_special_char()\n", strings.ReplaceAll(bashQuoteCommonPart, "NAME", name) +
			"__" + name + "_handle_special_char()\n"},
	} {
		if strings.Count(s, r[0]) != 1 {
			return "", fmt.Errorf("unexpected bash completion script: %q not found", strings.TrimSpace(r[0]))
		}
		s = strings.Replace(s, r[0], r[1], 1)
	}
	return s, nil
}

// fishCompletion returns cobra's fish script, changed in one point: it asks
// for the arguments before the cursor without their quoting, and then
// evaluates them. A file "$(command).txt" that was completed (and quoted) as
// the first argument would run at the Tab of the second one.
func fishCompletion(root *cobra.Command) (string, error) {
	var b strings.Builder
	if err := root.GenFishCompletion(&b, true); err != nil {
		return "", err
	}
	const args = "    set -l args (commandline -opc)\n"
	if strings.Count(b.String(), args) != 1 {
		return "", errors.New("unexpected fish completion script")
	}
	return strings.Replace(b.String(), args, fishQuotedArgs, 1), nil
}

const fishQuotedArgs = `    # as they were typed: they are evaluated below
    set -l args (commandline --tokens-raw -pc 2>/dev/null)
    or begin
        # fish before 4.0 only gives them without their quoting: quote them again
        set args (commandline -opc)
        if set -q args[2]
            set args $args[1] (string escape -n -- $args[2..-1] | string replace -r '^\\\\~' '~')
        end
    end
`

const bashQuoteCommonPart = `# Bash inserts what several candidates have in common as it is: escape it.
__NAME_quote_common_part()
{
    ((${#COMPREPLY[*]} > 1)) || return 0
    local i comp quoted nocase=0
    local common=${COMPREPLY[0]//_/-}
    shopt -q nocasematch && nocase=1
    shopt -s nocasematch
    for comp in "${COMPREPLY[@]//_/-}"; do
        while [[ $comp != "$common"* ]]; do
            common=${common%?}
        done
    done
    ((nocase)) || shopt -u nocasematch
    [[ -n $common ]] || return 0
    for i in "${!COMPREPLY[@]}"; do
        comp=${COMPREPLY[i]}
        printf -v quoted "%q" "${comp:0:${#common}}"
        COMPREPLY[i]=$quoted${comp:${#common}}
    done
}

`

func newDocsCmd() *cobra.Command {
	var markdown bool
	var out, title string
	cmd := &cobra.Command{
		Use:    "docs --markdown [-o FILE]",
		Short:  "Generate the command reference",
		Hidden: true,
		Long: `Generate a Markdown reference of every command (usage, description, flags and
examples) from the command tree. The output is deterministic and is embedded in
docs/COMMANDS.md (scripts/gen-cli-docs.sh).`,
		Example: `  fileparcel docs --markdown -o docs/cli-reference.md`,
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if !markdown {
				return UsageError("choose an output format: --markdown")
			}
			w := cmd.OutOrStdout()
			var f *os.File
			if out != "" && out != "-" {
				var err error
				if f, err = os.Create(out); err != nil {
					return err
				}
				w = f
			}
			err := clikit.WriteMarkdown(w, cmd.Root(), clikit.MarkdownOptions{
				Title: title,
				Intro: "Every `fileparcel` command, generated from the program itself. " +
					"Run `fileparcel <command> --help` for the same information in the terminal.",
			})
			if f != nil {
				err = errors.Join(err, f.Close())
			}
			return err
		},
	}
	cmd.Flags().BoolVar(&markdown, "markdown", false, "write Markdown")
	addOutputFlag(cmd, &out, "write to this file instead of stdout")
	cmd.Flags().StringVar(&title, "title", "Command reference", "document title")
	return cmd
}
