package cli

import (
	"context"
	"io"
	"net/http"
	"strings"

	"github.com/spf13/cobra"

	"fileparcel/internal/core"
)

// "group workspace": the public workspace (DESIGN §6c).

// workspaceWords are the levels of "group workspace set"; "default" makes a
// custom role follow its base role again.
var workspaceWords = []string{core.WorkspaceNone, core.WorkspaceView, core.WorkspaceEdit, core.WorkspaceManage, "default"}

func newGroupWorkspaceCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "workspace",
		Short: "Show or change who may do what in the public workspace",
		Long: `The public workspace is a team folder every account is in without being added.
What people may do there depends on their role: nothing (none), look and
download (view), also upload and change (edit), or also share and set access
(manage). Owners and admins always manage it; a custom role gets what its base
role gets until you set it.

Members start with edit, guests with view. To switch the workspace off, set
both to none.`,
		Example: `  fileparcel group workspace
  fileparcel group workspace set member view
  fileparcel group workspace set guest none`,
		Annotations: map[string]string{annBare: "show"},
		Args:        cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 {
				return unknownCommandError(cmd, args[0])
			}
			return showWorkspace(cmd)
		},
	}
	show := &cobra.Command{
		Use:   "show",
		Short: "Show what each role may do in the public workspace",
		Long: `Show the public workspace and what each role may do in it. "fileparcel group
workspace" alone does the same.`,
		Example: `  fileparcel group workspace show
  fileparcel group workspace show --json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error { return showWorkspace(cmd) },
	}
	set := &cobra.Command{
		Use:   "set <role> <none|view|edit|manage|default>",
		Short: "Set what a role may do in the public workspace",
		Long: `Set what the people with a role may do in the public workspace. "default" makes
a custom role follow its base role again. The change applies at once.`,
		Example: `  fileparcel group workspace set member view
  fileparcel group workspace set Marketing manage
  fileparcel group workspace set Marketing default`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			level := strings.ToLower(strings.TrimSpace(args[1]))
			switch level {
			case core.WorkspaceNone, core.WorkspaceView, core.WorkspaceEdit, core.WorkspaceManage:
			case "default":
				level = ""
			default:
				return UsageError("invalid access %q (%s)", args[1], strings.Join(workspaceWords, ", "))
			}
			return WithClient(cmd, func(ctx context.Context, c *Client) error {
				r, err := resolveRole(ctx, c, args[0])
				if err != nil {
					return err
				}
				var ws core.Workspace
				if err := c.Do(ctx, http.MethodPut, api("/admin/workspace"),
					core.WorkspaceInput{Access: map[string]string{r.ID: level}}, &ws); err != nil {
					return err
				}
				if level == "" {
					return done(cmd, &ws, "%s now follows its base role in %q", r.Name, ws.Group.Name)
				}
				return done(cmd, &ws, "%s: %s in %q", r.Name, level, ws.Group.Name)
			})
		},
	}
	cmd.AddCommand(show, set)
	return cmd
}

func showWorkspace(cmd *cobra.Command) error {
	return WithClient(cmd, func(ctx context.Context, c *Client) error {
		var ws core.Workspace
		if err := c.Do(ctx, http.MethodGet, api("/admin/workspace"), nil, &ws); err != nil {
			return err
		}
		return Print(cmd, &ws, func(w io.Writer) error {
			kv := NewKV()
			kv.Add("Public workspace", ws.Group.Name)
			kv.Add("Team folder", "/Team/"+ws.Group.Name)
			kv.Add("People", ws.Group.MemberCount)
			if err := kv.Render(w); err != nil {
				return err
			}
			if _, err := io.WriteString(w, "\n"); err != nil {
				return err
			}
			t := NewTable("ROLE", "ACCESS", "NOTE")
			for _, a := range ws.Access {
				note := ""
				switch {
				case a.Fixed:
					note = "always"
				case a.Inherited:
					note = "like " + a.Base
				}
				t.Add(a.Name, a.Access, note)
			}
			return t.Render(w)
		})
	})
}
