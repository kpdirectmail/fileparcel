package cli

import (
	"context"
	"fmt"
	"io"
	"net/http"

	"github.com/spf13/cobra"

	"fileparcel/internal/core"
)

// "files lock": passwords on files and folders (DESIGN §7.9). An opened lock
// belongs to the account the CLI acts as (admin socket) or to the API token
// (--server) and is kept in the server's memory, so it lasts from one command
// to the next until it is closed, unused for storage.lock_idle_min, or the
// server restarts. Offline every command is a process of its own, so opening
// has no effect there: locked content needs the running server.

const lockPasswordNote = `The password is asked for on the terminal; scripts use --password-stdin or
--password-file.`

func newFilesLockCmd() *cobra.Command {
	cmd := groupCmd("lock", "Protect files and folders with a password",
		`Put a password on a file or folder that is already stored. Its content is
encrypted with a key only the password opens: nobody can read it without the
password, not even an administrator or someone with a copy of the disk.

After you enter the password ("files lock open") the item works like any
other until you close it again, do not use it for a while (setting
storage.lock_idle_min) or the server restarts.

There is no way to recover a forgotten password.`,
		`  fileparcel files lock set "/My files/Taxes" --hint "the usual one"
  fileparcel files lock open "/My files/Taxes"
  fileparcel files lock close "/My files/Taxes"
  fileparcel files lock remove "/My files/Taxes"`)
	cmd.AddCommand(newLockSetCmd(), newLockShowCmd(), newLockOpenCmd(), newLockCloseCmd(), newLockEditCmd(), newLockRemoveCmd())
	return cmd
}

// withLockNode resolves path and runs fn with the lock URL of the item.
func withLockNode(cmd *cobra.Command, path string, fn func(ctx context.Context, c *Client, t *target, url string) error) error {
	return withUserClient(cmd, func(ctx context.Context, c *Client) error {
		t, err := newResolver(c).resolveNode(ctx, path)
		if err != nil {
			return err
		}
		return fn(ctx, c, t, api("/nodes/"+pathEsc(t.Node.ID)+"/lock"))
	})
}

// needServer refuses to open or close a lock without the running server.
func needServer(c *Client) error {
	if c.Mode() != ModeOffline {
		return nil
	}
	return core.Errorf(core.ErrUnavailable, "the server is stopped, and only the running server remembers an entered password; start it with \"fileparcel service start\"")
}

func newLockSetCmd() *cobra.Command {
	var hint string
	var pw *secretInput
	cmd := &cobra.Command{
		Use:   "set <path>",
		Short: "Lock a file or folder with a password",
		Long: `Lock a file or folder with a password. A folder is locked with everything in
it, and with everything added to it later. You can lock your own files, and
what is in the team folders of groups you manage; administrators can lock
what is in every team folder. Nobody can lock the personal files of someone
else.

Links and file requests to the item stop working while it is locked. Names,
sizes and dates of the items inside are hidden from people without the
password but are not encrypted on disk. Backups made before still contain the
readable content.

` + lockPasswordNote + `

` + filesPathNote,
		Example: `  fileparcel files lock set "/My files/Taxes"
  fileparcel files lock set /Team/Design/Contracts --hint "ask bob"
  fileparcel files lock set "/My files/backup.zip" --password-file pw.txt`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return withLockNode(cmd, args[0], func(ctx context.Context, c *Client, t *target, url string) error {
				p, err := pw.Read(cmd, true)
				if err != nil {
					return err
				}
				var n core.Node
				if err := c.Do(ctx, http.MethodPost, url, core.LockInput{Password: core.Secret(p), Hint: hint}, &n); err != nil {
					return err
				}
				return done(cmd, &n, "locked %s; keep the password safe, it cannot be recovered", t.Path)
			})
		},
	}
	pw = addSecretFlags(cmd, "password", "password", secretOpts{})
	cmd.Flags().StringVar(&hint, "hint", "", "a hint shown to everyone who can see the item")
	return cmd
}

func newLockShowCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "show <path>",
		Short: "Show whether an item is locked and open",
		Long: `Show the password lock on a file or folder: the item the password was put on
(it may be a folder above), its hint, and whether it is open for you.

` + filesPathNote,
		Example: `  fileparcel files lock show "/My files/Taxes"
  fileparcel files lock show "/My files/Taxes" --json`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return withLockNode(cmd, args[0], func(ctx context.Context, c *Client, t *target, url string) error {
				if t.Node.LockID == "" && !t.Node.Locked {
					return done(cmd, map[string]any{"locked": false}, "%s has no password", t.Path)
				}
				var l core.NodeLock
				if err := c.Do(ctx, http.MethodGet, url, nil, &l); err != nil {
					return err
				}
				return Print(cmd, &l, func(w io.Writer) error { return renderLock(w, &l) })
			})
		},
	}
}

func renderLock(w io.Writer, l *core.NodeLock) error {
	kv := NewKV()
	kv.Add("Locked item", fmt.Sprintf("%s (%s)", l.NodeName, l.NodeKind))
	kv.Add("Item ID", l.NodeID)
	kv.Add("Hint", l.Hint)
	kv.Add("Open for you", l.Open)
	if l.OpenUntil != nil {
		kv.Add("Closes by itself", *l.OpenUntil)
	}
	kv.Add("Locked since", l.CreatedAt)
	kv.Add("Password changed", l.UpdatedAt)
	if l.OlderBackups > 0 {
		kv.Add("Older backups", fmt.Sprintf("%d made before that can still open the content without the password", l.OlderBackups))
	}
	return kv.Render(w)
}

func newLockOpenCmd() *cobra.Command {
	var pw *secretInput
	cmd := &cobra.Command{
		Use:   "open <path>",
		Short: "Enter the password of a locked item",
		Long: `Enter the password of a locked file or folder, so that the following commands
can use its content. This counts only for the account (or API token) the
command acts as. Close it again with "fileparcel files lock close".

` + lockPasswordNote + `

` + filesPathNote,
		Example: `  fileparcel files lock open "/My files/Taxes"
  fileparcel files lock open /Team/Design/Contracts --password-stdin < pw.txt`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return withLockNode(cmd, args[0], func(ctx context.Context, c *Client, t *target, url string) error {
				if err := needServer(c); err != nil {
					return err
				}
				p, err := pw.Read(cmd, false)
				if err != nil {
					return err
				}
				var l core.NodeLock
				if err := c.Do(ctx, http.MethodPost, url+"/open", core.LockPassword{Password: core.Secret(p)}, &l); err != nil {
					return err
				}
				return done(cmd, &l, "opened %s", t.Path)
			})
		},
	}
	pw = addSecretFlags(cmd, "password", "password", secretOpts{})
	return cmd
}

func newLockCloseCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "close <path>",
		Short: "Forget the password entered for an item",
		Long: `Close a locked file or folder that you opened with "fileparcel files lock
open": its content needs the password again. People who opened it themselves
are not affected.

` + filesPathNote,
		Example: `  fileparcel files lock close "/My files/Taxes"
  fileparcel files lock close nod_01j9zq3x4k6m8p0r2t4v6x8z0b`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return withLockNode(cmd, args[0], func(ctx context.Context, c *Client, t *target, url string) error {
				if err := needServer(c); err != nil {
					return err
				}
				if err := c.Do(ctx, http.MethodPost, url+"/close", nil, nil); err != nil {
					return err
				}
				return done(cmd, nil, "closed %s", t.Path)
			})
		},
	}
}

func newLockEditCmd() *cobra.Command {
	var hint string
	var pw, next *secretInput
	cmd := &cobra.Command{
		Use:   "edit <path>",
		Short: "Change the password or the hint of a locked item",
		Long: `Change the password of a locked file or folder, its hint, or both. This needs
the current password, and you must be allowed to lock the item. A new password
closes the item for everyone else who had opened it, and drops the old hint
unless you give one.

Without a terminal, give the current password with --password-stdin or
--password-file and the new one with --new-password-file.

` + filesPathNote,
		Example: `  fileparcel files lock edit "/My files/Taxes" --new-password
  fileparcel files lock edit "/My files/Taxes" --hint "the new one"
  fileparcel files lock edit /Team/Design/Contracts --password-file old.txt --new-password-file new.txt`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if !next.Given() && !cmd.Flags().Changed("hint") {
				return UsageError("nothing to change; pass --new-password, --hint or both")
			}
			return withLockNode(cmd, args[0], func(ctx context.Context, c *Client, t *target, url string) error {
				cur, err := pw.Read(cmd, false)
				if err != nil {
					return err
				}
				in := core.LockUpdate{Password: core.Secret(cur)}
				if next.Given() {
					v, err := next.Read(cmd, true)
					if err != nil {
						return err
					}
					in.NewPassword = core.Secret(v)
				}
				if cmd.Flags().Changed("hint") {
					in.Hint = &hint
				}
				var l core.NodeLock
				if err := c.Do(ctx, http.MethodPatch, url, in, &l); err != nil {
					return err
				}
				if in.NewPassword == "" {
					return done(cmd, &l, "changed the hint of %s", t.Path)
				}
				return done(cmd, &l, "changed the password of %s", t.Path)
			})
		},
	}
	pw = addSecretFlags(cmd, "password", "current password", secretOpts{})
	next = addSecretFlags(cmd, "new-password", "new password", secretOpts{Prompt: true})
	cmd.Flags().StringVar(&hint, "hint", "", `new hint ("" clears it)`)
	return cmd
}

func newLockRemoveCmd() *cobra.Command {
	var pw *secretInput
	cmd := &cobra.Command{
		Use:   "remove <path>",
		Short: "Remove the password from a file or folder",
		Long: `Remove the password of a locked file or folder: it becomes an ordinary item
again that everyone with access can open. This needs the password, and you
must be allowed to lock the item.

` + lockPasswordNote + `

` + filesPathNote,
		Example: `  fileparcel files lock remove "/My files/Taxes"
  fileparcel files lock remove /Team/Design/Contracts --password-file pw.txt`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return withLockNode(cmd, args[0], func(ctx context.Context, c *Client, t *target, url string) error {
				p, err := pw.Read(cmd, false)
				if err != nil {
					return err
				}
				var n core.Node
				if err := c.Do(ctx, http.MethodPost, url+"/remove", core.LockPassword{Password: core.Secret(p)}, &n); err != nil {
					return err
				}
				return done(cmd, &n, "removed the password of %s", t.Path)
			})
		},
	}
	pw = addSecretFlags(cmd, "password", "password", secretOpts{})
	return cmd
}
