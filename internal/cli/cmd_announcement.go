package cli

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"fileparcel/internal/core"
)

func init() { Register(newAnnouncementCmd) }

func newAnnouncementCmd() *cobra.Command {
	cmd := groupCmd("announcement", "Tell everyone or a group something",
		`An announcement is a notice on the Announcements page of the web app: for
everyone who has an account, or for the members of one group. An important one
is also shown at the top of every page until it is read. They are not sent by
e-mail.

Announcements are encrypted on the disk, but not end to end: the server can
read them. Private messages between people can only be read and written in the
web app, because their keys never leave the browser.`,
		`  fileparcel announcement create "Maintenance on Sunday" "From 10 to 11 the server is off."
  fileparcel announcement create "Meeting at 3" --group Design --expires 1d
  fileparcel announcement list`, "announcements", "announce")
	cmd.AddCommand(newAnnouncementListCmd(), newAnnouncementCreateCmd(), newAnnouncementDeleteCmd())
	setListHint(cmd, "fileparcel announcement list")
	return cmd
}

// listAnnouncements fetches the announcements of every group, ended ones
// included, or the caller's own when the caller is not an administrator.
func listAnnouncements(ctx context.Context, c *Client, limit int) ([]core.Announcement, error) {
	all, err := listAll[core.Announcement](ctx, c, api("/announcements", "all", "1"), limit)
	if apiStatus(err) == http.StatusForbidden {
		return listAll[core.Announcement](ctx, c, api("/announcements"), limit)
	}
	return all, err
}

// announcedTo says who an announcement is for.
func announcedTo(a *core.Announcement) string {
	if a.GroupID == "" {
		return "everyone"
	}
	return firstNonEmpty(a.GroupName, a.GroupID)
}

func newAnnouncementListCmd() *cobra.Command {
	return &cobra.Command{
		Use:     "list",
		Aliases: []string{"ls"},
		Short:   "List announcements",
		Long: `List the announcements for everyone and for every group, the newest first.
Ones that have ended are listed too; people no longer see them.`,
		Example: `  fileparcel announcement list
  fileparcel announcement list --json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return WithClient(cmd, func(ctx context.Context, c *Client) error {
				list, err := listAnnouncements(ctx, c, 0)
				if err != nil {
					return err
				}
				return Print(cmd, list, func(w io.Writer) error {
					t := NewTable("TITLE", "FOR", "IMPORTANT", "BY", "CREATED", "ENDS", "ID")
					for _, a := range list {
						by := "-"
						if a.Author != nil {
							by = a.Author.Username
						}
						ends := "never"
						switch {
						case a.ExpiresAt != nil && !a.ExpiresAt.After(time.Now()):
							ends = "ended"
						case a.ExpiresAt != nil:
							ends = HumanTime(*a.ExpiresAt)
						}
						t.Add(Truncate(a.Title, 50), announcedTo(&a), a.Important, by, a.CreatedAt, ends, a.ID)
					}
					return t.Render(w)
				})
			})
		},
	}
}

func newAnnouncementCreateCmd() *cobra.Command {
	var group, expires string
	var important bool
	cmd := &cobra.Command{
		Use:   "create <title> [text]",
		Short: "Publish an announcement",
		Long: `Publish an announcement for everyone who has an account, or with --group for
the members of one group. It appears at once, also on pages that are open.

Quote the title and the text. Use "-" as the text to read it from standard
input, for several paragraphs. Web addresses in the text become links.`,
		Example: `  fileparcel announcement create "New printer" "It is called Office and stands on the 2nd floor."
  fileparcel announcement create "Server off at 6 pm" --important --expires 12h
  fileparcel announcement create "Release notes" - --group Design < notes.txt`,
		Args: cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			end, _, err := parseExpiry(expires, time.Now(), true)
			if err != nil {
				return err
			}
			body := ""
			if len(args) == 2 {
				body = args[1]
			}
			if body == "-" {
				const most = 64 << 10 // the server takes far less and says how much
				b, err := io.ReadAll(io.LimitReader(cmd.InOrStdin(), most))
				if err != nil {
					return err
				}
				body = strings.TrimSpace(string(b))
			}
			in := core.AnnouncementInput{Title: &args[0], Body: &body, Important: &important, ExpiresAt: end}
			return WithClient(cmd, func(ctx context.Context, c *Client) error {
				if group != "" {
					g, err := resolveGroup(ctx, c, group)
					if err != nil {
						return err
					}
					in.GroupID = g.ID
				}
				var a core.Announcement
				if err := c.Do(ctx, http.MethodPost, api("/announcements"), in, &a); err != nil {
					return err
				}
				return done(cmd, a, "published %q for %s (%s)", a.Title, announcedTo(&a), a.ID)
			})
		},
	}
	f := cmd.Flags()
	f.StringVar(&group, "group", "", "only for the members of this group (default: everyone)")
	f.BoolVar(&important, "important", false, "also show it at the top of every page until it is read")
	f.StringVar(&expires, "expires", "never", "when it ends: a duration (12h, 7d, 2w), a date (2026-12-31) or never")
	return cmd
}

func newAnnouncementDeleteCmd() *cobra.Command {
	return &cobra.Command{
		Use:     "delete <id>",
		Aliases: []string{"rm"},
		Short:   "Delete an announcement",
		Long: `Delete an announcement for everybody. "fileparcel announcement list" shows
the ids.

` + confirmNote,
		Example: `  fileparcel announcement delete ann_01j9zq3x4k6m8p0r2t4v6x8z0b
  fileparcel announcement delete ann_01j9zq3x4k6m8p0r2t4v6x8z0b -y`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := confirmOrAbort(cmd, fmt.Sprintf("Delete the announcement %s for everybody?", args[0])); err != nil {
				return err
			}
			return WithClient(cmd, func(ctx context.Context, c *Client) error {
				if err := c.Do(ctx, http.MethodDelete, api("/announcements/"+pathEsc(args[0])), nil, nil); err != nil {
					return err
				}
				return done(cmd, map[string]string{"deleted": args[0]}, "deleted announcement %s", args[0])
			})
		},
	}
}

func completeAnnouncements(ctx context.Context, r *compReq) []cobra.Completion {
	c := r.conn(ctx)
	if c == nil {
		return nil
	}
	list, err := listAnnouncements(ctx, c, completionLimit)
	if err != nil {
		return nil
	}
	var out []cobra.Completion
	for _, a := range list {
		out = append(out, cobra.CompletionWithDesc(a.ID, shortDesc(a.Title)))
	}
	return out
}
