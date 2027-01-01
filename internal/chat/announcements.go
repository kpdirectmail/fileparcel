package chat

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"fileparcel/internal/core"
	"fileparcel/internal/db"
	"fileparcel/internal/events"
	"fileparcel/internal/ids"
)

const (
	maxTitle = 120
	maxBody  = 5000
	// announceMaxPage bounds the announcements of one list call.
	announceMaxPage = 100

	contentAADLabel = "announcements.content_enc|"
)

// everyoneName is how the target "every account" is called.
const everyoneName = "Everyone"

// content is what announcements.content_enc holds.
type content struct {
	Title string `json:"title"`
	Body  string `json:"body"`
}

// visibleSQL is the condition (on announcements a) for what ?1 gets to see at
// the time ?2.
const visibleSQL = `(a.group_id IS NULL OR a.group_id IN (SELECT group_id FROM effective_group_members WHERE user_id = ?1))
	AND (a.expires_at IS NULL OR a.expires_at > ?2)`

func (s *Service) openContent(id, sealed string) (*content, error) {
	pt, err := s.env.Keys.OpenField(contentAADLabel+id, sealed)
	if err != nil {
		return nil, err
	}
	c := &content{}
	if err := json.Unmarshal(pt, c); err != nil {
		return nil, core.Wrap(core.ErrCorrupt, "", err)
	}
	return c, nil
}

func (s *Service) sealContent(id string, c *content) (string, error) {
	pt, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	return s.env.Keys.SealField(contentAADLabel+id, pt)
}

// announcer reports whether p acts as an administrator here: the command
// line, or an owner or admin (an API token needs the admin scope).
func announcer(p *core.Principal) bool { return p.IsAdmin() && p.HasScope(core.ScopeAdmin) }

// targets lists where p may announce something: owners and admins
// everywhere, a manager of the public workspace to everyone, a manager of a
// group to that group.
func (s *Service) targets(ctx context.Context, q querier, p *core.Principal) ([]core.AnnouncementTarget, error) {
	query, args := `SELECT g.id, g.name, g.everyone FROM groups g ORDER BY g.everyone DESC, g.name, g.id`, []any(nil)
	if !announcer(p) {
		query, args = `SELECT g.id, g.name, g.everyone FROM groups g WHERE g.id IN
			(SELECT group_id FROM effective_group_members WHERE user_id = ? AND role = 'manager') ORDER BY g.everyone DESC, g.name, g.id`, []any{p.UserID}
	}
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []core.AnnouncementTarget{}
	for rows.Next() {
		var t core.AnnouncementTarget
		var everyone bool
		if err := rows.Scan(&t.GroupID, &t.Name, &everyone); err != nil {
			return nil, err
		}
		if everyone {
			t = core.AnnouncementTarget{Name: everyoneName}
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func mayAnnounce(targets []core.AnnouncementTarget, groupID string) bool {
	return slices.ContainsFunc(targets, func(t core.AnnouncementTarget) bool { return t.GroupID == groupID })
}

func (s *Service) caller(p *core.Principal) error {
	if p == nil {
		return core.ErrUnauthorized
	}
	return nil
}

// ListAnnouncements lists what concerns p, newest first. With q.All an
// administrator gets those of every group, and the expired ones.
func (s *Service) ListAnnouncements(ctx context.Context, p *core.Principal, q core.AnnouncementQuery) (*core.AnnouncementList, error) {
	if err := s.caller(p); err != nil {
		return nil, err
	}
	if q.All && !announcer(p) {
		return nil, core.Errorf(core.ErrForbidden, "only administrators can list the announcements of every group")
	}
	limit := min(q.EffectiveLimit(), announceMaxPage)
	now := db.Ms(s.env.Now())
	out := &core.AnnouncementList{Items: []core.Announcement{}}
	err := s.env.DB.Read(ctx, func(tx *sql.Tx) error {
		var err error
		if out.Targets, err = s.targets(ctx, tx, p); err != nil {
			return err
		}
		cond, args := visibleSQL, []any{p.UserID, now, limit + 1}
		if q.All {
			cond = `?1 = ?1 AND ?2 = ?2`
		}
		if q.Cursor != "" {
			if !ids.Valid(ids.PrefixAnnouncement, q.Cursor) {
				return core.Invalid("cursor", "invalid cursor")
			}
			cond, args = cond+` AND a.id < ?4`, append(args, q.Cursor)
		}
		if out.Items, err = s.announcements(ctx, tx, p, out.Targets, cond+` ORDER BY a.id DESC LIMIT ?3`, args...); err != nil {
			return err
		}
		if len(out.Items) > limit {
			out.Items = out.Items[:limit]
			out.NextCursor = out.Items[limit-1].ID
		}
		if p.UserID == "" {
			return nil
		}
		return tx.QueryRowContext(ctx, `SELECT count(*) FROM announcements a WHERE `+visibleSQL+`
			AND NOT EXISTS (SELECT 1 FROM announcement_reads r WHERE r.announcement_id = a.id AND r.user_id = ?1)`, p.UserID, now).Scan(&out.Unread)
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// announcements reads the announcements a that match cond (?1 is p's id).
func (s *Service) announcements(ctx context.Context, q querier, p *core.Principal, targets []core.AnnouncementTarget, cond string, args ...any) ([]core.Announcement, error) {
	rows, err := q.QueryContext(ctx, `SELECT a.id, a.group_id, g.name, a.content_enc, a.important, a.created_at, a.updated_at, a.expires_at,
			u.id, u.username, u.display_name, EXISTS(SELECT 1 FROM announcement_reads r WHERE r.announcement_id = a.id AND r.user_id = ?1)
		FROM announcements a LEFT JOIN groups g ON g.id = a.group_id LEFT JOIN users u ON u.id = a.author_id WHERE `+cond, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []core.Announcement{}
	for rows.Next() {
		var a core.Announcement
		var sealed string
		var group, groupName, uid, username, display sql.NullString
		var at int64
		var updated, expires sql.NullInt64
		if err := rows.Scan(&a.ID, &group, &groupName, &sealed, &a.Important, &at, &updated, &expires, &uid, &username, &display, &a.Read); err != nil {
			return nil, err
		}
		c, err := s.openContent(a.ID, sealed)
		if err != nil {
			return nil, err
		}
		a.GroupID, a.GroupName, a.Title, a.Body = group.String, groupName.String, c.Title, c.Body
		a.CreatedAt, a.UpdatedAt, a.ExpiresAt = db.FromMs(at), db.FromNullMs(updated), db.FromNullMs(expires)
		a.CanEdit = mayAnnounce(targets, a.GroupID)
		if uid.Valid {
			a.Author = &core.UserRef{ID: uid.String, Username: username.String, DisplayName: display.String}
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// announcement returns one that p may change, or 404/403.
func (s *Service) announcement(ctx context.Context, tx *sql.Tx, p *core.Principal, id string) (*core.Announcement, error) {
	targets, err := s.targets(ctx, tx, p)
	if err != nil {
		return nil, err
	}
	cond := `a.id = ?3 AND ` + visibleSQL
	if announcer(p) {
		cond = `a.id = ?3 AND ?1 = ?1 AND ?2 = ?2`
	}
	list, err := s.announcements(ctx, tx, p, targets, cond, p.UserID, db.Ms(s.env.Now()), id)
	switch {
	case err != nil:
		return nil, err
	case len(list) == 0:
		return nil, core.NotFoundf("announcement not found")
	case !list[0].CanEdit:
		return nil, core.Errorf(core.ErrForbidden, "you cannot change this announcement")
	}
	return &list[0], nil
}

// apply checks in and puts it into a.
func (s *Service) apply(a *core.Announcement, in core.AnnouncementInput) error {
	if in.Title != nil {
		t, err := cleanText(*in.Title, "title", maxTitle)
		if err != nil {
			return err
		}
		if a.Title = strings.Join(strings.Fields(t), " "); a.Title == "" {
			return core.Invalid("title", "an announcement needs a title")
		}
	}
	if in.Body != nil {
		t, err := cleanText(*in.Body, "body", maxBody)
		if err != nil {
			return err
		}
		a.Body = t
	}
	if in.Important != nil {
		a.Important = *in.Important
	}
	if in.ClearExpiry {
		a.ExpiresAt = nil
	}
	if in.ExpiresAt != nil {
		if in.ClearExpiry {
			return core.Invalid("expires_at", "either an end or none")
		}
		t := in.ExpiresAt.UTC().Truncate(time.Millisecond)
		if !t.After(s.env.Now()) {
			return core.Invalid("expires_at", "the end must be in the future")
		}
		a.ExpiresAt = &t
	}
	return nil
}

func (s *Service) announced(ctx context.Context, q querier, a *core.Announcement) (*core.ChatEvent, error) {
	ev := &core.ChatEvent{Announcement: a.ID}
	if a.GroupID == "" {
		return ev, nil
	}
	to, err := s.audience(ctx, q, &conversation{kind: core.ChatGroup, groupID: sql.NullString{String: a.GroupID, Valid: true}})
	ev.Users = append([]string{}, to...) // not nil: nobody, rather than everybody
	return ev, err
}

func auditAnnouncement(action string, a *core.Announcement) core.AuditEntry {
	to := everyoneName
	if a.GroupID != "" {
		to = a.GroupName
	}
	return core.AuditEntry{Action: action, TargetType: "announcement", TargetID: a.ID, TargetName: to,
		Details: map[string]any{"group_id": a.GroupID, "important": a.Important}}
}

// CreateAnnouncement publishes an announcement.
func (s *Service) CreateAnnouncement(ctx context.Context, p *core.Principal, in core.AnnouncementInput) (*core.Announcement, error) {
	if err := s.caller(p); err != nil {
		return nil, err
	}
	if in.Title == nil {
		return nil, core.Invalid("title", "an announcement needs a title")
	}
	a := &core.Announcement{ID: ids.New(ids.PrefixAnnouncement), GroupID: in.GroupID, CreatedAt: s.env.Now(), Read: true, CanEdit: true}
	if err := s.apply(a, in); err != nil {
		return nil, err
	}
	sealed, err := s.sealContent(a.ID, &content{a.Title, a.Body})
	if err != nil {
		return nil, err
	}
	var ev *core.ChatEvent
	err = s.env.DB.Tx(ctx, func(tx *sql.Tx) error {
		if a.GroupID != "" {
			var everyone bool
			err := tx.QueryRowContext(ctx, `SELECT name, everyone FROM groups WHERE id = ?`, a.GroupID).Scan(&a.GroupName, &everyone)
			if db.IsNoRows(err) {
				return core.Invalid("group_id", "group not found")
			}
			if err != nil {
				return err
			}
			if everyone {
				a.GroupID, a.GroupName = "", "" // the public workspace is everyone
			}
		}
		targets, err := s.targets(ctx, tx, p)
		if err != nil {
			return err
		}
		if !mayAnnounce(targets, a.GroupID) {
			if a.GroupID == "" {
				return core.Errorf(core.ErrForbidden, "only administrators and managers of the public workspace can announce something to everyone")
			}
			return core.Errorf(core.ErrForbidden, "only a manager of this group can announce something in it")
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO announcements (id, group_id, author_id, content_enc, important, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			a.ID, nullable(a.GroupID), nullable(p.UserID), sealed, a.Important, db.Ms(a.CreatedAt), db.NullMs(a.ExpiresAt)); err != nil {
			return err
		}
		if p.UserID != "" {
			a.Author = &core.UserRef{ID: p.UserID}
			if err := tx.QueryRowContext(ctx, `SELECT username, display_name FROM users WHERE id = ?`, p.UserID).Scan(&a.Author.Username, &a.Author.DisplayName); err != nil {
				return err
			}
			if err := markAnnouncements(ctx, tx, p.UserID, db.Ms(a.CreatedAt), []string{a.ID}); err != nil {
				return err
			}
		}
		if ev, err = s.announced(ctx, tx, a); err != nil {
			return err
		}
		return s.audit(ctx, tx, p, auditAnnouncement(core.ActAnnouncementCreate, a))
	})
	if err != nil {
		return nil, err
	}
	s.publish(events.TopicAnnouncementChanged, *ev)
	return a, nil
}

func nullable(s string) sql.NullString { return sql.NullString{String: s, Valid: s != ""} }

// UpdateAnnouncement changes an announcement; who has read it keeps it as read.
func (s *Service) UpdateAnnouncement(ctx context.Context, p *core.Principal, id string, in core.AnnouncementInput) (*core.Announcement, error) {
	if err := s.caller(p); err != nil {
		return nil, err
	}
	if in.GroupID != "" {
		return nil, core.Invalid("group_id", "an announcement stays where it was published")
	}
	var a *core.Announcement
	var ev *core.ChatEvent
	err := s.env.DB.Tx(ctx, func(tx *sql.Tx) error {
		var err error
		if a, err = s.announcement(ctx, tx, p, id); err != nil {
			return err
		}
		if err := s.apply(a, in); err != nil {
			return err
		}
		sealed, err := s.sealContent(a.ID, &content{a.Title, a.Body})
		if err != nil {
			return err
		}
		now := s.env.Now()
		a.UpdatedAt = &now
		if _, err := tx.ExecContext(ctx, `UPDATE announcements SET content_enc = ?, important = ?, updated_at = ?, expires_at = ? WHERE id = ?`,
			sealed, a.Important, db.Ms(now), db.NullMs(a.ExpiresAt), a.ID); err != nil {
			return err
		}
		if ev, err = s.announced(ctx, tx, a); err != nil {
			return err
		}
		return s.audit(ctx, tx, p, auditAnnouncement(core.ActAnnouncementUpdate, a))
	})
	if err != nil {
		return nil, err
	}
	s.publish(events.TopicAnnouncementChanged, *ev)
	return a, nil
}

// DeleteAnnouncement takes an announcement back.
func (s *Service) DeleteAnnouncement(ctx context.Context, p *core.Principal, id string) error {
	if err := s.caller(p); err != nil {
		return err
	}
	var ev *core.ChatEvent
	err := s.env.DB.Tx(ctx, func(tx *sql.Tx) error {
		a, err := s.announcement(ctx, tx, p, id)
		if err != nil {
			return err
		}
		if ev, err = s.announced(ctx, tx, a); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM announcements WHERE id = ?`, a.ID); err != nil {
			return err
		}
		return s.audit(ctx, tx, p, auditAnnouncement(core.ActAnnouncementDelete, a))
	})
	if err != nil {
		return err
	}
	s.publish(events.TopicAnnouncementChanged, *ev)
	return nil
}

// markAnnouncements marks those of list that userID can see as read.
func markAnnouncements(ctx context.Context, tx *sql.Tx, userID string, now int64, list []string) error {
	for _, id := range list {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO announcement_reads (announcement_id, user_id, read_at)
			SELECT a.id, ?1, ?2 FROM announcements a WHERE a.id = ?3 AND `+visibleSQL, userID, now, id); err != nil {
			return err
		}
	}
	return nil
}

// ReadAnnouncements marks announcements as read by p; unknown ids are ignored.
func (s *Service) ReadAnnouncements(ctx context.Context, p *core.Principal, list []string) error {
	if err := s.caller(p); err != nil {
		return err
	}
	if p.UserID == "" {
		return core.Errorf(core.ErrForbidden, "only an account can read announcements")
	}
	if len(list) > announceMaxPage {
		return core.Invalid("ids", fmt.Sprintf("at most %d at a time", announceMaxPage))
	}
	if err := s.env.DB.Tx(ctx, func(tx *sql.Tx) error {
		return markAnnouncements(ctx, tx, p.UserID, db.Ms(s.env.Now()), list)
	}); err != nil {
		return err
	}
	s.publish(events.TopicAnnouncementChanged, core.ChatEvent{Users: []string{p.UserID}})
	return nil
}
