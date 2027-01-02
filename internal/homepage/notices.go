package homepage

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"

	"fileparcel/internal/core"
	"fileparcel/internal/db"
)

// What the list of notifications holds at most.
const (
	maxAge     = 30 * 24 * time.Hour
	maxNotices = 30
)

// PrefCleared is the key in a person's preferences up to when they have
// cleared their notifications (RFC 3339).
const PrefCleared = "home_cleared_at"

// Service answers GET /home.
type Service struct {
	env   *core.Env
	files core.Files
}

// New returns the service.
func New(env *core.Env, files core.Files) *Service { return &Service{env: env, files: files} }

// Page returns the home screen of p: ErrNotFound when it is switched off.
func (s *Service) Page(ctx context.Context, p *core.Principal) (*core.HomePage, error) {
	set := s.env.Settings
	if !set.Bool(SettingEnabled) {
		return nil, core.NotFoundf("the home screen is switched off on this server")
	}
	h := &core.HomePage{Title: set.String(SettingTitle), Message: set.String(SettingMessage),
		Sections: set.Strings(SettingSections), Functions: set.Strings(SettingFunctions), Notices: []core.HomeNotice{}}
	if p == nil || p.UserID == "" || !slices.Contains(h.Sections, SectionNotifications) {
		return h, nil
	}
	var err error
	h.Notices, err = s.notices(ctx, p)
	return h, err
}

// notices collects the notifications of p from the last 30 days (or since p
// cleared them), newest first.
func (s *Service) notices(ctx context.Context, p *core.Principal) ([]core.HomeNotice, error) {
	since := s.env.Now().Add(-maxAge)
	var prefs sql.NullString
	err := s.env.DB.QueryRow(ctx, `SELECT prefs FROM users WHERE id = ?`, p.UserID).Scan(&prefs)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if at := clearedAt(prefs.String); at.After(since) {
		since = at
	}
	out := []core.HomeNotice{}
	for _, get := range []func(context.Context, *core.Principal, time.Time) ([]core.HomeNotice, error){
		s.uploads, s.linkPasswords, s.account, s.credentials, s.shared,
	} {
		list, err := get(ctx, p, since)
		if err != nil {
			return nil, err
		}
		out = append(out, list...)
	}
	slices.SortStableFunc(out, func(a, b core.HomeNotice) int {
		return cmp.Or(b.At.Compare(a.At), strings.Compare(b.ID, a.ID))
	})
	out = out[:min(len(out), maxNotices)]
	s.hideLost(ctx, p, out)
	return out, nil
}

// hideLost takes out of the notices about p's links what p may not see any
// more, because it left the group or lost the access: the item could have
// been renamed since. (Who manages everyone's links sees them all, as in the
// list of links.) Whatever else goes wrong, no name is shown.
func (s *Service) hideLost(ctx context.Context, p *core.Principal, list []core.HomeNotice) {
	if s.files == nil || p.Can(core.CapSharesManage) {
		return
	}
	lost := map[string]bool{}
	for i := range list {
		n := &list[i]
		if n.ShareKind == "" {
			continue // what was shared with p is read with its access
		}
		gone, asked := lost[n.NodeID]
		if !asked {
			_, err := s.files.Get(ctx, p, n.NodeID)
			gone = err != nil && !errors.Is(err, core.ErrNodeLocked)
			lost[n.NodeID] = gone
		}
		if gone {
			n.NodeID, n.NodeName, n.NoAccess = "", "", true
		}
	}
}

// clearedAt reads PrefCleared (zero when it is missing or not a time).
func clearedAt(prefs string) time.Time {
	var m map[string]json.RawMessage
	var at time.Time
	if json.Unmarshal([]byte(prefs), &m) != nil || json.Unmarshal(m[PrefCleared], &at) != nil {
		return time.Time{}
	}
	return at
}

// linkCols and linkJoin describe the link an audit entry is about and what it
// leads to. What is in a locked folder has no name here (DESIGN §7.9), and
// what is in the trash is left out: the link is closed.
const (
	linkCols = `s.kind, COALESCE(s.title, ''), n.id, n.kind, n.name,
		n.lock_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM node_locks l WHERE l.node_id = n.id)`
	linkJoin = ` FROM audit_log a JOIN shares s ON s.id = a.target_id JOIN nodes n ON n.id = s.node_id
		WHERE a.action = ? AND a.at > ? AND a.target_type = 'share' AND s.created_by = ? AND n.trashed_at IS NULL`
)

func linkDest(n *core.HomeNotice) []any {
	return []any{&n.ShareKind, &n.ShareTitle, &n.NodeID, &n.NodeKind, &n.NodeName, &n.NameHidden}
}

func hideName(n *core.HomeNotice) {
	if n.NameHidden {
		n.NodeName = ""
	}
}

// uploads are the files that came in through p's links and file requests.
func (s *Service) uploads(ctx context.Context, p *core.Principal, since time.Time) ([]core.HomeNotice, error) {
	return s.query(ctx, func(rows *sql.Rows, n *core.HomeNotice) (bool, error) {
		var at int64
		var details string
		if err := rows.Scan(append([]any{&n.ID, &at, &details}, linkDest(n)...)...); err != nil {
			return false, err
		}
		var d struct {
			Files    int64  `json:"files"`
			Bytes    int64  `json:"bytes"`
			Uploader string `json:"uploader"`
		}
		_ = json.Unmarshal([]byte(details), &d) // an old entry may lack them
		n.Kind, n.At, n.Files, n.Bytes, n.Who = core.NoticeUpload, db.FromMs(at), d.Files, d.Bytes, d.Uploader
		hideName(n)
		return d.Files > 0, nil
	}, `SELECT a.id, a.at, a.details, `+linkCols+linkJoin+` AND a.outcome = 'success' ORDER BY a.at DESC LIMIT ?`,
		core.ActRequestUpload, db.Ms(since), p.UserID, maxNotices)
}

// linkPasswords are wrong passwords on p's links, one notice per link.
func (s *Service) linkPasswords(ctx context.Context, p *core.Principal, since time.Time) ([]core.HomeNotice, error) {
	return s.query(ctx, func(rows *sql.Rows, n *core.HomeNotice) (bool, error) {
		var at int64
		if err := rows.Scan(append([]any{&n.ID, &at, &n.Count}, linkDest(n)...)...); err != nil {
			return false, err
		}
		n.Kind, n.At = core.NoticeLinkPassword, db.FromMs(at)
		hideName(n)
		return true, nil
	}, `SELECT a.id, MAX(a.at), COUNT(*), `+linkCols+linkJoin+` GROUP BY s.id ORDER BY 2 DESC LIMIT ?`,
		core.ActSharePasswordFail, db.Ms(since), p.UserID, maxNotices)
}

// ownChanges are changes to how an account signs in, made by itself.
var ownChanges = map[string]string{core.ActUserPasswordChange: core.NoticePasswordChanged, core.ActMFATOTPEnable: core.NoticeTOTPAdded,
	core.ActMFATOTPDisable: core.NoticeTOTPRemoved, core.ActMFARecoveryRegenerate: core.NoticeRecoveryCodes,
	core.ActChatKeysReplace: core.NoticeMessageKeys}

// account is what happened to p's account: it was locked after failed
// sign-ins, somebody else reset its password or second factors, or the way it
// signs in was changed from a session of its own (ownChanges).
func (s *Service) account(ctx context.Context, p *core.Principal, since time.Time) ([]core.HomeNotice, error) {
	kinds := map[string]string{core.ActAuthLockout: core.NoticeLockout, core.ActUserPasswordReset: core.NoticePasswordReset,
		core.ActUserMFAReset: core.NoticeMFAReset}
	maps.Copy(kinds, ownChanges)
	return s.query(ctx, func(rows *sql.Rows, n *core.HomeNotice) (bool, error) {
		var at int64
		var action string
		if err := rows.Scan(&n.ID, &at, &n.Count, &action); err != nil {
			return false, err
		}
		n.Kind, n.At = kinds[action], db.FromMs(at)
		return true, nil
	}, `SELECT id, MAX(at), COUNT(*), action FROM audit_log WHERE target_type = 'user' AND target_id = ?1 AND at > ?2
		AND (action = ?3 OR action IN (?4, ?5) AND outcome = 'success' AND COALESCE(actor_id, '') <> ?1
			OR action IN (?6, ?7, ?8, ?9, ?10) AND outcome = 'success') GROUP BY action`,
		p.UserID, db.Ms(since), core.ActAuthLockout, core.ActUserPasswordReset, core.ActUserMFAReset,
		core.ActUserPasswordChange, core.ActMFATOTPEnable, core.ActMFATOTPDisable, core.ActMFARecoveryRegenerate, core.ActChatKeysReplace)
}

// credentials are passkeys added to or removed from p's account, and new
// API tokens.
func (s *Service) credentials(ctx context.Context, p *core.Principal, since time.Time) ([]core.HomeNotice, error) {
	return s.query(ctx, func(rows *sql.Rows, n *core.HomeNotice) (bool, error) {
		var at int64
		var action string
		if err := rows.Scan(&n.ID, &at, &action, &n.Name); err != nil {
			return false, err
		}
		n.Kind, n.At = core.NoticePasskey, db.FromMs(at)
		switch action {
		case core.ActTokenCreate:
			n.Kind = core.NoticeToken
		case core.ActPasskeyRemove:
			n.Kind = core.NoticePasskeyRemoved
		}
		return true, nil
	}, `SELECT id, at, action, COALESCE(target_name, '') FROM audit_log WHERE action IN (?, ?, ?) AND at > ? AND outcome = 'success'
		AND CASE WHEN json_valid(details) THEN json_extract(details, '$.user_id') END = ? ORDER BY at DESC LIMIT ?`,
		core.ActPasskeyAdd, core.ActPasskeyRemove, core.ActTokenCreate, db.Ms(since), p.UserID, maxNotices)
}

// shared is what other people gave p access to.
func (s *Service) shared(ctx context.Context, p *core.Principal, since time.Time) ([]core.HomeNotice, error) {
	if s.files == nil {
		return nil, nil
	}
	items, err := s.files.SharedSince(ctx, p, since, maxNotices)
	if err != nil {
		return nil, err
	}
	out := make([]core.HomeNotice, 0, len(items))
	for _, it := range items {
		out = append(out, core.HomeNotice{ID: it.GrantID, Kind: core.NoticeShared, At: it.At, Who: it.By, Role: it.Role,
			NodeID: it.Node.ID, NodeKind: it.Node.Kind, NodeName: it.Node.Name})
	}
	return out, nil
}

// query runs q and collects the rows scan keeps.
func (s *Service) query(ctx context.Context, scan func(*sql.Rows, *core.HomeNotice) (bool, error), q string, args ...any) ([]core.HomeNotice, error) {
	rows, err := s.env.DB.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []core.HomeNotice
	for rows.Next() {
		var n core.HomeNotice
		ok, err := scan(rows, &n)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, n)
		}
	}
	return out, rows.Err()
}
