// Package chat implements messages between people, in groups and for everyone,
// and announcements (DESIGN §8b).
//
// # What the server can read
//
// A conversation of a group or of two people is encrypted and signed in the
// browsers (protocol.go): this package stores ciphertext, decides who gets
// it, and checks that a message was encrypted for exactly the current
// members. The private keys reach it only encrypted with a password or a
// recovery key it never sees; it hands them out to who proves to know one of
// them, and limits the guesses. The public conversation and announcements are
// sealed with the field key (core.Keys.SealField).
//
// # Who is in a conversation
//
//   - public: the effective members of the public workspace; view access
//     reads, edit access writes, manage access also deletes messages;
//   - group: the effective members of the group, managers moderate. An
//     administrator who is not a member is not in it either;
//   - direct: two people. Starting one needs the user directory or a group
//     both are in; answering needs nothing.
//
// Membership is read from effective_group_members on every request, so a role
// or group change counts at once.
//
// # Keys of a conversation
//
// Each conversation has numbered keys (epochs), made by a member's browser
// and sealed to every member. Send refuses a message whose key was not made
// for the members of this moment (core.ErrChatKeyStale); the browser then
// makes the next one. Somebody who joins reads what is written from then on,
// somebody who left nothing more. What was encrypted with a key the caller
// never got is not returned to them.
package chat

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"

	"fileparcel/internal/core"
	"fileparcel/internal/db"
	"fileparcel/internal/events"
	"fileparcel/internal/ratelimit"
)

// Service implements core.Chat and core.Announcements.
type Service struct {
	env     *core.Env
	log     *slog.Logger
	limiter *ratelimit.Registry
}

var (
	_ core.Chat          = (*Service)(nil)
	_ core.Announcements = (*Service)(nil)
	_ core.JobRegistrar  = (*Service)(nil)
)

// New creates the service. limiter may be nil (no limits, tests).
func New(env *core.Env, limiter *ratelimit.Registry) (*Service, error) {
	log := env.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Service{env: env, log: log.With("svc", "chat"), limiter: limiter}, nil
}

// ---------- helpers ----------

// querier is what *sql.Tx and the read-only side of the database share.
type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func (s *Service) boolSetting(key string, def bool) bool {
	if s.env.Settings == nil {
		return def
	}
	return s.env.Settings.Bool(key)
}

// account returns the id of the account behind p; messages belong to people,
// not to the command line or an API token.
func (s *Service) account(p *core.Principal) (string, error) {
	switch {
	case p == nil:
		return "", core.ErrUnauthorized
	case p.UserID == "" || p.Via == core.ViaToken:
		return "", core.Errorf(core.ErrForbidden, "messages need a signed-in account")
	case !s.boolSetting(SettingEnabled, true):
		return "", core.Errorf(core.ErrForbidden, "messages are switched off on this server")
	}
	return p.UserID, nil
}

// audit records e with p as the actor; tx may be nil.
func (s *Service) audit(ctx context.Context, tx *sql.Tx, p *core.Principal, e core.AuditEntry) error {
	if s.env.Audit == nil {
		return nil
	}
	if p != nil {
		e.ActorID, e.ActorName, e.ActorVia, e.UserAgent, e.RequestID = p.UserID, p.Username, string(p.Via), p.UserAgent, p.RequestID
		if p.IP.IsValid() {
			e.IP = p.IP.String()
		}
	}
	if tx == nil {
		s.env.Audit.Record(ctx, e)
		return nil
	}
	return s.env.Audit.RecordTx(ctx, tx, e)
}

func (s *Service) publish(topic string, ev core.ChatEvent) {
	if s.env.Bus != nil {
		s.env.Bus.Publish(events.Event{Topic: topic, Data: ev})
	}
}

// allow takes a token of bucket for the account.
func (s *Service) allow(bucket, userID string) error {
	if ok, retry := s.limiter.Allow(bucket, userID); !ok {
		return tooFast(retry)
	}
	return nil
}

func tooFast(retry time.Duration) error {
	secs := int((retry + time.Second - 1) / time.Second)
	if secs < 120 {
		return core.Errorf(core.ErrRateLimited, "too many requests; try again in %d seconds", max(secs, 1))
	}
	return core.Errorf(core.ErrRateLimited, "too many requests; try again in %d minutes", (secs+59)/60)
}

// cleanText normalizes a text people read (NFC, no control characters but
// line breaks and tabs) and bounds it to max characters.
func cleanText(s, field string, max int) (string, error) {
	if !utf8.ValidString(s) {
		return "", core.Invalid(field, "text is not valid UTF-8")
	}
	s = strings.TrimSpace(norm.NFC.String(strings.ReplaceAll(s, "\r\n", "\n")))
	if strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) && r != '\n' && r != '\t' }) {
		return "", core.Invalid(field, "text must not contain control characters")
	}
	if utf8.RuneCountInString(s) > max {
		return "", core.Invalid(field, fmt.Sprintf("text is longer than %d characters", max))
	}
	return s, nil
}

func likeEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// strings of one column.
func queryStrings(ctx context.Context, q querier, query string, args ...any) ([]string, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// ---------- access ----------

// Ranks of effective_group_members.role, and what they mean here.
const (
	rankRead = 1 + iota
	rankWrite
	rankModerate
)

const rankSQL = `MAX(CASE e.role WHEN 'manager' THEN 3 WHEN 'member' THEN 2 ELSE 1 END)`

var accessNames = [...]string{rankRead: core.ChatRead, rankWrite: core.ChatWrite, rankModerate: core.ChatModerate}

// conversation is a row of chat_conversations as seen by one account.
type conversation struct {
	id, kind, name string
	groupID        sql.NullString
	userA, userB   sql.NullString
	startedBy      sql.NullString
	lastSeq        int64
	lastAt         sql.NullInt64
	rank           int
}

func (c *conversation) encrypted() bool { return c.kind != core.ChatPublic }

// partner is the other person of a direct conversation ("" once deleted).
func (c *conversation) partner(userID string) string {
	if c.userA.String == userID {
		return c.userB.String
	}
	return c.userA.String
}

func errNoConversation() error { return core.NotFoundf("conversation not found") }

// open returns the conversation id as userID sees it, or 404: who is not in a
// conversation does not learn that it exists.
func (s *Service) open(ctx context.Context, q querier, userID, id string) (*conversation, error) {
	c := &conversation{}
	var rank sql.NullInt64
	err := q.QueryRowContext(ctx, `SELECT c.id, c.kind, COALESCE(g.name, ''), c.group_id, c.user_a, c.user_b, c.started_by, c.last_seq, c.last_at,
			(SELECT `+rankSQL+` FROM effective_group_members e WHERE e.group_id = c.group_id AND e.user_id = ?)
		FROM chat_conversations c LEFT JOIN groups g ON g.id = c.group_id WHERE c.id = ?`, userID, id).
		Scan(&c.id, &c.kind, &c.name, &c.groupID, &c.userA, &c.userB, &c.startedBy, &c.lastSeq, &c.lastAt, &rank)
	if db.IsNoRows(err) {
		return nil, errNoConversation()
	}
	if err != nil {
		return nil, err
	}
	c.rank = int(rank.Int64)
	if c.kind == core.ChatDirect && (c.userA.String == userID || c.userB.String == userID) {
		c.rank = rankWrite
	}
	if c.rank == 0 || c.kind == core.ChatPublic && !s.boolSetting(SettingPublicChat, true) {
		return nil, errNoConversation()
	}
	return c, nil
}

// audience lists the active accounts in a conversation.
func (s *Service) audience(ctx context.Context, q querier, c *conversation) ([]string, error) {
	if c.kind == core.ChatDirect {
		return queryStrings(ctx, q, `SELECT id FROM users WHERE status = 'active' AND id IN (?, ?)`, c.userA, c.userB)
	}
	return queryStrings(ctx, q, `SELECT DISTINCT e.user_id FROM effective_group_members e
		JOIN users u ON u.id = e.user_id AND u.status = 'active' WHERE e.group_id = ?`, c.groupID)
}

// members lists the active accounts in an encrypted conversation with their
// message keys, by username.
func (s *Service) members(ctx context.Context, q querier, c *conversation) ([]core.ChatMember, error) {
	const cols = `SELECT u.id, u.username, u.display_name, %s, i.id, i.dh_public, i.sig_public, i.created_at FROM `
	const keys = ` LEFT JOIN chat_identities i ON i.user_id = u.id AND i.retired_at IS NULL `
	query, args := fmt.Sprintf(cols, rankSQL)+`effective_group_members e JOIN users u ON u.id = e.user_id AND u.status = 'active'`+keys+
		`WHERE e.group_id = ? GROUP BY u.id ORDER BY u.username, u.id`, []any{c.groupID}
	if c.kind == core.ChatDirect {
		query, args = fmt.Sprintf(cols, "2")+`users u`+keys+`WHERE u.status = 'active' AND u.id IN (?, ?) ORDER BY u.username, u.id`, []any{c.userA, c.userB}
	}
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []core.ChatMember{}
	for rows.Next() {
		var m core.ChatMember
		var rank int
		var id sql.NullString
		var dh, sig []byte
		var at sql.NullInt64
		if err := rows.Scan(&m.ID, &m.Username, &m.DisplayName, &rank, &id, &dh, &sig, &at); err != nil {
			return nil, err
		}
		m.Role = accessNames[rank]
		if id.Valid {
			m.Identity = &core.ChatIdentity{ID: id.String, UserID: m.ID, DH: dh, Sig: sig, CreatedAt: db.FromMs(at.Int64)}
		}
		out = append(out, m)
	}
	return out, rows.Err()
}
