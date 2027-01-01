package chat

import (
	"context"
	"database/sql"
	"time"

	"fileparcel/internal/core"
	"fileparcel/internal/db"
)

const (
	// keepMessages is how many messages a conversation keeps.
	keepMessages = 10_000
	// keepExpired is how long an expired announcement stays in the list of
	// the administrators.
	keepExpired = 30 * 24 * time.Hour
	// pruneBatch bounds the rows one transaction deletes, so that nobody
	// waits long for the database.
	pruneBatch = 1000
)

// RegisterJobs registers maintenance.messages, which runs every night.
func (s *Service) RegisterJobs(j core.Jobs) error {
	j.Register(core.JobMaintMessages, s.prune, core.JobOptions{Exclusive: "messages", Timeout: time.Hour})
	return j.Schedule(core.JobMaintMessages, "50 2 * * *", core.JobMaintMessages, map[string]any{})
}

// prune deletes what is too old or too much: messages past
// messages.retention_days and beyond the newest keepMessages of their
// conversation, conversation keys nothing was written with, replaced message
// keys nobody needs to check a signature any more, and announcements that
// expired a while ago.
func (s *Service) prune(ctx context.Context, h core.JobHandle) error {
	now := s.env.Now()
	days := int64(0)
	if s.env.Settings != nil {
		days = s.env.Settings.Int(SettingRetentionDays)
	}
	counts := map[string]int64{}
	steps := []struct {
		name, query string
		args        []any
		skip        bool
	}{
		{"messages_expired", `DELETE FROM chat_messages WHERE id IN (SELECT id FROM chat_messages WHERE created_at < ? LIMIT ?)`,
			[]any{db.Ms(now.Add(-time.Duration(days) * 24 * time.Hour)), pruneBatch}, days <= 0},
		{"messages_surplus", `DELETE FROM chat_messages WHERE id IN (SELECT m.id FROM chat_conversations c
			JOIN chat_messages m ON m.conversation_id = c.id AND m.seq <= c.last_seq - ? LIMIT ?)`, []any{keepMessages, pruneBatch}, false},
		// The newest key stays: it is the one the next message uses.
		{"keys_unused", `DELETE FROM chat_epochs WHERE (conversation_id, n) IN (SELECT e.conversation_id, e.n FROM chat_epochs e
			WHERE e.n < (SELECT MAX(x.n) FROM chat_epochs x WHERE x.conversation_id = e.conversation_id)
			AND NOT EXISTS (SELECT 1 FROM chat_messages m WHERE m.conversation_id = e.conversation_id AND m.epoch = e.n) LIMIT ?)`, []any{pruneBatch}, false},
		{"identities_unused", `DELETE FROM chat_identities WHERE id IN (SELECT i.id FROM chat_identities i WHERE i.retired_at IS NOT NULL
			AND NOT EXISTS (SELECT 1 FROM chat_epochs e WHERE e.creator = i.id)
			AND NOT EXISTS (SELECT 1 FROM chat_epoch_keys k WHERE k.identity_id = i.id)
			AND NOT EXISTS (SELECT 1 FROM chat_messages m WHERE m.identity_id = i.id) LIMIT ?)`, []any{pruneBatch}, false},
		{"announcements_expired", `DELETE FROM announcements WHERE id IN (SELECT id FROM announcements WHERE expires_at < ? LIMIT ?)`,
			[]any{db.Ms(now.Add(-keepExpired)), pruneBatch}, false},
	}
	for _, st := range steps {
		if st.skip {
			continue
		}
		for {
			if err := ctx.Err(); err != nil {
				return err
			}
			var n int64
			err := s.env.DB.Tx(ctx, func(tx *sql.Tx) error {
				res, err := tx.ExecContext(ctx, st.query, st.args...)
				if err != nil {
					return err
				}
				n, err = res.RowsAffected()
				return err
			})
			if err != nil {
				return err
			}
			if n > 0 {
				counts[st.name] += n
			}
			if n < pruneBatch {
				break
			}
		}
	}
	h.SetResult(counts)
	return nil
}
