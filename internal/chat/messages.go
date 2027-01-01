package chat

import (
	"context"
	"database/sql"
	"slices"

	"fileparcel/internal/core"
	"fileparcel/internal/db"
	"fileparcel/internal/events"
	"fileparcel/internal/ids"
	"fileparcel/internal/ratelimit"
)

const (
	// maxText bounds a message (characters). Browsers use the same limit for
	// encrypted ones, where the server can only bound the size.
	maxText = 4000
	// maxStored bounds what one account may keep in all conversations.
	maxStored = 64 << 20
	// Page sizes of Messages.
	defaultPage = 50
	maxPage     = 200

	bodyAADLabel = "chat_messages.body_enc|"
)

// Send stores a message. An encrypted one must be signed by the sender's
// current message keys and encrypted with the newest key of the conversation,
// which must be sealed to exactly the members of this moment.
func (s *Service) Send(ctx context.Context, p *core.Principal, id string, in core.ChatMessageInput) (*core.ChatMessage, error) {
	userID, err := s.account(p)
	if err != nil {
		return nil, err
	}
	if !validClientID(in.ClientID) {
		return nil, core.Invalid("client_id", "expected 32 hexadecimal characters")
	}
	if err := s.allow(ratelimit.BucketChatSend, userID); err != nil {
		return nil, err
	}
	sender := &core.UserRef{ID: userID, Username: p.Username}
	var out *core.ChatMessage
	var ev *core.ChatEvent
	err = s.env.DB.Tx(ctx, func(tx *sql.Tx) error {
		out, ev = nil, nil
		c, err := s.open(ctx, tx, userID, id)
		if err != nil {
			return err
		}
		if c.rank < rankWrite {
			return core.Errorf(core.ErrForbidden, "you can read this conversation but not write in it")
		}
		cur, err := current(ctx, tx, userID)
		if err != nil {
			return err
		}
		// The same message again (the answer got lost on the way): once is enough.
		if done, err := s.messages(ctx, tx, c, cur, `m.client_id = ? AND m.sender_id = ?`, []any{in.ClientID, userID}, "ASC", 1); err != nil {
			return err
		} else if len(done) == 1 {
			out = &done[0]
			return nil
		}
		var stored int64
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(SUM(size), 0) FROM chat_messages WHERE sender_id = ?`, userID).Scan(&stored); err != nil {
			return err
		}
		if stored >= maxStored {
			return core.Errorf(core.ErrQuota, "your messages take up all the space they may; delete some first")
		}
		if err := tx.QueryRowContext(ctx, `SELECT display_name FROM users WHERE id = ?`, userID).Scan(&sender.DisplayName); err != nil {
			return err
		}

		now := s.env.Now()
		m := &core.ChatMessage{ID: ids.New(ids.PrefixMessage), Seq: c.lastSeq + 1, ClientID: in.ClientID, Sender: sender, CreatedAt: now}
		var epoch, identity, body any
		var size int
		if c.encrypted() {
			if err := s.checkEncrypted(ctx, tx, c, userID, in, m); err != nil {
				return err
			}
			epoch, identity, size = m.Epoch, m.Identity, len(m.Ciphertext)+len(m.Signature)
		} else {
			if in.Epoch != 0 || len(in.Ciphertext) > 0 || len(in.Signature) > 0 {
				return core.Invalid("ciphertext", "the public conversation takes text")
			}
			if m.Text, err = cleanText(in.Text, "text", maxText); err != nil {
				return err
			}
			if m.Text == "" {
				return core.Invalid("text", "write something first")
			}
			sealed, err := s.env.Keys.SealField(bodyAADLabel+m.ID, []byte(m.Text))
			if err != nil {
				return err
			}
			body, size = sealed, len(sealed)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO chat_messages (id, conversation_id, seq, sender_id, client_id, epoch, identity_id, ciphertext, signature, body_enc, size, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			m.ID, c.id, m.Seq, userID, m.ClientID, epoch, identity, blob(m.Ciphertext), blob(m.Signature), body, size, db.Ms(now)); err != nil {
			if db.IsUnique(err) {
				return core.Errorf(core.ErrConflict, "this message id is in use")
			}
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE chat_conversations SET last_seq = ?, last_at = ? WHERE id = ?`, m.Seq, db.Ms(now), c.id); err != nil {
			return err
		}
		c.lastSeq = m.Seq
		if _, err := markRead(ctx, tx, c, userID, m.Seq); err != nil {
			return err
		}
		to, err := s.audience(ctx, tx, c)
		if err != nil {
			return err
		}
		out, ev = m, &core.ChatEvent{Conversation: c.id, Kind: c.kind, Seq: m.Seq, Users: to}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if ev != nil {
		s.publish(events.TopicChatMessage, *ev)
	}
	return out, nil
}

// blob stores an empty slice as NULL.
func blob(b []byte) any {
	if len(b) == 0 {
		return nil
	}
	return b
}

// checkEncrypted checks an encrypted message and moves it into m.
func (s *Service) checkEncrypted(ctx context.Context, q querier, c *conversation, userID string, in core.ChatMessageInput, m *core.ChatMessage) error {
	if in.Text != "" {
		return core.Invalid("text", "this conversation is encrypted in the browser")
	}
	if !paddedLen(len(in.Ciphertext)) {
		return core.Invalid("ciphertext", "unexpected size")
	}
	me, keys, err := s.readers(ctx, q, c, userID)
	if err != nil {
		return err
	}
	n, err := lastEpoch(ctx, q, c.id)
	if err != nil {
		return err
	}
	if n == 0 || in.Epoch != n {
		return core.ErrChatKeyStale
	}
	have, err := recipients(ctx, q, c.id, n)
	if err != nil {
		return err
	}
	if !slices.Equal(have, keys) {
		return core.ErrChatKeyStale
	}
	if !verify(me.Sig, messagePayload(c.id, n, me.ID, in.ClientID, in.Ciphertext), in.Signature) {
		return core.Invalid("signature", "the signature does not fit")
	}
	m.Epoch, m.Identity, m.Ciphertext, m.Signature = n, me.ID, in.Ciphertext, in.Signature
	return nil
}

// messages reads messages of c that cur (nil: no keys) can open and that
// match cond, in order of seq.
func (s *Service) messages(ctx context.Context, q querier, c *conversation, cur *identity, cond string, args []any, order string, limit int) ([]core.ChatMessage, error) {
	query := `SELECT m.id, m.seq, m.client_id, u.id, u.username, u.display_name, m.epoch, m.identity_id, m.ciphertext, m.signature, m.body_enc, m.created_at, m.deleted_at
		FROM chat_messages m LEFT JOIN users u ON u.id = m.sender_id WHERE m.conversation_id = ? AND ` + cond
	args = append([]any{c.id}, args...)
	if c.encrypted() {
		if cur == nil {
			return []core.ChatMessage{}, nil
		}
		query += ` AND EXISTS (SELECT 1 FROM chat_epoch_keys k WHERE k.conversation_id = m.conversation_id AND k.n = m.epoch AND k.identity_id = ?)`
		args = append(args, cur.ID)
	}
	rows, err := q.QueryContext(ctx, query+` ORDER BY m.seq `+order+` LIMIT ?`, append(args, limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []core.ChatMessage{}
	for rows.Next() {
		var m core.ChatMessage
		var uid, username, display, identity, body sql.NullString
		var epoch, deleted sql.NullInt64
		var at int64
		if err := rows.Scan(&m.ID, &m.Seq, &m.ClientID, &uid, &username, &display, &epoch, &identity, &m.Ciphertext, &m.Signature, &body, &at, &deleted); err != nil {
			return nil, err
		}
		m.Epoch, m.Identity, m.CreatedAt, m.DeletedAt = epoch.Int64, identity.String, db.FromMs(at), db.FromNullMs(deleted)
		if uid.Valid {
			m.Sender = &core.UserRef{ID: uid.String, Username: username.String, DisplayName: display.String}
		}
		if body.Valid {
			pt, err := s.env.Keys.OpenField(bodyAADLabel+m.ID, body.String)
			if err != nil {
				return nil, err
			}
			m.Text = string(pt)
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// Messages returns a page of a conversation, oldest first: the newest
// messages, those before q.Before, or those after q.After.
func (s *Service) Messages(ctx context.Context, p *core.Principal, id string, q core.ChatMessagesQuery) (*core.ChatMessages, error) {
	userID, err := s.account(p)
	if err != nil {
		return nil, err
	}
	if q.Before < 0 || q.After < 0 || q.Before > 0 && q.After > 0 {
		return nil, core.Invalid("before", "use either before or after")
	}
	limit := q.Limit
	if limit <= 0 {
		limit = defaultPage
	}
	limit = min(limit, maxPage)
	cond, args, order := `1 = 1`, []any(nil), "DESC"
	switch {
	case q.Before > 0:
		cond, args = `m.seq < ?`, []any{q.Before}
	case q.After > 0:
		cond, args, order = `m.seq > ?`, []any{q.After}, "ASC"
	}
	out := &core.ChatMessages{}
	err = s.env.DB.Read(ctx, func(tx *sql.Tx) error {
		c, err := s.open(ctx, tx, userID, id)
		if err != nil {
			return err
		}
		cur, err := current(ctx, tx, userID)
		if err != nil {
			return err
		}
		if out.Items, err = s.messages(ctx, tx, c, cur, cond, args, order, limit+1); err != nil {
			return err
		}
		if out.More = len(out.Items) > limit; out.More {
			out.Items = out.Items[:limit]
		}
		if order == "DESC" {
			slices.Reverse(out.Items)
		}
		out.Epochs, out.Identities = []core.ChatEpoch{}, []core.ChatIdentity{}
		if !c.encrypted() {
			return nil
		}
		members, err := s.members(ctx, tx, c)
		if err != nil {
			return err
		}
		known := map[string]bool{} // the keys that come with the members (Conversation)
		for _, m := range members {
			if m.Identity != nil {
				known[m.Identity.ID] = true
			}
		}
		var ns []int64
		var who []string
		for _, m := range out.Items {
			ns, who = append(ns, m.Epoch), append(who, m.Identity)
		}
		slices.Sort(ns)
		if out.Epochs, err = epochs(ctx, tx, c.id, slices.Compact(ns), cur); err != nil {
			return err
		}
		for _, e := range out.Epochs {
			who = append(who, e.Creator)
			// Who could read and is no longer here, or has other keys now.
			for _, id := range e.Recipients {
				if !known[id] {
					who = append(who, id)
				}
			}
		}
		slices.Sort(who)
		for _, id := range slices.Compact(who) {
			i := core.ChatIdentity{ID: id}
			var at int64
			var retired sql.NullInt64
			if err := tx.QueryRowContext(ctx, `SELECT i.user_id, COALESCE(NULLIF(u.display_name, ''), u.username, ''), i.dh_public, i.sig_public, i.created_at, i.retired_at
				FROM chat_identities i LEFT JOIN users u ON u.id = i.user_id WHERE i.id = ?`, id).
				Scan(&i.UserID, &i.Name, &i.DH, &i.Sig, &at, &retired); err != nil {
				return err
			}
			i.CreatedAt, i.RetiredAt = db.FromMs(at), db.FromNullMs(retired)
			out.Identities = append(out.Identities, i)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// DeleteMessage empties a message: one's own, or as a manager of the group
// (or the public workspace) somebody else's. Its place stays.
func (s *Service) DeleteMessage(ctx context.Context, p *core.Principal, messageID string) error {
	userID, err := s.account(p)
	if err != nil {
		return err
	}
	var ev *core.ChatEvent
	err = s.env.DB.Tx(ctx, func(tx *sql.Tx) error {
		ev = nil
		var convID string
		var sender sql.NullString
		var seq int64
		var deleted bool
		err := tx.QueryRowContext(ctx, `SELECT conversation_id, sender_id, seq, deleted_at IS NOT NULL FROM chat_messages WHERE id = ?`, messageID).
			Scan(&convID, &sender, &seq, &deleted)
		if db.IsNoRows(err) {
			return core.NotFoundf("message not found")
		}
		if err != nil {
			return err
		}
		c, err := s.open(ctx, tx, userID, convID)
		if core.AsError(err) != nil {
			return core.NotFoundf("message not found")
		}
		if err != nil {
			return err
		}
		own := sender.String == userID
		if !own && c.rank < rankModerate {
			return core.Errorf(core.ErrForbidden, "you can only delete your own messages")
		}
		if deleted {
			return nil
		}
		if _, err := tx.ExecContext(ctx, `UPDATE chat_messages SET ciphertext = NULL, signature = NULL, body_enc = NULL, size = 0, deleted_at = ?, deleted_by = ? WHERE id = ?`,
			db.Ms(s.env.Now()), userID, messageID); err != nil {
			return err
		}
		to, err := s.audience(ctx, tx, c)
		if err != nil {
			return err
		}
		ev = &core.ChatEvent{Conversation: c.id, Kind: c.kind, Seq: seq, Message: messageID, Users: to}
		if own {
			return nil
		}
		return s.audit(ctx, tx, p, core.AuditEntry{Action: core.ActChatMessageDelete, TargetType: "message", TargetID: messageID,
			TargetName: c.name, Details: map[string]any{"conversation": c.id, "sender": sender.String}})
	})
	if err != nil {
		return err
	}
	if ev != nil {
		s.publish(events.TopicChatDeleted, *ev)
	}
	return nil
}
