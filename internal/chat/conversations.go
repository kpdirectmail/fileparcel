package chat

import (
	"context"
	"database/sql"
	"slices"
	"strings"

	"fileparcel/internal/core"
	"fileparcel/internal/db"
	"fileparcel/internal/events"
	"fileparcel/internal/ids"
	"fileparcel/internal/ratelimit"
)

const (
	// maxUnread is where counting unread messages stops.
	maxUnread = 100
	// maxPeople bounds the accounts one People call returns.
	maxPeople = 50
	// maxRecipients bounds the members one key is sealed to.
	maxRecipients = 2000
)

// State lists the conversations of p's account, the latest first: the public
// one and those of its groups always, direct ones as they were started.
func (s *Service) State(ctx context.Context, p *core.Principal) (*core.ChatState, error) {
	userID, err := s.account(p)
	if err != nil {
		return nil, err
	}
	st := &core.ChatState{Conversations: []core.ChatConversation{}}
	err = s.env.DB.Read(ctx, func(tx *sql.Tx) error {
		cur, err := current(ctx, tx, userID)
		if err != nil {
			return err
		}
		if cur != nil {
			b, err := s.openBundle(cur)
			if err != nil {
				return err
			}
			st.Identity, st.KDF = &cur.ChatIdentity, b.Password.KDF
		}
		list, err := queryStrings(ctx, tx, `SELECT c.id FROM chat_conversations c
				WHERE c.group_id IN (SELECT group_id FROM effective_group_members WHERE user_id = ?1)
			UNION SELECT id FROM chat_conversations WHERE user_a = ?1 UNION SELECT id FROM chat_conversations WHERE user_b = ?1`, userID)
		if err != nil {
			return err
		}
		for _, id := range list {
			c, err := s.open(ctx, tx, userID, id)
			if core.AsError(err) != nil {
				continue // the public chat is switched off
			}
			if err != nil {
				return err
			}
			v, err := s.view(ctx, tx, userID, cur, c)
			if err != nil {
				return err
			}
			st.Conversations = append(st.Conversations, *v)
			if !v.Muted {
				st.Unread += v.Unread
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	slices.SortStableFunc(st.Conversations, func(a, b core.ChatConversation) int {
		switch {
		case a.LastAt != nil && b.LastAt != nil && !a.LastAt.Equal(*b.LastAt):
			return b.LastAt.Compare(*a.LastAt)
		case (a.LastAt == nil) != (b.LastAt == nil):
			if a.LastAt != nil {
				return -1
			}
			return 1
		}
		return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	})
	return st, nil
}

// view renders c for userID, whose message keys are cur (nil: none).
func (s *Service) view(ctx context.Context, q querier, userID string, cur *identity, c *conversation) (*core.ChatConversation, error) {
	v := &core.ChatConversation{ID: c.id, Kind: c.kind, Name: c.name, GroupID: c.groupID.String, Access: accessNames[c.rank],
		Encrypted: c.encrypted(), LastSeq: c.lastSeq, LastAt: db.FromNullMs(c.lastAt)}
	if c.kind == core.ChatDirect {
		if id := c.partner(userID); id != "" {
			r := core.UserRef{ID: id}
			if err := q.QueryRowContext(ctx, `SELECT username, display_name FROM users WHERE id = ?`, id).Scan(&r.Username, &r.DisplayName); err != nil {
				return nil, err
			}
			v.Partner, v.Name = &r, r.DisplayName
			if v.Name == "" {
				v.Name = r.Username
			}
		}
	}
	err := q.QueryRowContext(ctx, `SELECT seq, muted FROM chat_reads WHERE conversation_id = ? AND user_id = ?`, c.id, userID).Scan(&v.ReadSeq, &v.Muted)
	opened := err == nil
	if err != nil && !db.IsNoRows(err) {
		return nil, err
	}
	// What the account cannot read does not count as unread: messages from
	// before it joined, and everything encrypted while it has no keys.
	query, args := `SELECT count(*) FROM (SELECT 1 FROM chat_messages m WHERE m.conversation_id = ? AND m.seq > ? AND m.deleted_at IS NULL
		AND m.sender_id IS NOT ?`, []any{c.id, v.ReadSeq, userID}
	if c.encrypted() {
		id := ""
		if cur != nil {
			id = cur.ID
		}
		query += ` AND EXISTS (SELECT 1 FROM chat_epoch_keys k WHERE k.conversation_id = m.conversation_id AND k.n = m.epoch AND k.identity_id = ?)`
		args = append(args, id)
	} else {
		query += ` AND m.created_at >= (SELECT created_at FROM users WHERE id = ?)`
		args = append(args, userID)
	}
	if err := q.QueryRowContext(ctx, query+` LIMIT ?)`, append(args, maxUnread)...).Scan(&v.Unread); err != nil {
		return nil, err
	}
	// Somebody wants to write but cannot until this account has keys.
	if c.kind == core.ChatDirect && c.lastSeq == 0 && !opened && c.startedBy.Valid && c.startedBy.String != userID && v.Partner != nil {
		v.Unread = 1
	}
	return v, nil
}

// reachable is the condition (on users u) for who ?1 may start to write to:
// with the user directory (?2 = 1) every active account, otherwise the
// people of a common group. The public workspace, where everybody is, does
// not count as one.
const reachable = `u.status = 'active' AND u.id <> ?1 AND (?2 = 1 OR u.id IN (
	SELECT o.user_id FROM effective_group_members m JOIN groups g ON g.id = m.group_id AND g.everyone = 0
	JOIN effective_group_members o ON o.group_id = m.group_id WHERE m.user_id = ?1))`

func directory(p *core.Principal) int {
	if p.CanAny(core.CapUsersLookup, core.CapUsersView) {
		return 1
	}
	return 0
}

// People finds accounts p may write to by username or display name.
func (s *Service) People(ctx context.Context, p *core.Principal, q string) ([]core.ChatPerson, error) {
	userID, err := s.account(p)
	if err != nil {
		return nil, err
	}
	if q = strings.TrimSpace(q); len(q) > 100 {
		return nil, core.Invalid("q", "search text is too long")
	}
	rows, err := s.env.DB.Query(ctx, `SELECT u.id, u.username, u.display_name,
			EXISTS(SELECT 1 FROM chat_identities i WHERE i.user_id = u.id AND i.retired_at IS NULL)
		FROM users u WHERE `+reachable+` AND (u.username LIKE ?3 ESCAPE '\' OR u.display_name LIKE ?3 ESCAPE '\')
		ORDER BY CASE WHEN u.username LIKE ?4 ESCAPE '\' THEN 0 ELSE 1 END, u.username, u.id LIMIT ?5`,
		userID, directory(p), "%"+likeEscape(q)+"%", likeEscape(q)+"%", maxPeople)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []core.ChatPerson{}
	for rows.Next() {
		var r core.ChatPerson
		if err := rows.Scan(&r.ID, &r.Username, &r.DisplayName, &r.Ready); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Direct returns p's conversation with userID, starting it when there is none.
func (s *Service) Direct(ctx context.Context, p *core.Principal, userID string) (*core.ChatConversation, error) {
	me, err := s.account(p)
	if err != nil {
		return nil, err
	}
	if userID == me {
		return nil, core.Invalid("user_id", "you cannot write to yourself")
	}
	a, b := min(me, userID), max(me, userID)
	var out *core.ChatConversation
	started := false
	find := func(tx *sql.Tx) error {
		var id string
		err := tx.QueryRowContext(ctx, `SELECT id FROM chat_conversations WHERE user_a = ? AND user_b = ?`, a, b).Scan(&id)
		if err != nil {
			return err
		}
		c, err := s.open(ctx, tx, me, id)
		if err != nil {
			return err
		}
		cur, err := current(ctx, tx, me)
		if err != nil {
			return err
		}
		out, err = s.view(ctx, tx, me, cur, c)
		return err
	}
	if err := s.env.DB.Read(ctx, find); !db.IsNoRows(err) {
		return out, err
	}
	if err := s.allow(ratelimit.BucketChatKeys, me); err != nil {
		return nil, err
	}
	err = s.env.DB.Tx(ctx, func(tx *sql.Tx) error {
		started = false
		var ok bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM users u WHERE u.id = ?3 AND `+reachable+`)`, me, directory(p), userID).Scan(&ok); err != nil {
			return err
		}
		if !ok {
			return core.NotFoundf("there is nobody here with this name you can write to")
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO chat_conversations (id, kind, user_a, user_b, started_by, created_at) VALUES (?, 'direct', ?, ?, ?, ?)
			ON CONFLICT DO NOTHING`, ids.New(ids.PrefixConversation), a, b, me, db.Ms(s.env.Now()))
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		started = n > 0
		if err != nil {
			return err
		}
		return find(tx)
	})
	if err != nil {
		return nil, err
	}
	if started {
		s.publish(events.TopicChatChanged, core.ChatEvent{Conversation: out.ID, Kind: out.Kind, Users: []string{me, userID}})
	}
	return out, nil
}

// Conversation returns what a browser needs to write in the conversation.
func (s *Service) Conversation(ctx context.Context, p *core.Principal, id string) (*core.ChatDetail, error) {
	userID, err := s.account(p)
	if err != nil {
		return nil, err
	}
	out := &core.ChatDetail{Members: []core.ChatMember{}}
	err = s.env.DB.Read(ctx, func(tx *sql.Tx) error {
		c, err := s.open(ctx, tx, userID, id)
		if err != nil {
			return err
		}
		cur, err := current(ctx, tx, userID)
		if err != nil {
			return err
		}
		v, err := s.view(ctx, tx, userID, cur, c)
		if err != nil {
			return err
		}
		out.ChatConversation = *v
		if !c.encrypted() {
			return nil
		}
		if out.Members, err = s.members(ctx, tx, c); err != nil {
			return err
		}
		n, err := lastEpoch(ctx, tx, c.id)
		if err != nil || n == 0 {
			return err
		}
		es, err := epochs(ctx, tx, c.id, []int64{n}, cur)
		if err == nil && len(es) == 1 {
			out.Epoch = &es[0]
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Update stores how far p has read the conversation (never backwards) and
// whether it is muted.
func (s *Service) Update(ctx context.Context, p *core.Principal, id string, in core.ChatConversationInput) (*core.ChatConversation, error) {
	userID, err := s.account(p)
	if err != nil {
		return nil, err
	}
	var out *core.ChatConversation
	changed := false
	err = s.env.DB.Tx(ctx, func(tx *sql.Tx) error {
		c, err := s.open(ctx, tx, userID, id)
		if err != nil {
			return err
		}
		if in.ReadSeq != nil {
			if *in.ReadSeq < 0 {
				return core.Invalid("read_seq", "must not be negative")
			}
			if changed, err = markRead(ctx, tx, c, userID, *in.ReadSeq); err != nil {
				return err
			}
		}
		if in.Muted != nil {
			if _, err := tx.ExecContext(ctx, `INSERT INTO chat_reads (conversation_id, user_id, muted) VALUES (?, ?, ?)
				ON CONFLICT (conversation_id, user_id) DO UPDATE SET muted = excluded.muted`, c.id, userID, *in.Muted); err != nil {
				return err
			}
			changed = true
		}
		cur, err := current(ctx, tx, userID)
		if err != nil {
			return err
		}
		out, err = s.view(ctx, tx, userID, cur, c)
		return err
	})
	if err != nil {
		return nil, err
	}
	if changed {
		s.publish(events.TopicChatRead, core.ChatEvent{Conversation: id, Seq: out.ReadSeq, Users: []string{userID}})
	}
	return out, nil
}

// markRead moves the reading position of userID up to seq, at most to the
// last message.
func markRead(ctx context.Context, tx *sql.Tx, c *conversation, userID string, seq int64) (changed bool, err error) {
	res, err := tx.ExecContext(ctx, `INSERT INTO chat_reads (conversation_id, user_id, seq) VALUES (?, ?, ?)
		ON CONFLICT (conversation_id, user_id) DO UPDATE SET seq = excluded.seq WHERE excluded.seq > chat_reads.seq`,
		c.id, userID, min(seq, c.lastSeq))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// ---------- keys of a conversation ----------

func lastEpoch(ctx context.Context, q querier, conversationID string) (int64, error) {
	var n int64
	err := q.QueryRowContext(ctx, `SELECT COALESCE(MAX(n), 0) FROM chat_epochs WHERE conversation_id = ?`, conversationID).Scan(&n)
	return n, err
}

// epochs returns the keys ns of a conversation, each with the copy sealed to
// cur when there is one.
func epochs(ctx context.Context, q querier, conversationID string, ns []int64, cur *identity) ([]core.ChatEpoch, error) {
	out := []core.ChatEpoch{}
	for _, n := range ns {
		e := core.ChatEpoch{N: n}
		var at int64
		if err := q.QueryRowContext(ctx, `SELECT creator, commitment, signature, created_at FROM chat_epochs WHERE conversation_id = ? AND n = ?`,
			conversationID, n).Scan(&e.Creator, &e.Commitment, &e.Signature, &at); err != nil {
			return nil, err
		}
		e.CreatedAt = db.FromMs(at)
		var err error
		if e.Recipients, err = recipients(ctx, q, conversationID, n); err != nil {
			return nil, err
		}
		if cur != nil {
			err := q.QueryRowContext(ctx, `SELECT sealed FROM chat_epoch_keys WHERE conversation_id = ? AND n = ? AND identity_id = ?`,
				conversationID, n, cur.ID).Scan(&e.Key)
			if err != nil && !db.IsNoRows(err) {
				return nil, err
			}
		}
		out = append(out, e)
	}
	return out, nil
}

// recipients lists who the key n of a conversation is sealed to, in order.
func recipients(ctx context.Context, q querier, conversationID string, n int64) ([]string, error) {
	return queryStrings(ctx, q, `SELECT identity_id FROM chat_epoch_keys WHERE conversation_id = ? AND n = ? ORDER BY identity_id`, conversationID, n)
}

// readers lists the message keys of the current members of c, in order, and
// checks that userID may write to them: it needs keys of its own, and a
// direct conversation the other person's as well.
func (s *Service) readers(ctx context.Context, q querier, c *conversation, userID string) (me *core.ChatIdentity, keys []string, err error) {
	members, err := s.members(ctx, q, c)
	if err != nil {
		return nil, nil, err
	}
	for _, m := range members {
		if m.Identity == nil {
			continue
		}
		keys = append(keys, m.Identity.ID)
		if m.ID == userID {
			me = m.Identity
		}
	}
	switch {
	case me == nil:
		return nil, nil, errNoIdentity()
	case c.kind == core.ChatDirect && len(members) < 2:
		return nil, nil, core.Errorf(core.ErrConflict, "this account is not active any more")
	case c.kind == core.ChatDirect && len(keys) < 2:
		return nil, nil, core.Errorf(core.ErrConflict, "the other person has not set up messages yet")
	}
	slices.Sort(keys)
	return me, keys, nil
}

// NewEpoch stores the next key of a conversation. It is refused while the
// current key fits the members, unless the caller cannot open that one: then
// somebody's browser made a faulty key, and the conversation would stay
// unusable. That way out is limited (BucketChatRekey).
func (s *Service) NewEpoch(ctx context.Context, p *core.Principal, id string, in core.ChatEpochInput) (*core.ChatEpoch, error) {
	userID, err := s.account(p)
	if err != nil {
		return nil, err
	}
	switch {
	case len(in.Commitment) != commitmentLen:
		return nil, core.Invalid("commitment", "expected 32 bytes")
	case len(in.Keys) == 0 || len(in.Keys) > maxRecipients:
		return nil, core.Invalid("keys", "a key needs 1 to 2000 recipients")
	}
	to := make([]string, 0, len(in.Keys))
	for _, k := range in.Keys {
		if len(k.Sealed) != sealedKeyLen {
			return nil, core.Invalid("keys", "unexpected size of a sealed key")
		}
		to = append(to, k.Identity)
	}
	slices.Sort(to)
	if err := s.allow(ratelimit.BucketChatSend, userID); err != nil {
		return nil, err
	}
	var out *core.ChatEpoch
	err = s.env.DB.Tx(ctx, func(tx *sql.Tx) error {
		c, err := s.open(ctx, tx, userID, id)
		if err != nil {
			return err
		}
		if !c.encrypted() {
			return core.Errorf(core.ErrConflict, "the public conversation has no keys")
		}
		me, keys, err := s.readers(ctx, tx, c, userID)
		if err != nil {
			return err
		}
		n, err := lastEpoch(ctx, tx, c.id)
		if err != nil {
			return err
		}
		if in.N != n+1 || !slices.Equal(to, keys) {
			return core.ErrChatKeyStale
		}
		if n > 0 {
			have, err := recipients(ctx, tx, c.id, n)
			if err != nil {
				return err
			}
			if slices.Equal(have, keys) {
				if !in.Rekey {
					return core.ErrChatKeyStale // somebody was faster: use theirs
				}
				if err := s.allow(ratelimit.BucketChatRekey, userID); err != nil {
					return err
				}
			}
		}
		if !verify(me.Sig, epochPayload(c.id, in.N, me.ID, in.Commitment, to), in.Signature) {
			return core.Invalid("signature", "the signature does not fit")
		}
		now := s.env.Now()
		if _, err := tx.ExecContext(ctx, `INSERT INTO chat_epochs (conversation_id, n, creator, commitment, signature, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
			c.id, in.N, me.ID, in.Commitment, in.Signature, db.Ms(now)); err != nil {
			return err
		}
		out = &core.ChatEpoch{N: in.N, Creator: me.ID, Recipients: to, Commitment: in.Commitment, Signature: in.Signature, CreatedAt: now}
		for _, k := range in.Keys {
			if _, err := tx.ExecContext(ctx, `INSERT INTO chat_epoch_keys (conversation_id, n, identity_id, sealed) VALUES (?, ?, ?, ?)`,
				c.id, in.N, k.Identity, k.Sealed); err != nil {
				return err
			}
			if k.Identity == me.ID {
				out.Key = k.Sealed
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
