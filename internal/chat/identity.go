package chat

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"

	"fileparcel/internal/core"
	"fileparcel/internal/db"
	"fileparcel/internal/events"
	"fileparcel/internal/ids"
	"fileparcel/internal/ratelimit"
)

// Bounds of what a browser sends for its keys.
const (
	proofLen       = 32
	minWrapped     = 100 // two keys, a nonce and a tag are about 140 bytes
	maxWrapped     = 1024
	minSalt        = 16
	maxSalt        = 64
	minIterations  = 600_000
	maxIterations  = 10_000_000
	bundleAADLabel = "chat_identities.bundle_enc|"
)

// lock is one way to open the private keys, as stored.
type lock struct {
	KDF     *core.ChatKDF `json:"kdf,omitempty"`
	Proof   []byte        `json:"proof"` // SHA-256 of what the browser shows
	Wrapped []byte        `json:"wrapped"`
}

// bundle is the content of chat_identities.bundle_enc.
type bundle struct {
	Password lock `json:"password"`
	Recovery lock `json:"recovery"`
}

func newLock(in core.ChatLockInput, field string, password bool) (lock, error) {
	switch {
	case len(in.Proof) != proofLen:
		return lock{}, core.Invalid(field+".proof", "expected 32 bytes")
	case len(in.Wrapped) < minWrapped || len(in.Wrapped) > maxWrapped:
		return lock{}, core.Invalid(field+".wrapped", "unexpected size")
	case password != (in.KDF != nil):
		return lock{}, core.Invalid(field+".kdf", "only the password has key derivation parameters")
	case password && (len(in.KDF.Salt) < minSalt || len(in.KDF.Salt) > maxSalt):
		return lock{}, core.Invalid(field+".kdf.salt", "expected 16 to 64 bytes")
	case password && (in.KDF.Iterations < minIterations || in.KDF.Iterations > maxIterations):
		return lock{}, core.Invalid(field+".kdf.iterations", "expected 600000 to 10000000")
	}
	sum := sha256.Sum256(in.Proof)
	return lock{KDF: in.KDF, Proof: sum[:], Wrapped: in.Wrapped}, nil
}

// opens reports whether proof shows the secret of l.
func (l *lock) opens(proof []byte) bool {
	sum := sha256.Sum256(proof)
	return ids.EqualBytes(sum[:], l.Proof)
}

func (b *bundle) with(way string) (*lock, error) {
	switch way {
	case core.ChatUnlockPassword:
		return &b.Password, nil
	case core.ChatUnlockRecovery:
		return &b.Recovery, nil
	}
	return nil, core.Invalid("with", "expected password or recovery")
}

// identity is the row of an account's message keys in use.
type identity struct {
	core.ChatIdentity
	sealed string
}

// current returns the message keys of userID, or nil.
func current(ctx context.Context, q querier, userID string) (*identity, error) {
	i := &identity{}
	var at int64
	err := q.QueryRowContext(ctx, `SELECT id, user_id, dh_public, sig_public, created_at, bundle_enc FROM chat_identities
		WHERE user_id = ? AND retired_at IS NULL`, userID).Scan(&i.ID, &i.UserID, &i.DH, &i.Sig, &at, &i.sealed)
	if db.IsNoRows(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	i.CreatedAt = db.FromMs(at)
	return i, nil
}

func (s *Service) openBundle(i *identity) (*bundle, error) {
	pt, err := s.env.Keys.OpenField(bundleAADLabel+i.ID, i.sealed)
	if err != nil {
		return nil, err
	}
	b := &bundle{}
	if err := json.Unmarshal(pt, b); err != nil {
		return nil, core.Wrap(core.ErrCorrupt, "", err)
	}
	return b, nil
}

func (s *Service) sealBundle(id string, b *bundle) (string, error) {
	pt, err := json.Marshal(b)
	if err != nil {
		return "", err
	}
	return s.env.Keys.SealField(bundleAADLabel+id, pt)
}

func errNoIdentity() error {
	return core.Errorf(core.ErrConflict, "set up your message password first")
}

// SetIdentity stores the message keys of p's account. Replacing keys gives up
// every encrypted message they opened, and whoever does it can write in the
// account's name from then on, so it needs an open step-up window.
func (s *Service) SetIdentity(ctx context.Context, p *core.Principal, in core.ChatIdentityInput) (*core.ChatIdentity, error) {
	userID, err := s.account(p)
	if err != nil {
		return nil, err
	}
	if !validPublicKeys(in.DH, in.Sig) {
		return nil, core.Invalid("dh", "expected two different P-256 points")
	}
	if in.ID != identityID(userID, in.DH, in.Sig) {
		return nil, core.Invalid("id", "the id does not belong to these keys")
	}
	var b bundle
	if b.Password, err = newLock(in.Password, "password", true); err != nil {
		return nil, err
	}
	if b.Recovery, err = newLock(in.Recovery, "recovery", false); err != nil {
		return nil, err
	}
	now := s.env.Now()
	if in.Replace != "" && !p.Elevated(now) {
		return nil, core.ErrElevationRequired
	}
	if err := s.allow(ratelimit.BucketChatKeys, userID); err != nil {
		return nil, err
	}
	sealed, err := s.sealBundle(in.ID, &b)
	if err != nil {
		return nil, err
	}
	err = s.env.DB.Tx(ctx, func(tx *sql.Tx) error {
		cur, err := current(ctx, tx, userID)
		if err != nil {
			return err
		}
		e := core.AuditEntry{Action: core.ActChatKeysCreate, TargetType: "user", TargetID: userID, TargetName: p.Username,
			Details: map[string]any{"keys": in.ID}}
		switch {
		case cur == nil && in.Replace != "", cur != nil && cur.ID != in.Replace:
			return core.Errorf(core.ErrConflict, "your message keys were changed somewhere else; reload the page")
		case cur != nil:
			if _, err := tx.ExecContext(ctx, `UPDATE chat_identities SET bundle_enc = NULL, retired_at = ? WHERE id = ?`, db.Ms(now), cur.ID); err != nil {
				return err
			}
			e.Action, e.Details = core.ActChatKeysReplace, map[string]any{"keys": in.ID, "replaced": cur.ID}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO chat_identities (id, user_id, dh_public, sig_public, bundle_enc, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
			in.ID, userID, in.DH, in.Sig, sealed, db.Ms(now)); err != nil {
			if db.IsUnique(err) {
				return core.Errorf(core.ErrConflict, "these keys were used before; make new ones")
			}
			return err
		}
		return s.audit(ctx, tx, p, e)
	})
	if err != nil {
		return nil, err
	}
	// Everybody in a conversation with this account has to notice: the next
	// message needs a key that is sealed to the new ones.
	s.publish(events.TopicChatChanged, core.ChatEvent{Kind: "keys", Users: s.contacts(ctx, userID)})
	return &core.ChatIdentity{ID: in.ID, UserID: userID, DH: in.DH, Sig: in.Sig, CreatedAt: now}, nil
}

// contacts lists the accounts that share an encrypted conversation with
// userID, and userID itself. An error only costs a live update.
func (s *Service) contacts(ctx context.Context, userID string) []string {
	out := []string{userID}
	err := s.env.DB.Read(ctx, func(tx *sql.Tx) error {
		more, err := queryStrings(ctx, tx, `SELECT DISTINCT o.user_id FROM effective_group_members m JOIN groups g ON g.id = m.group_id AND g.everyone = 0
				JOIN effective_group_members o ON o.group_id = m.group_id WHERE m.user_id = ?1 AND o.user_id <> ?1
			UNION SELECT user_b FROM chat_conversations WHERE user_a = ?1 AND user_b IS NOT NULL
			UNION SELECT user_a FROM chat_conversations WHERE user_b = ?1 AND user_a IS NOT NULL`, userID)
		out = append(out, more...)
		return err
	})
	if err != nil {
		s.log.Warn("cannot list the contacts of an account", "user", userID, "err", err)
	}
	return out
}

// guess runs check, which compares a proof, as one of the few guesses an
// account has: a session somebody left open must not be enough to try
// passwords until one fits.
func (s *Service) guess(ctx context.Context, p *core.Principal, way string, check func() (bool, error)) error {
	a, ok, retry := s.limiter.Begin(ratelimit.BucketChatUnlock, p.UserID)
	if !ok {
		return tooFast(retry)
	}
	defer a.Release()
	right, err := check()
	if err != nil || right {
		return err
	}
	a.Spend()
	_ = s.audit(ctx, nil, p, core.AuditEntry{Action: core.ActChatUnlockFail, Outcome: core.OutcomeFailure,
		TargetType: "user", TargetID: p.UserID, TargetName: p.Username, Details: map[string]any{"with": way}})
	if way == core.ChatUnlockRecovery {
		return core.Invalid("recovery", "this is not your recovery key")
	}
	return core.Invalid("password", "this is not your message password")
}

// Unlock returns the encrypted private keys to who proves to know what opens
// them.
func (s *Service) Unlock(ctx context.Context, p *core.Principal, in core.ChatUnlockInput) (*core.ChatUnlocked, error) {
	userID, err := s.account(p)
	if err != nil {
		return nil, err
	}
	out := &core.ChatUnlocked{}
	err = s.guess(ctx, p, in.With, func() (bool, error) {
		err := s.env.DB.Read(ctx, func(tx *sql.Tx) error {
			cur, err := current(ctx, tx, userID)
			if err != nil {
				return err
			}
			if cur == nil {
				return errNoIdentity()
			}
			b, err := s.openBundle(cur)
			if err != nil {
				return err
			}
			l, err := b.with(in.With)
			if err != nil {
				return err
			}
			if l.opens(in.Proof) {
				out.ID, out.Wrapped = cur.ID, l.Wrapped
			}
			return nil
		})
		return out.ID != "", err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ChangeLocks sets another message password or recovery key. The keys
// themselves stay, so nothing else changes.
func (s *Service) ChangeLocks(ctx context.Context, p *core.Principal, in core.ChatLocksInput) error {
	userID, err := s.account(p)
	if err != nil {
		return err
	}
	if in.Password == nil && in.Recovery == nil {
		return core.Invalid("password", "nothing to change")
	}
	var pw, rec lock
	if in.Password != nil {
		if pw, err = newLock(*in.Password, "password", true); err != nil {
			return err
		}
	}
	if in.Recovery != nil {
		if rec, err = newLock(*in.Recovery, "recovery", false); err != nil {
			return err
		}
	}
	return s.guess(ctx, p, in.With, func() (right bool, err error) {
		err = s.env.DB.Tx(ctx, func(tx *sql.Tx) error {
			right = false
			cur, err := current(ctx, tx, userID)
			if err != nil {
				return err
			}
			if cur == nil {
				return errNoIdentity()
			}
			b, err := s.openBundle(cur)
			if err != nil {
				return err
			}
			l, err := b.with(in.With)
			if err != nil {
				return err
			}
			if right = l.opens(in.Proof); !right {
				return nil
			}
			changed := []string{}
			if in.Password != nil {
				b.Password, changed = pw, append(changed, "password")
			}
			if in.Recovery != nil {
				b.Recovery, changed = rec, append(changed, "recovery key")
			}
			sealed, err := s.sealBundle(cur.ID, b)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE chat_identities SET bundle_enc = ? WHERE id = ?`, sealed, cur.ID); err != nil {
				return err
			}
			return s.audit(ctx, tx, p, core.AuditEntry{Action: core.ActChatKeysPassword, TargetType: "user", TargetID: userID,
				TargetName: p.Username, Details: map[string]any{"with": in.With, "changed": changed}})
		})
		return right, err
	})
}
