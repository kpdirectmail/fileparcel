package chat_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"fileparcel/internal/app"
	"fileparcel/internal/chat"
	"fileparcel/internal/chat/chattest"
	"fileparcel/internal/config"
	"fileparcel/internal/core"
	"fileparcel/internal/crypt"
	"fileparcel/internal/events"
	"fileparcel/internal/home"
	"fileparcel/internal/wire"
)

// env is a fully wired server with a clock of its own.
type env struct {
	*app.Deps
	t     *testing.T
	ctx   context.Context
	sys   *core.Principal
	now   time.Time
	group map[string]string
	ids   map[string]*chattest.Identity // by username
}

func newEnv(t *testing.T) *env {
	t.Helper()
	h, err := home.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := h.EnsureLayout(); err != nil {
		t.Fatal(err)
	}
	if err := config.Default(config.NewInstallID()).SaveTo(h.Config()); err != nil {
		t.Fatal(err)
	}
	d, cleanup, err := wire.Build(context.Background(), h, app.ModeOffline)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cleanup)
	e := &env{Deps: d, t: t, ctx: context.Background(), sys: core.SystemPrincipal(core.ViaOffline), now: time.Now().UTC().Truncate(time.Millisecond),
		group: map[string]string{}, ids: map[string]*chattest.Identity{}}
	d.Env.Clock = core.ClockFunc(func() time.Time { return e.now })
	if _, err := d.Keys.Init(e.ctx, false, nil); err != nil {
		t.Fatal(err)
	}
	return e
}

func check[T any](e *env) func(v T, err error) T {
	return func(v T, err error) T {
		e.t.Helper()
		if err != nil {
			e.t.Fatal(err)
		}
		return v
	}
}

func (e *env) ok(err error) {
	e.t.Helper()
	if err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) refused(what string, err error, want *core.Error) {
	e.t.Helper()
	if !errors.Is(err, want) {
		e.t.Errorf("%s: %v, want %s", what, err, want.Code)
	}
}

// phc is the sign-in password of every account here (nobody signs in).
var phc, _ = crypt.HashPasswordParams("unused", crypt.Argon2Params{MemoryKiB: 64, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32})

// user creates an account and returns it signed in.
func (e *env) user(name string, role core.Role) *core.Principal {
	e.t.Helper()
	u, err := e.Users.Create(e.ctx, e.sys, core.NewUser{Username: name, DisplayName: strings.ToUpper(name[:1]) + name[1:], Role: role, PasswordHash: phc})
	e.ok(err)
	return &core.Principal{UserID: u.ID, Username: name, Role: role, RoleID: string(role), Via: core.ViaSession, AuthLevel: core.AuthLevelFull}
}

func (e *env) newGroup(name string, members ...*core.Principal) string {
	e.t.Helper()
	g, err := e.Users.CreateGroup(e.ctx, e.sys, core.GroupInput{Name: name})
	e.ok(err)
	e.group[name] = g.ID
	for i, m := range members {
		role := core.GroupRoleMember
		if i == 0 {
			role = core.GroupRoleManager
		}
		e.ok(e.Users.SetMember(e.ctx, e.sys, g.ID, m.UserID, role))
	}
	return "cnv_" + g.ID[4:]
}

// keys gives p message keys.
func (e *env) keys(ps ...*core.Principal) {
	e.t.Helper()
	for _, p := range ps {
		i := chattest.NewIdentity(p.UserID)
		in, _ := i.Input("message password of " + p.Username)
		if old := e.ids[p.Username]; old != nil {
			in.Replace = old.ID
		}
		_, err := e.Chat.SetIdentity(e.ctx, p, in)
		e.ok(err)
		e.ids[p.Username] = i
	}
}

// send does what the browser does: take the newest key, or make the next one
// when it does not fit, and send.
func (e *env) send(p *core.Principal, conv, text string) *core.ChatMessage {
	e.t.Helper()
	me := e.ids[p.Username]
	d := check[*core.ChatDetail](e)(e.Chat.Conversation(e.ctx, p, conv))
	var now []string
	for _, m := range d.Members {
		if m.Identity != nil {
			now = append(now, m.Identity.ID)
		}
	}
	slices.Sort(now)
	var key []byte
	n := int64(1)
	if d.Epoch != nil {
		n = d.Epoch.N
		if slices.Equal(d.Epoch.Recipients, now) {
			key = e.open(p, d, *d.Epoch)
		} else {
			n++
		}
	}
	if key == nil {
		var in core.ChatEpochInput
		key, in = me.Epoch(conv, n, d.Members)
		_, err := e.Chat.NewEpoch(e.ctx, p, conv, in)
		e.ok(err)
	}
	return check[*core.ChatMessage](e)(e.Chat.Send(e.ctx, p, conv, me.Message(conv, n, key, text)))
}

func (e *env) open(p *core.Principal, d *core.ChatDetail, ep core.ChatEpoch) []byte {
	e.t.Helper()
	for _, m := range d.Members {
		if m.Identity != nil && m.Identity.ID == ep.Creator {
			return check[[]byte](e)(e.ids[p.Username].OpenEpoch(d.ID, ep, *m.Identity))
		}
	}
	e.t.Fatalf("the creator of key %d is not a member", ep.N)
	return nil
}

// read returns what p can read in a conversation, "username: text" each.
func (e *env) read(p *core.Principal, conv string) []string {
	e.t.Helper()
	ms := check[*core.ChatMessages](e)(e.Chat.Messages(e.ctx, p, conv, core.ChatMessagesQuery{}))
	who := map[string]core.ChatIdentity{}
	for _, i := range ms.Identities {
		who[i.ID] = i
	}
	key := map[int64][]byte{}
	for _, ep := range ms.Epochs {
		key[ep.N] = check[[]byte](e)(e.ids[p.Username].OpenEpoch(conv, ep, who[ep.Creator]))
	}
	out := []string{}
	for _, m := range ms.Items {
		name := "(gone)"
		if m.Sender != nil {
			name = m.Sender.Username
		}
		text := m.Text
		switch {
		case m.DeletedAt != nil:
			text = "(deleted)"
		case m.Epoch > 0:
			text = check[string](e)(chattest.Read(conv, key[m.Epoch], m, who[m.Identity]))
		}
		out = append(out, name+": "+text)
	}
	return out
}

func (e *env) reads(p *core.Principal, conv string, want ...string) {
	e.t.Helper()
	if got := e.read(p, conv); !slices.Equal(got, want) {
		e.t.Errorf("%s reads %q, want %q", p.Username, got, want)
	}
}

func (e *env) unread(p *core.Principal) map[string]int64 {
	e.t.Helper()
	out := map[string]int64{}
	for _, c := range check[*core.ChatState](e)(e.Chat.State(e.ctx, p)).Conversations {
		out[c.ID] = c.Unread
	}
	return out
}

func TestGroupConversation(t *testing.T) {
	e := newEnv(t)
	ann, bob, cas, dee, root := e.user("ann", core.RoleMember), e.user("bob", core.RoleMember), e.user("cas", core.RoleGuest), e.user("dee", core.RoleMember), e.user("ada", core.RoleAdmin)
	conv := e.newGroup("Crew", ann, bob, cas)
	ch, stop := e.Bus.Subscribe("chat.*")
	defer stop()

	e.refused("no message keys yet", func() error {
		_, err := e.Chat.NewEpoch(e.ctx, ann, conv, core.ChatEpochInput{N: 1, Commitment: make([]byte, 32), Keys: []core.ChatSealedKey{{Identity: "mky_x", Sealed: make([]byte, 113)}}})
		return err
	}(), core.ErrConflict)
	e.keys(ann, bob)
	e.send(ann, conv, "hello crew")
	e.send(bob, conv, "hi ann ✓")
	e.reads(ann, conv, "ann: hello crew", "bob: hi ann ✓")
	e.reads(bob, conv, "ann: hello crew", "bob: hi ann ✓")
	e.reads(cas, conv) // no keys: nothing to read
	if u := e.unread(ann)[conv]; u != 1 {
		t.Errorf("ann has %d unread, want 1", u)
	}
	if u := e.unread(cas)[conv]; u != 0 {
		t.Errorf("cas has %d unread without keys, want 0", u)
	}

	// Who is not in the group does not get near it, administrators included.
	for _, p := range []*core.Principal{dee, root} {
		_, err := e.Chat.Conversation(e.ctx, p, conv)
		e.refused(p.Username+" opens it", err, core.ErrNotFound)
		_, err = e.Chat.Messages(e.ctx, p, conv, core.ChatMessagesQuery{})
		e.refused(p.Username+" reads it", err, core.ErrNotFound)
		_, err = e.Chat.Update(e.ctx, p, conv, core.ChatConversationInput{})
		e.refused(p.Username+" marks it as read", err, core.ErrNotFound)
		if _, in := e.unread(p)[conv]; in {
			t.Errorf("%s has the conversation in the list", p.Username)
		}
	}

	// Somebody gets keys: what was encrypted for two is not sent for three.
	d := check[*core.ChatDetail](e)(e.Chat.Conversation(e.ctx, ann, conv))
	key := e.open(ann, d, *d.Epoch)
	e.keys(cas)
	_, err := e.Chat.Send(e.ctx, ann, conv, e.ids["ann"].Message(conv, d.Epoch.N, key, "secret of two"))
	e.refused("a message with the key of before", err, core.ErrChatKeyStale)
	e.send(cas, conv, "now I can read along")
	e.reads(cas, conv, "cas: now I can read along")
	e.reads(ann, conv, "ann: hello crew", "bob: hi ann ✓", "cas: now I can read along")

	// Somebody leaves: nothing more for them, and what comes next is not
	// sealed to them.
	e.ok(e.Users.RemoveMember(e.ctx, e.sys, e.group["Crew"], bob.UserID))
	_, err = e.Chat.Messages(e.ctx, bob, conv, core.ChatMessagesQuery{})
	e.refused("bob reads after leaving", err, core.ErrNotFound)
	e.send(ann, conv, "without bob")
	d = check[*core.ChatDetail](e)(e.Chat.Conversation(e.ctx, ann, conv))
	if slices.Contains(d.Epoch.Recipients, e.ids["bob"].ID) {
		t.Error("the new key is sealed to bob")
	}
	// The others still see whose keys those were.
	old := check[*core.ChatMessages](e)(e.Chat.Messages(e.ctx, ann, conv, core.ChatMessagesQuery{}))
	if i := slices.IndexFunc(old.Identities, func(i core.ChatIdentity) bool { return i.ID == e.ids["bob"].ID }); i < 0 || old.Identities[i].Name == "" {
		t.Errorf("bob's keys are not explained: %+v", old.Identities)
	}
	// Back again: the gap stays closed.
	e.ok(e.Users.SetMember(e.ctx, e.sys, e.group["Crew"], bob.UserID, core.GroupRoleMember))
	e.reads(bob, conv, "ann: hello crew", "bob: hi ann ✓", "cas: now I can read along")
	e.send(bob, conv, "back")
	e.reads(bob, conv, "ann: hello crew", "bob: hi ann ✓", "cas: now I can read along", "bob: back")

	// Live events go to the members and hold no content.
	got := 0
	for len(ch) > 0 {
		ev := <-ch
		d := ev.Data.(core.ChatEvent)
		if ev.Topic == events.TopicChatMessage {
			got++
			if !slices.Contains(d.Users, ann.UserID) || slices.Contains(d.Users, dee.UserID) || slices.Contains(d.Users, root.UserID) {
				t.Errorf("event for %v", d.Users)
			}
		}
	}
	if got != 5 {
		t.Errorf("%d message events, want 5", got)
	}

	// Deleting: one's own, or as the manager of the group.
	ms := check[*core.ChatMessages](e)(e.Chat.Messages(e.ctx, ann, conv, core.ChatMessagesQuery{}))
	e.refused("bob deletes a message of ann", e.Chat.DeleteMessage(e.ctx, bob, ms.Items[0].ID), core.ErrForbidden)
	e.refused("dee deletes a message", e.Chat.DeleteMessage(e.ctx, dee, ms.Items[0].ID), core.ErrNotFound)
	e.ok(e.Chat.DeleteMessage(e.ctx, bob, ms.Items[1].ID))
	e.ok(e.Chat.DeleteMessage(e.ctx, ann, ms.Items[2].ID))
	e.reads(ann, conv, "ann: hello crew", "bob: (deleted)", "cas: (deleted)", "ann: without bob", "bob: back")
}

func TestDirectConversation(t *testing.T) {
	e := newEnv(t)
	ann, bob, gus, hal := e.user("ann", core.RoleMember), e.user("bob", core.RoleMember), e.user("gus", core.RoleGuest), e.user("hal", core.RoleGuest)
	e.newGroup("Crew", ann, gus)

	// Guests have no directory: they reach the people of their groups.
	names := func(p *core.Principal) string {
		var out []string
		for _, x := range check[[]core.ChatPerson](e)(e.Chat.People(e.ctx, p, "")) {
			out = append(out, x.Username)
		}
		return strings.Join(out, " ")
	}
	if got := names(ann); got != "bob gus hal" {
		t.Errorf("ann can write to %q", got)
	}
	if got := names(gus); got != "ann" {
		t.Errorf("gus can write to %q", got)
	}
	if got := names(hal); got != "" {
		t.Errorf("hal can write to %q", got)
	}
	for _, to := range []string{ann.UserID, "usr_nobody"} {
		_, err := e.Chat.Direct(e.ctx, hal, to)
		e.refused("hal writes to "+to, err, core.ErrNotFound)
	}
	_, err := e.Chat.Direct(e.ctx, ann, ann.UserID)
	e.refused("ann writes to herself", err, core.ErrInvalid)

	c := check[*core.ChatConversation](e)(e.Chat.Direct(e.ctx, ann, hal.UserID))
	if c2 := check[*core.ChatConversation](e)(e.Chat.Direct(e.ctx, hal, ann.UserID)); c2.ID != c.ID {
		t.Errorf("two conversations of the same people: %s %s", c.ID, c2.ID)
	}
	if u := e.unread(hal)[c.ID]; u != 1 {
		t.Errorf("hal is not told that ann wants to write: %d", u)
	}
	e.keys(ann)
	d := check[*core.ChatDetail](e)(e.Chat.Conversation(e.ctx, ann, c.ID))
	_, in := e.ids["ann"].Epoch(c.ID, 1, d.Members)
	_, err = e.Chat.NewEpoch(e.ctx, ann, c.ID, in)
	e.refused("a key for only one of the two", err, core.ErrConflict)
	e.keys(hal)
	e.send(ann, c.ID, "psst")
	e.send(hal, c.ID, "yes?")
	e.reads(ann, c.ID, "ann: psst", "hal: yes?")
	e.reads(hal, c.ID, "ann: psst", "hal: yes?")
	_, err = e.Chat.Messages(e.ctx, bob, c.ID, core.ChatMessagesQuery{})
	e.refused("bob reads along", err, core.ErrNotFound)

	// New keys: what was written before is lost to hal, ann still reads it.
	e.now = e.now.Add(time.Hour)
	again := *hal
	e.ids["hal"] = nil
	in2, _ := chattest.NewIdentity(hal.UserID).Input("another message password")
	_, err = e.Chat.SetIdentity(e.ctx, &again, in2)
	e.refused("replacing keys without naming them", err, core.ErrConflict)
	st := check[*core.ChatState](e)(e.Chat.State(e.ctx, hal))
	in2.Replace = st.Identity.ID
	_, err = e.Chat.SetIdentity(e.ctx, &again, in2)
	e.refused("replacing keys without a confirmed identity", err, core.ErrElevationRequired)
	again.ElevatedUntil = e.now.Add(time.Minute)
	e.ids["hal"] = &chattest.Identity{ChatIdentity: *st.Identity}
	e.keys(&again)
	e.reads(hal, c.ID)
	e.reads(ann, c.ID, "ann: psst", "hal: yes?")
	e.send(ann, c.ID, "who are you now?")
	e.reads(hal, c.ID, "ann: who are you now?")

	// A disabled account gets nothing, a deleted one leaves what it wrote.
	e.ok(e.Users.SetStatus(e.ctx, e.sys, hal.UserID, core.UserDisabled))
	d = check[*core.ChatDetail](e)(e.Chat.Conversation(e.ctx, ann, c.ID))
	_, err = e.Chat.Send(e.ctx, ann, c.ID, e.ids["ann"].Message(c.ID, d.Epoch.N, e.open(ann, d, *d.Epoch), "hello?"))
	e.refused("writing to a disabled account", err, core.ErrConflict)
	e.ok(e.Users.Delete(e.ctx, e.sys, hal.UserID, ""))
	e.reads(ann, c.ID, "ann: psst", "(gone): yes?", "ann: who are you now?")
	if cs := check[*core.ChatState](e)(e.Chat.State(e.ctx, ann)).Conversations; !slices.ContainsFunc(cs, func(x core.ChatConversation) bool { return x.ID == c.ID && x.Partner == nil }) {
		t.Errorf("the conversation with a deleted account: %+v", cs)
	}
	var left int
	e.ok(e.DB.QueryRow(e.ctx, `SELECT count(*) FROM chat_identities WHERE user_id = ? AND bundle_enc IS NOT NULL`, hal.UserID).Scan(&left))
	if left != 0 {
		t.Error("the private keys of a deleted account are still there")
	}
}

// What a dishonest or broken browser sends is refused.
func TestRefusedMessages(t *testing.T) {
	e := newEnv(t)
	ann, bob := e.user("ann", core.RoleMember), e.user("bob", core.RoleMember)
	conv := e.newGroup("Crew", ann, bob)
	other := e.newGroup("Others", ann, bob)
	e.keys(ann, bob)
	a, b := e.ids["ann"], e.ids["bob"]
	d := check[*core.ChatDetail](e)(e.Chat.Conversation(e.ctx, ann, conv))

	epoch := func(change func(in *core.ChatEpochInput), members []core.ChatMember) error {
		_, in := a.Epoch(conv, 1, members)
		if change != nil {
			change(&in)
		}
		_, err := e.Chat.NewEpoch(e.ctx, ann, conv, in)
		return err
	}
	e.refused("a key for only one member", epoch(nil, d.Members[:1]), core.ErrChatKeyStale)
	e.refused("a key for a stranger too", epoch(nil, append(slices.Clone(d.Members), core.ChatMember{Identity: &chattest.NewIdentity("usr_x").ChatIdentity})), core.ErrChatKeyStale)
	e.refused("a key with another number", epoch(func(in *core.ChatEpochInput) { in.N = 7 }, d.Members), core.ErrChatKeyStale)
	e.refused("another commitment than signed", epoch(func(in *core.ChatEpochInput) { in.Commitment[0] ^= 1 }, d.Members), core.ErrInvalid)
	e.refused("a sealed key that is too short", epoch(func(in *core.ChatEpochInput) { in.Keys[0].Sealed = in.Keys[0].Sealed[1:] }, d.Members), core.ErrInvalid)
	e.refused("one member twice", epoch(func(in *core.ChatEpochInput) { in.Keys[1] = in.Keys[0] }, d.Members), core.ErrChatKeyStale)
	e.send(ann, conv, "one")
	e.refused("a second key for the same members", epoch(func(in *core.ChatEpochInput) {}, d.Members), core.ErrChatKeyStale)

	d = check[*core.ChatDetail](e)(e.Chat.Conversation(e.ctx, ann, conv))
	key := e.open(ann, d, *d.Epoch)
	send := func(p *core.Principal, c string, in core.ChatMessageInput) error {
		_, err := e.Chat.Send(e.ctx, p, c, in)
		return err
	}
	m := a.Message(conv, 1, key, "two")
	e.refused("signed by somebody else", send(bob, conv, m), core.ErrInvalid)
	e.refused("moved to another conversation", send(ann, other, m), core.ErrChatKeyStale)
	bad := m
	bad.Ciphertext = slices.Clone(m.Ciphertext)
	bad.Ciphertext[20] ^= 1
	e.refused("changed on the way", send(ann, conv, bad), core.ErrInvalid)
	bad = m
	bad.Ciphertext = m.Ciphertext[:100]
	e.refused("not padded", send(ann, conv, bad), core.ErrInvalid)
	bad = m
	bad.ClientID = "short"
	e.refused("a client id that is none", send(ann, conv, bad), core.ErrInvalid)
	e.refused("plain text", send(ann, conv, core.ChatMessageInput{ClientID: m.ClientID, Text: "hello"}), core.ErrInvalid)

	// The same message twice is one message; the id of another is taken.
	first := check[*core.ChatMessage](e)(e.Chat.Send(e.ctx, ann, conv, m))
	if again := check[*core.ChatMessage](e)(e.Chat.Send(e.ctx, ann, conv, m)); again.ID != first.ID || again.Seq != first.Seq {
		t.Errorf("sent twice: %+v %+v", first, again)
	}
	k := b.Message(conv, 1, key, "three")
	k.ClientID = m.ClientID
	e.refused("bob takes the client id of ann", send(bob, conv, k), core.ErrInvalid) // signed for another id
	e.reads(bob, conv, "ann: one", "ann: two")

	// Bob's browser could not open the key: it may start over, not for ever.
	d = check[*core.ChatDetail](e)(e.Chat.Conversation(e.ctx, bob, conv))
	for i := 0; ; i++ {
		_, in := b.Epoch(conv, int64(2+i), d.Members)
		in.Rekey = true
		_, err := e.Chat.NewEpoch(e.ctx, bob, conv, in)
		if errors.Is(err, core.ErrRateLimited) && i == 5 {
			break
		}
		e.ok(err)
	}
}

func TestMessageKeys(t *testing.T) {
	e := newEnv(t)
	ann, bob := e.user("ann", core.RoleMember), e.user("bob", core.RoleMember)
	i := chattest.NewIdentity(ann.UserID)
	in, recovery := i.Input("first password")

	_, err := e.Chat.SetIdentity(e.ctx, bob, in)
	e.refused("bob takes the keys of ann", err, core.ErrInvalid)
	weak := in
	weak.Password.KDF = &core.ChatKDF{Salt: in.Password.KDF.Salt, Iterations: 1000}
	_, err = e.Chat.SetIdentity(e.ctx, ann, weak)
	e.refused("a password that is cheap to guess", err, core.ErrInvalid)
	same := in
	same.Sig = in.DH
	_, err = e.Chat.SetIdentity(e.ctx, ann, same)
	e.refused("one key for both purposes", err, core.ErrInvalid)
	tok := *ann
	tok.Via = core.ViaToken
	_, err = e.Chat.SetIdentity(e.ctx, &tok, in)
	e.refused("an API token", err, core.ErrForbidden)
	_, err = e.Chat.State(e.ctx, e.sys)
	e.refused("the command line", err, core.ErrForbidden)
	check[*core.ChatIdentity](e)(e.Chat.SetIdentity(e.ctx, ann, in))

	// The server never gives the private keys away without the secret, and
	// what it gives opens them only with it.
	st := check[*core.ChatState](e)(e.Chat.State(e.ctx, ann))
	pw := chattest.Password("first password", st.KDF)
	got := check[*core.ChatUnlocked](e)(e.Chat.Unlock(e.ctx, ann, core.ChatUnlockInput{With: "password", Proof: pw.Proof}))
	if j := check[*chattest.Identity](e)(chattest.Unlock(*st.Identity, pw, got.Wrapped)); !j.SigKey.Equal(i.SigKey) || !j.DHKey.Equal(i.DHKey) {
		t.Error("other keys came back")
	}
	e.refused("changing the password without it", e.Chat.ChangeLocks(e.ctx, ann, core.ChatLocksInput{With: "password", Proof: make([]byte, 32), Password: &in.Password}), core.ErrInvalid)
	kdf := chattest.KDF()
	second := i.Lock(chattest.Password("second password", kdf), kdf)
	rec := chattest.Recovery(recovery)
	e.ok(e.Chat.ChangeLocks(e.ctx, ann, core.ChatLocksInput{With: "recovery", Proof: rec.Proof, Password: &second}))
	_, err = e.Chat.Unlock(e.ctx, ann, core.ChatUnlockInput{With: "password", Proof: pw.Proof})
	e.refused("the old password", err, core.ErrInvalid)
	check[*core.ChatUnlocked](e)(e.Chat.Unlock(e.ctx, ann, core.ChatUnlockInput{With: "password", Proof: second.Proof}))

	// Two guesses are gone; eight are left, then only time helps.
	wrong := 0
	for ; ; wrong++ {
		_, err = e.Chat.Unlock(e.ctx, ann, core.ChatUnlockInput{With: "password", Proof: make([]byte, 32)})
		if errors.Is(err, core.ErrRateLimited) {
			break
		}
		e.refused("a wrong password", err, core.ErrInvalid)
	}
	if wrong != 8 {
		t.Errorf("%d more guesses, want 8", wrong)
	}
	_, err = e.Chat.Unlock(e.ctx, ann, core.ChatUnlockInput{With: "password", Proof: second.Proof})
	e.refused("the right password after too many guesses", err, core.ErrRateLimited)
	e.now = e.now.Add(7 * time.Minute)
	check[*core.ChatUnlocked](e)(e.Chat.Unlock(e.ctx, ann, core.ChatUnlockInput{With: "password", Proof: second.Proof}))
}

func TestPublicConversation(t *testing.T) {
	e := newEnv(t)
	ann, gus, root := e.user("ann", core.RoleMember), e.user("gus", core.RoleGuest), e.user("ada", core.RoleAdmin)
	var conv string
	e.ok(e.DB.QueryRow(e.ctx, `SELECT id FROM chat_conversations WHERE kind = 'public'`).Scan(&conv))
	send := func(p *core.Principal, text string) (*core.ChatMessage, error) {
		return e.Chat.Send(e.ctx, p, conv, core.ChatMessageInput{ClientID: fmt.Sprintf("%032x", time.Now().UnixNano()), Text: text})
	}
	m := check[*core.ChatMessage](e)(send(ann, "  hello everyone\r\nsecond line  "))
	if m.Text != "hello everyone\nsecond line" {
		t.Errorf("text %q", m.Text)
	}
	_, err := send(gus, "me too") // guests only view the public workspace
	e.refused("a guest writes", err, core.ErrForbidden)
	for name, text := range map[string]string{"nothing": " \n ", "a control character": "a\x00b", "too much": strings.Repeat("x", 4001)} {
		_, err := send(ann, text)
		e.refused(name, err, core.ErrInvalid)
	}
	e.reads(gus, conv, "ann: hello everyone\nsecond line")
	if u := e.unread(gus)[conv]; u != 1 {
		t.Errorf("gus has %d unread", u)
	}
	e.now = e.now.Add(time.Hour)
	if u := e.unread(e.user("new", core.RoleMember))[conv]; u != 0 {
		t.Errorf("a new account starts with %d unread messages", u)
	}

	// On disk there is no text, neither of this nor of a private message.
	e.keys(ann, root)
	direct := check[*core.ChatConversation](e)(e.Chat.Direct(e.ctx, ann, root.UserID))
	e.send(ann, direct.ID, "the private needle")
	check[*core.Announcement](e)(e.Announcements.CreateAnnouncement(e.ctx, e.sys, core.AnnouncementInput{Title: new("the announced needle")}))
	for _, f := range []string{e.Home.DB(), e.Home.DB() + "-wal"} {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		for _, s := range []string{"hello everyone", "needle", "message password"} {
			if bytes.Contains(b, []byte(s)) {
				t.Errorf("%s holds %q", f, s)
			}
		}
	}

	// A new field key: everything is sealed again and still opens.
	if err := e.Keys.RotateKEK(e.ctx, "field", nil); err != nil {
		t.Fatal(err)
	}
	e.reads(gus, conv, "ann: hello everyone\nsecond line")
	if st := check[*core.ChatState](e)(e.Chat.State(e.ctx, ann)); st.KDF == nil {
		t.Error("the message keys of ann do not open after the rotation")
	}
	var kinds int
	e.ok(e.DB.QueryRow(e.ctx, `SELECT count(DISTINCT substr(x, 4, 30)) FROM (SELECT body_enc x FROM chat_messages WHERE body_enc IS NOT NULL
		UNION ALL SELECT bundle_enc FROM chat_identities UNION ALL SELECT content_enc FROM announcements)`).Scan(&kinds))
	if kinds != 1 {
		t.Errorf("sealed with %d different keys after the rotation", kinds)
	}

	e.refused("gus deletes a message of ann", e.Chat.DeleteMessage(e.ctx, gus, m.ID), core.ErrForbidden)
	e.ok(e.Chat.DeleteMessage(e.ctx, root, m.ID))
	e.reads(ann, conv, "ann: (deleted)")
	rec := check[core.Page[core.AuditRecord]](e)(e.Audit.Query(e.ctx, core.AuditQuery{Action: core.ActChatMessageDelete}))
	if len(rec.Items) != 1 || rec.Items[0].ActorName != "ada" {
		t.Errorf("audit of the deletion: %+v", rec.Items)
	}

	// Switched off: the public chat alone, then messages altogether.
	e.ok(e.set(chat.SettingPublicChat, "false"))
	_, err = send(ann, "anybody?")
	e.refused("writing while the public chat is off", err, core.ErrNotFound)
	if _, in := e.unread(ann)[conv]; in {
		t.Error("the public chat is listed while it is off")
	}
	e.ok(e.set(chat.SettingEnabled, "false"))
	_, err = e.Chat.State(e.ctx, ann)
	e.refused("messages while they are off", err, core.ErrForbidden)
}

func (e *env) set(key, value string) error {
	_, err := e.Settings.Set(e.ctx, e.sys, map[string]json.RawMessage{key: json.RawMessage(value)})
	return err
}

func TestAnnouncements(t *testing.T) {
	e := newEnv(t)
	ann, bob, gus, root := e.user("ann", core.RoleMember), e.user("bob", core.RoleMember), e.user("gus", core.RoleGuest), e.user("ada", core.RoleAdmin)
	e.newGroup("Crew", ann, bob)
	crew := e.group["Crew"]
	create := func(p *core.Principal, group, title string, exp *time.Time) (*core.Announcement, error) {
		return e.Announcements.CreateAnnouncement(e.ctx, p, core.AnnouncementInput{GroupID: group, Title: &title, Body: new("Text of " + title), ExpiresAt: exp})
	}
	list := func(p *core.Principal) string {
		l := check[*core.AnnouncementList](e)(e.Announcements.ListAnnouncements(e.ctx, p, core.AnnouncementQuery{}))
		out := []string{fmt.Sprint(l.Unread)}
		for _, a := range l.Items {
			out = append(out, a.Title)
		}
		return strings.Join(out, " ")
	}
	_, err := create(ann, "", "no", nil)
	e.refused("a member announces to everyone", err, core.ErrForbidden)
	_, err = create(bob, crew, "no", nil)
	e.refused("a plain member announces in the group", err, core.ErrForbidden)
	_, err = create(root, "grp_none", "no", nil)
	e.refused("a group that is none", err, core.ErrInvalid)
	_, err = create(root, "", "no", new(e.now.Add(-time.Minute)))
	e.refused("an end in the past", err, core.ErrInvalid)
	_, err = create(root, "", " ", nil)
	e.refused("no title", err, core.ErrInvalid)

	all := check[*core.Announcement](e)(create(root, "", "Everyone", new(e.now.Add(time.Hour))))
	in := check[*core.Announcement](e)(create(ann, crew, "Crew", nil))
	admin := check[*core.Announcement](e)(create(root, crew, "Admin", nil))
	for p, want := range map[*core.Principal]string{ann: "2 Admin Crew Everyone", bob: "3 Admin Crew Everyone", gus: "1 Everyone", root: "0 Everyone"} {
		if got := list(p); got != want {
			t.Errorf("%s sees %q, want %q", p.Username, got, want)
		}
	}
	e.ok(e.Announcements.ReadAnnouncements(e.ctx, bob, []string{all.ID, in.ID, "ann_none"}))
	e.ok(e.Announcements.ReadAnnouncements(e.ctx, gus, []string{in.ID})) // not his: ignored
	if got := list(bob); got != "1 Admin Crew Everyone" {
		t.Errorf("bob after reading: %q", got)
	}
	if n := e.count(`SELECT count(*) FROM announcement_reads WHERE user_id = ?`, gus.UserID); n != 0 {
		t.Error("gus marked an announcement he cannot see")
	}

	// Changing and taking back.
	_, err = e.Announcements.UpdateAnnouncement(e.ctx, bob, in.ID, core.AnnouncementInput{Title: new("x")})
	e.refused("bob changes it", err, core.ErrForbidden)
	_, err = e.Announcements.UpdateAnnouncement(e.ctx, gus, in.ID, core.AnnouncementInput{Title: new("x")})
	e.refused("gus changes what he does not see", err, core.ErrNotFound)
	got := check[*core.Announcement](e)(e.Announcements.UpdateAnnouncement(e.ctx, ann, in.ID, core.AnnouncementInput{Title: new("Crew 2"), Important: new(true)}))
	if got.Title != "Crew 2" || got.Body != "Text of Crew" || !got.Important || got.UpdatedAt == nil {
		t.Errorf("after the change: %+v", got)
	}
	e.refused("ann takes back what is for everyone", e.Announcements.DeleteAnnouncement(e.ctx, ann, all.ID), core.ErrForbidden)
	e.ok(e.Announcements.DeleteAnnouncement(e.ctx, ann, admin.ID))
	_, err = e.Announcements.ListAnnouncements(e.ctx, ann, core.AnnouncementQuery{All: true})
	e.refused("ann lists all groups", err, core.ErrForbidden)

	// Expired: gone for everybody, kept for the administrators, then deleted.
	e.now = e.now.Add(2 * time.Hour)
	if got := list(gus); got != "0" {
		t.Errorf("gus after the end: %q", got)
	}
	if l := check[*core.AnnouncementList](e)(e.Announcements.ListAnnouncements(e.ctx, e.sys, core.AnnouncementQuery{All: true})); len(l.Items) != 2 {
		t.Errorf("the command line lists %d", len(l.Items))
	}
	e.now = e.now.Add(31 * 24 * time.Hour)
	e.prune()
	if n := e.count(`SELECT count(*) FROM announcements`); n != 1 {
		t.Errorf("%d announcements after the clean-up, want 1", n)
	}

	// A manager of the public workspace may speak to everyone.
	if _, err := e.Users.SetWorkspace(e.ctx, e.sys, core.WorkspaceInput{Access: map[string]string{"member": core.WorkspaceManage}}); err != nil {
		t.Fatal(err)
	}
	check[*core.Announcement](e)(create(bob, "", "By a manager", nil))
}

func (e *env) count(q string, args ...any) (n int) {
	e.t.Helper()
	e.ok(e.DB.QueryRow(e.ctx, q, args...).Scan(&n))
	return n
}

// prune runs maintenance.messages.
func (e *env) prune() {
	e.t.Helper()
	svc := e.Chat.(*chat.Service)
	j := &jobs{}
	e.ok(svc.RegisterJobs(j))
	e.ok(j.fn(e.ctx, j))
}

// jobs catches the function of a job and plays its handle.
type jobs struct {
	core.Jobs
	fn core.JobFunc
}

func (j *jobs) Register(_ string, fn core.JobFunc, _ core.JobOptions) { j.fn = fn }
func (j *jobs) Schedule(_, _, _ string, _ any) error                  { return nil }
func (j *jobs) ID() string                                            { return "job" }
func (j *jobs) Params(any) error                                      { return nil }
func (j *jobs) Progress(int64, int64, string)                         {}
func (j *jobs) SetResult(any)                                         {}

func TestPruneMessages(t *testing.T) {
	e := newEnv(t)
	ann, bob := e.user("ann", core.RoleMember), e.user("bob", core.RoleMember)
	conv := e.newGroup("Crew", ann, bob)
	e.keys(ann)
	e.send(ann, conv, "old")
	e.keys(bob)
	e.now = e.now.Add(40 * 24 * time.Hour)
	e.send(bob, conv, "new")
	e.prune()
	e.reads(ann, conv, "ann: old", "bob: new") // 0 days: nothing expires
	e.ok(e.set(chat.SettingRetentionDays, "30"))
	e.prune()
	e.reads(ann, conv, "bob: new")
	if n := e.count(`SELECT count(*) FROM chat_epochs`); n != 1 {
		t.Errorf("%d keys left, want the one in use", n)
	}
	e.send(ann, conv, "newer") // the numbers go on
	e.reads(bob, conv, "bob: new", "ann: newer")

	// Only the newest 10,000 stay.
	if _, err := e.DB.Exec(e.ctx, `UPDATE chat_conversations SET last_seq = 10002 WHERE id = ?`, conv); err != nil {
		t.Fatal(err)
	}
	e.prune()
	e.reads(bob, conv, "ann: newer")
}
