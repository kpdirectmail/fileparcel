package files

import (
	"strings"
	"testing"

	"fileparcel/internal/core"
)

// TestMoveGivesNoRights: rights come with the place, so a move could raise
// them. Whoever may only edit something must not get more on it by moving it
// where they hold more, nor bring access, links or a password into a space
// where they may not set them (they would go on working there, for
// everything put into that folder later).
func TestMoveGivesNoRights(t *testing.T) {
	type world struct {
		*lockEnv
		alice, bob, eve *user
		team, contract  string // the team folder and alice's file in it
	}
	setup := func(t *testing.T) world {
		e := newLockEnv(t)
		w := world{lockEnv: e, alice: session(e.user("alice", core.RoleMember), "ses_a"), bob: session(e.user("bob", core.RoleMember), "ses_b"),
			eve: session(e.user("eve", core.RoleMember), "ses_e")}
		gid, _, root := e.group("Team")
		e.member(gid, w.alice, core.GroupRoleManager)
		e.member(gid, w.bob, core.GroupRoleMember)
		w.team = root
		w.contract = e.upload(w.alice, root, "contract.txt", "top secret").ID
		return w
	}
	move := func(w world, u *user, id, dest string) error {
		_, err := w.svc.Move(w.ctx, u.Principal, []string{id}, dest, "")
		return err
	}
	link := func(w world, u *user, node, extra string) {
		t.Helper()
		if _, err := w.db.Exec(w.ctx, `INSERT INTO shares (id, kind, node_id, created_by, token_hash, token_enc, created_at, updated_at`+extra, node, u.UserID); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("a folder shared beforehand", func(t *testing.T) {
		w := setup(t)
		work := w.mkdir(w.bob, w.bob.rootID, "Work")
		inner := w.mkdir(w.bob, work.ID, "Inner")
		w.grant(w.bob, inner.ID, core.SubjectUser, w.eve.UserID, core.GrantManager)
		if err := move(w, w.bob, work.ID, w.team); code(err) != "forbidden" {
			t.Fatalf("a member brought access into the team folder: %v", err)
		}
		// Whoever may share there may bring it.
		w.grant(w.alice, w.mkdir(w.alice, w.alice.rootID, "Shared").ID, core.SubjectUser, w.eve.UserID, core.GrantViewer)
		var shared string
		if err := w.db.QueryRow(w.ctx, `SELECT id FROM nodes WHERE name = 'Shared'`).Scan(&shared); err != nil {
			t.Fatal(err)
		}
		if err := move(w, w.alice, shared, w.team); err != nil {
			t.Fatalf("a manager moves a shared folder in: %v", err)
		}
		// Without the access it is an ordinary folder; so is a copy.
		if _, err := w.svc.Copy(w.ctx, w.bob.Principal, []string{work.ID}, w.team, core.ConflictRename); err != nil {
			t.Fatalf("copy: %v", err)
		}
		if n := w.count(`SELECT COUNT(*) FROM node_grants g JOIN nodes n ON n.id = g.node_id WHERE n.name = 'Inner'`); n != 1 {
			t.Fatalf("%d grants after the copy", n)
		}
		if _, err := w.db.Exec(w.ctx, `DELETE FROM node_grants WHERE node_id = ?`, inner.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := w.svc.Move(w.ctx, w.bob.Principal, []string{work.ID}, w.team, core.ConflictRename); err != nil {
			t.Fatalf("the folder without its access: %v", err)
		}
	})

	t.Run("a folder with a link", func(t *testing.T) {
		w := setup(t)
		dir := w.mkdir(w.bob, w.bob.rootID, "Open")
		link(w, w.bob, dir.ID, `) VALUES ('shr_1', 'link', ?, ?, X'01', 'x', 1, 1)`)
		if err := move(w, w.bob, dir.ID, w.team); code(err) != "forbidden" {
			t.Fatalf("a member brought a link into the team folder: %v", err)
		}
		// One that has expired or is switched off does nothing there.
		off := w.mkdir(w.bob, w.bob.rootID, "Closed")
		link(w, w.bob, off.ID, `, disabled_at) VALUES ('shr_2', 'link', ?, ?, X'02', 'x', 1, 1, 1)`)
		link(w, w.bob, off.ID, `, expires_at) VALUES ('shr_3', 'link', ?, ?, X'03', 'x', 1, 1, 1)`)
		if err := move(w, w.bob, off.ID, w.team); err != nil {
			t.Fatalf("ended links: %v", err)
		}
	})

	t.Run("a subfolder with more rights", func(t *testing.T) {
		w := setup(t)
		mine := w.mkdir(w.alice, w.team, "Bob's part")
		w.grant(w.alice, mine.ID, core.SubjectUser, w.bob.UserID, core.GrantManager)
		if err := move(w, w.bob, w.contract, mine.ID); code(err) != "forbidden" {
			t.Fatalf("bob took the file into the folder he manages: %v", err)
		}
		if _, err := w.svc.Authorize(w.ctx, w.bob.Principal, w.contract, core.PermManage); code(err) != "forbidden" {
			t.Fatalf("bob manages the team's file: %v", err)
		}
		if _, err := w.svc.Copy(w.ctx, w.bob.Principal, []string{w.contract}, mine.ID, ""); err != nil {
			t.Fatalf("copy: %v", err)
		}
		if _, err := w.svc.Move(w.ctx, w.alice.Principal, []string{w.contract}, mine.ID, core.ConflictRename); err != nil {
			t.Fatalf("a manager moves it: %v", err)
		}
	})

	t.Run("a locked folder", func(t *testing.T) {
		w := setup(t)
		docs := w.mkdir(w.alice, w.alice.rootID, "Docs")
		w.grant(w.alice, docs.ID, core.SubjectUser, w.bob.UserID, core.GrantManager)
		for _, dest := range []string{docs.ID, w.team} {
			trap := w.mkdir(w.bob, w.bob.rootID, "Trap")
			w.lock(w.bob, trap.ID)
			if err := move(w, w.bob, trap.ID, dest); code(err) != "forbidden" {
				t.Fatalf("bob brought a password into somebody else's files: %v", err)
			}
			if _, err := w.svc.RemoveNodeLock(w.ctx, w.bob.Principal, trap.ID, lockPw); err != nil {
				t.Fatal(err)
			}
			if err := move(w, w.bob, trap.ID, dest); err != nil {
				t.Fatalf("without the password: %v", err)
			}
		}
		own := w.mkdir(w.alice, w.alice.rootID, "Own")
		w.lock(w.alice, own.ID)
		if err := move(w, w.alice, own.ID, w.team); err != nil {
			t.Fatalf("a manager brings a locked folder: %v", err)
		}
	})
}

// TestTrashIsNotForViewers: someone who may only view an item could go on
// reading it by its address after it was moved to the trash.
func TestTrashIsNotForViewers(t *testing.T) {
	e := newEnv(t)
	alice, vera, ed := e.user("alice", core.RoleMember), e.user("vera", core.RoleMember), e.user("ed", core.RoleMember)
	dir := e.mkdir(alice, alice.rootID, "Docs")
	f := e.file(alice, dir.ID, "old.txt", "version one")
	e.grant(alice, dir.ID, core.SubjectUser, vera.UserID, core.GrantViewer)
	e.grant(alice, dir.ID, core.SubjectUser, ed.UserID, core.GrantEditor)
	if err := e.svc.Star(e.ctx, vera.Principal, f.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Trash(e.ctx, alice.Principal, []string{f.ID}); err != nil {
		t.Fatal(err)
	}
	for _, u := range []*user{alice, ed, vera} {
		want := ""
		if u == vera {
			want = "not_found"
		}
		_, r, err := e.svc.Open(e.ctx, u.Principal, f.ID, "")
		if err == nil {
			r.Close()
		}
		if code(err) != want {
			t.Errorf("open: %v, want %q", err, want)
		}
		if _, err := e.svc.Get(e.ctx, u.Principal, f.ID); code(err) != want {
			t.Errorf("get: %v, want %q", err, want)
		}
		if _, err := e.svc.Versions(e.ctx, u.Principal, f.ID); code(err) != want {
			t.Errorf("versions: %v, want %q", err, want)
		}
	}
	if err := e.svc.Star(e.ctx, vera.Principal, f.ID, false); err != nil {
		t.Errorf("take the star off: %v", err)
	}
}

// TestMessagesKeepLockedNames: the answers to calls with the id of an item in
// a locked folder named it.
func TestMessagesKeepLockedNames(t *testing.T) {
	e := newLockEnv(t)
	alice, bob := session(e.user("alice", core.RoleMember), "ses_a"), session(e.user("bob", core.RoleMember), "ses_b")
	dir := e.mkdir(alice, alice.rootID, "Vault")
	f := e.upload(alice, dir.ID, "zebra.txt", "x")
	e.grant(alice, dir.ID, core.SubjectUser, bob.UserID, core.GrantEditor)
	e.lock(alice, dir.ID)
	calls := map[string]func() error{
		"purge":  func() error { return e.svc.Purge(e.ctx, bob.Principal, []string{f.ID}) },
		"unlock": func() error { _, err := e.svc.RemoveNodeLock(e.ctx, bob.Principal, f.ID, lockPw); return err },
		"lock": func() error {
			_, err := e.svc.SetNodeLock(e.ctx, bob.Principal, f.ID, core.LockInput{Password: lockPw})
			return err
		},
		"grant": func() error {
			_, err := e.svc.SetGrant(e.ctx, bob.Principal, f.ID, core.GrantInput{SubjectType: core.SubjectUser, SubjectID: bob.UserID, Role: core.GrantViewer})
			return err
		},
		"restore": func() error { _, err := e.svc.Restore(e.ctx, bob.Principal, []string{f.ID}); return err },
	}
	check := func(when string) {
		t.Helper()
		for name, call := range calls {
			err := call()
			if err == nil {
				t.Errorf("%s: %s worked", when, name)
			} else if ce := core.AsError(err); strings.Contains(err.Error(), "zebra") || ce != nil && strings.Contains(ce.Message, "zebra") {
				t.Errorf("%s: %s names the file: %v", when, name, err)
			}
		}
	}
	check("live")
	if err := e.svc.Trash(e.ctx, alice.Principal, []string{dir.ID}); err != nil {
		t.Fatal(err)
	}
	check("in the trash")
}
