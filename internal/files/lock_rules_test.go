package files

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"fileparcel/internal/core"
	"fileparcel/internal/crypt"
)

func (e *lockEnv) wrappedOf(id string) []byte {
	e.t.Helper()
	var w []byte
	if err := e.db.QueryRow(e.ctx, `SELECT wrapped_dek FROM blobs WHERE id = ?`, e.blobOf(id)).Scan(&w); err != nil {
		e.t.Fatal(err)
	}
	return w
}

// left counts the values that are still somewhere in the database file or
// its write-ahead log.
func (e *lockEnv) left(values [][]byte) int {
	e.t.Helper()
	n := 0
	files := [][]byte{readFileIfAny(e.t, e.db.Path()), readFileIfAny(e.t, e.db.Path()+"-wal")}
	for _, v := range values {
		if len(v) == 0 {
			e.t.Fatal("nothing to look for")
		}
		if bytes.Contains(files[0], v) || bytes.Contains(files[1], v) {
			n++
		}
	}
	return n
}

// goneSoon waits for the background checkpoint.
func (e *lockEnv) goneSoon(what string, values [][]byte) {
	e.t.Helper()
	n := e.left(values)
	for i := 0; n > 0 && i < 150; i++ {
		time.Sleep(100 * time.Millisecond)
		n = e.left(values)
	}
	if n > 0 {
		e.t.Errorf("%s: %d of %d old keys are still on the disk", what, n, len(values))
	}
}

// TestLockLeavesNoKeysBehind: every way into a lock takes the server's own
// key out of the database file and its write-ahead log, also with many files
// (whose rows move between pages) and while somebody is reading.
func TestLockLeavesNoKeysBehind(t *testing.T) {
	e := newLockEnv(t)
	u := session(e.user("uma", core.RoleMember), "ses_1")
	dir := e.mkdir(u, u.rootID, "D")
	var keys [][]byte
	for i := range 300 {
		keys = append(keys, e.wrappedOf(e.upload(u, dir.ID, fmt.Sprintf("f%03d.txt", i), fmt.Sprintf("content %d", i)).ID))
	}
	if n := e.left(keys); n != len(keys) {
		t.Fatalf("only %d of %d keys found before the lock: this test looks in the wrong place", n, len(keys))
	}
	e.lock(u, dir.ID)
	if n := e.left(keys); n != 0 {
		t.Errorf("a folder of %d files: %d old keys are still on the disk", len(keys), n)
	}

	var ids []string
	keys = nil
	for i := range 50 {
		f := e.upload(u, u.rootID, fmt.Sprintf("m%03d.txt", i), fmt.Sprintf("moved %d", i))
		ids, keys = append(ids, f.ID), append(keys, e.wrappedOf(f.ID))
	}
	if _, err := e.svc.Move(e.ctx, u.Principal, ids, dir.ID, ""); err != nil {
		t.Fatal(err)
	}
	e.goneSoon("files moved into a locked folder", keys)

	w, err := e.store.Create(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte("straight into the locked folder"))
	info, err := w.Commit(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	var key []byte
	if err := e.db.QueryRow(e.ctx, `SELECT wrapped_dek FROM blobs WHERE id = ?`, info.ID).Scan(&key); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.CommitFile(e.ctx, u.Principal, dir.ID, "new.txt", info, core.FileMeta{}, core.ConflictFail); err != nil {
		t.Fatal(err)
	}
	e.goneSoon("a file uploaded into a locked folder", [][]byte{key})

	p := e.upload(u, u.rootID, "p.txt", "copied into the lock, then deleted outside")
	key = e.wrappedOf(p.ID)
	if _, err := e.svc.Copy(e.ctx, u.Principal, []string{p.ID}, dir.ID, ""); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Trash(e.ctx, u.Principal, []string{p.ID}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Purge(e.ctx, u.Principal, []string{p.ID}); err != nil {
		t.Fatal(err)
	}
	e.goneSoon("the last unlocked copy deleted", [][]byte{key})

	// The private key sealed with the old password.
	var sealed string
	if err := e.db.QueryRow(e.ctx, `SELECT private_key_enc FROM node_locks WHERE node_id = ?`, dir.ID).Scan(&sealed); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.UpdateNodeLock(e.ctx, u.Principal, dir.ID, core.LockUpdate{Password: lockPw, NewPassword: "another-harbour-77"}); err != nil {
		t.Fatal(err)
	}
	e.goneSoon("the password changed", [][]byte{[]byte(sealed)})

	// Somebody is in the middle of a query: locking does not wait for them,
	// and the log is emptied once they are done.
	f := e.upload(u, u.rootID, "f.txt", "ffff")
	key = e.wrappedOf(f.ID)
	tx, err := e.db.Reader().BeginTx(e.ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	var n int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM nodes`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	e.lock(u, f.ID)
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("locking waited %v for a reader", d)
	}
	_ = tx.Rollback()
	e.goneSoon("locked during a query", [][]byte{key})
	e.checkInvariant()
}

// TestLockOldPasswordRace: whoever knows only the old password cannot use a
// change in progress to keep the files open or to take the password off.
func TestLockOldPasswordRace(t *testing.T) {
	e := newLockEnv(t)
	// Slow enough for the change to happen while a password is checked.
	crypt.PasswordParams = crypt.Argon2Params{MemoryKiB: 8192, Time: 2, Threads: 1, SaltLen: 16, KeyLen: 32}
	u := session(e.user("uma", core.RoleMember), "ses_1")
	other := session(u, "ses_2")
	f := e.upload(u, u.rootID, "f.txt", "ffff")
	e.lock(u, f.ID)
	pw := lockPw
	for round := range 12 {
		next := fmt.Sprintf("another-harbour-%d", round)
		stop := make(chan struct{})
		var wg sync.WaitGroup
		for range 3 {
			wg.Go(func() {
				for {
					select {
					case <-stop:
						return
					default:
					}
					if _, err := e.svc.OpenNodeLock(e.ctx, other.Principal, f.ID, pw); err != nil {
						return
					}
				}
			})
		}
		time.Sleep(time.Duration(5+round) * time.Millisecond)
		if _, err := e.svc.UpdateNodeLock(e.ctx, u.Principal, f.ID, core.LockUpdate{Password: core.Secret(pw), NewPassword: core.Secret(next)}); err != nil {
			t.Fatal(err)
		}
		close(stop)
		wg.Wait()
		if _, err := e.read(other, f.ID); code(err) != "node_locked" {
			t.Fatalf("round %d: the old password still opens the file after the change: %v", round, err)
		}
		e.clock.Advance(11 * time.Minute) // the limit on wrong passwords
		pw = next
	}
	for round := range 12 {
		g := e.upload(u, u.rootID, fmt.Sprintf("g%d.txt", round), "gggg")
		e.lock(u, g.ID)
		changed := make(chan error, 1)
		go func() {
			_, err := e.svc.UpdateNodeLock(e.ctx, u.Principal, g.ID, core.LockUpdate{Password: lockPw, NewPassword: "another-harbour-77"})
			changed <- err
		}()
		time.Sleep(time.Duration(round) * 2 * time.Millisecond)
		_, removed := e.svc.RemoveNodeLock(e.ctx, other.Principal, g.ID, lockPw)
		if err := <-changed; err == nil && removed == nil {
			t.Fatalf("round %d: the lock was removed with the old password after the change", round)
		}
		e.clock.Advance(11 * time.Minute)
	}
}

// TestLockIdleIsUse: only opening the content keeps a lock open; looking at
// the folder around it does not.
func TestLockIdleIsUse(t *testing.T) {
	e := newLockEnv(t)
	u := session(e.user("uma", core.RoleMember), "ses_1")
	f := e.upload(u, u.rootID, "f.txt", "ffff")
	e.lock(u, f.ID)
	for range 4 { // reading does
		e.clock.Advance(25 * time.Minute)
		e.wantRead(u, f.ID, "ffff")
	}
	for range 2 {
		e.clock.Advance(20 * time.Minute)
		if _, err := e.svc.List(e.ctx, u.Principal, u.rootID, core.ListQuery{}); err != nil {
			t.Fatal(err)
		}
		if _, err := e.svc.Get(e.ctx, u.Principal, f.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := e.svc.NodeLock(e.ctx, u.Principal, f.ID); err != nil {
			t.Fatal(err)
		}
	}
	_, err := e.read(u, f.ID)
	e.wantLocked("40 minutes after the last use", err)
}

// TestWhoMayLock: setting, changing and removing a password takes what
// deleting for good takes. In somebody's own files that is they alone, so
// that nobody else can shut them out; in a group its managers and the
// administrators.
func TestWhoMayLock(t *testing.T) {
	e := newLockEnv(t)
	owner := session(e.user("olga", core.RoleMember), "ses_o")
	mgr := session(e.user("mike", core.RoleMember), "ses_m")
	admin := session(e.user("ada", core.RoleAdmin), "ses_a")
	dir := e.mkdir(owner, owner.rootID, "Shared")
	f := e.upload(owner, dir.ID, "thesis.txt", "ten years")
	if _, err := e.svc.SetGrant(e.ctx, owner.Principal, dir.ID, core.GrantInput{SubjectType: core.SubjectUser,
		SubjectID: mgr.UserID, Role: core.GrantManager}); err != nil {
		t.Fatal(err)
	}
	canLock := func(p *user, id string) bool {
		t.Helper()
		n, err := e.svc.Get(e.ctx, p.Principal, id)
		if err != nil {
			t.Fatal(err)
		}
		return n.CanLock
	}
	refused := func(p *user, id string) {
		t.Helper()
		if _, err := e.svc.SetNodeLock(e.ctx, p.Principal, id, core.LockInput{Password: lockPw}); code(err) != "forbidden" {
			t.Errorf("%s sets a password on somebody else's files: %v", p.Username, err)
		}
		if canLock(p, id) {
			t.Errorf("can_lock is set for %s", p.Username)
		}
	}
	for _, p := range []*user{mgr, admin} {
		refused(p, dir.ID)
		refused(p, f.ID)
	}
	if !canLock(owner, dir.ID) || canLock(owner, owner.rootID) {
		t.Error("can_lock of the owner: want the folder and not the root")
	}
	e.lock(owner, dir.ID)
	for _, p := range []*user{mgr, admin} {
		if _, err := e.svc.UpdateNodeLock(e.ctx, p.Principal, dir.ID, core.LockUpdate{Password: lockPw, NewPassword: "another-harbour-77"}); code(err) != "forbidden" {
			t.Errorf("%s changes the owner's password: %v", p.Username, err)
		}
		if _, err := e.svc.RemoveNodeLock(e.ctx, p.Principal, dir.ID, lockPw); code(err) != "forbidden" {
			t.Errorf("%s removes the owner's password: %v", p.Username, err)
		}
	}
	// Knowing it is enough to read, as before.
	if _, err := e.svc.OpenNodeLock(e.ctx, mgr.Principal, dir.ID, lockPw); err != nil {
		t.Fatal(err)
	}
	e.wantRead(mgr, f.ID, "ten years")
	if _, err := e.svc.RemoveNodeLock(e.ctx, owner.Principal, dir.ID, lockPw); err != nil {
		t.Fatal(err)
	}

	gid, _, root := e.group("Team")
	e.member(gid, owner, core.GroupRoleMember)
	e.member(gid, mgr, core.GroupRoleManager)
	shared := e.mkdir(owner, root, "Plans")
	refused(owner, shared.ID)
	for _, p := range []*user{mgr, admin} {
		if !canLock(p, shared.ID) {
			t.Errorf("can_lock is not set for %s in a group", p.Username)
		}
		e.lock(p, shared.ID)
		if _, err := e.svc.RemoveNodeLock(e.ctx, p.Principal, shared.ID, lockPw); err != nil {
			t.Fatal(err)
		}
	}
}

// TestLockSizeLimit: the limit is for putting a password on; a folder that
// grew past it can still be unlocked.
func TestLockSizeLimit(t *testing.T) {
	e := newLockEnv(t)
	old := maxLockVersions
	maxLockVersions = 5
	t.Cleanup(func() { maxLockVersions = old })
	u := session(e.user("uma", core.RoleMember), "ses_1")
	dir := e.mkdir(u, u.rootID, "D")
	for i := range 5 {
		e.upload(u, dir.ID, fmt.Sprintf("a%d", i), "x")
	}
	e.lock(u, dir.ID)
	for i := range 5 {
		e.upload(u, dir.ID, fmt.Sprintf("b%d", i), "x")
	}
	if _, err := e.svc.RemoveNodeLock(e.ctx, u.Principal, dir.ID, lockPw); err != nil {
		t.Fatalf("remove: %v", err)
	}
	e.checkInvariant()
	if _, err := e.svc.SetNodeLock(e.ctx, u.Principal, dir.ID, core.LockInput{Password: lockPw}); code(err) != "too_large" {
		t.Fatalf("a password for 10 files: %v", err)
	}
}

// TestVerifyLockedBlob: the content of a locked file cannot be checked
// without its password, but a missing or cut-off file is noticed.
func TestVerifyLockedBlob(t *testing.T) {
	e := newLockEnv(t)
	u := session(e.user("uma", core.RoleMember), "ses_1")
	var ids []string
	for _, name := range []string{"whole.txt", "cut.txt", "gone.txt"} {
		f := e.upload(u, u.rootID, name, strings.Repeat(name, 10_000))
		e.lock(u, f.ID)
		ids = append(ids, e.blobOf(f.ID))
	}
	if err := filepath.WalkDir(e.env.Home.Dir(), func(p string, _ fs.DirEntry, err error) error {
		switch filepath.Base(p) {
		case ids[1]:
			return os.Truncate(p, 100)
		case ids[2]:
			return os.Remove(p)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.store.Verify(e.ctx, ids[0]); !errors.Is(err, core.ErrNodeLocked) {
		t.Errorf("a whole locked file: %v", err)
	}
	for _, id := range ids[1:] {
		if err := e.store.Verify(e.ctx, id); err == nil || errors.Is(err, core.ErrNodeLocked) {
			t.Errorf("a damaged locked file counts as fine: %v", err)
		}
	}
}
