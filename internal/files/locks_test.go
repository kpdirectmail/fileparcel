package files

import (
	"archive/zip"
	"bytes"
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"fileparcel/internal/blobstore"
	"fileparcel/internal/core"
	"fileparcel/internal/crypt"
	"fileparcel/internal/db"
	"fileparcel/internal/events"
	"fileparcel/internal/home"
	"fileparcel/internal/keys"
)

const lockPw = "violet-harbour-19"

// lockEnv is a files service on the real key service and blob store, so
// that these tests exercise the encryption and not a double of it.
type lockEnv struct {
	*testEnv
	keys  *keys.Service
	store *blobstore.Service
}

func newLockEnv(t *testing.T) *lockEnv {
	t.Helper()
	old := crypt.PasswordParams
	crypt.PasswordParams = crypt.Argon2Params{MemoryKiB: 64, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32}
	t.Cleanup(func() { crypt.PasswordParams = old })
	ctx := context.Background()
	h, err := home.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := h.EnsureLayout(); err != nil {
		t.Fatal(err)
	}
	d, err := db.Open(filepath.Join(t.TempDir(), "fp.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	if _, err := d.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	clock := &testClock{t: time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)}
	e := &testEnv{t: t, ctx: ctx, db: d, clock: clock, settings: &fakeSettings{m: map[string]any{}}, audit: &fakeAudit{},
		jobs: &fakeJobs{kinds: map[string]core.JobFunc{}, opts: map[string]core.JobOptions{}, schedules: map[string]string{}}}
	e.settings.set(settingAdminAccess, true)
	e.settings.set("storage.cipher", "auto")
	e.settings.set("storage.fsync", "off")
	e.env = &core.Env{Home: h, DB: d, Log: slog.New(slog.DiscardHandler), Clock: clock, Bus: events.New(),
		Settings: e.settings, Audit: e.audit}
	ks, err := keys.Open(e.env)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ks.Init(ctx, false, nil); err != nil {
		t.Fatal(err)
	}
	e.env.Keys = ks
	bs, err := blobstore.New(e.env)
	if err != nil {
		t.Fatal(err)
	}
	if e.svc, err = New(e.env, bs, e.jobs); err != nil {
		t.Fatal(err)
	}
	return &lockEnv{testEnv: e, keys: ks, store: bs}
}

// session gives u a browser session of its own (what opened locks belong to).
func session(u *user, id string) *user {
	c := *u
	c.Principal = u.Principal.Clone()
	c.SessionID = id
	return &c
}

func (e *lockEnv) put(p *user, parent, rel, data string, c core.ConflictPolicy) (*core.Node, error) {
	e.t.Helper()
	w, err := e.store.Create(e.ctx)
	if err != nil {
		e.t.Fatal(err)
	}
	if _, err := io.WriteString(w, data); err != nil {
		e.t.Fatal(err)
	}
	info, err := w.Commit(e.ctx)
	if err != nil {
		e.t.Fatal(err)
	}
	return e.svc.CommitFile(e.ctx, p.Principal, parent, rel, info, core.FileMeta{}, c)
}

func (e *lockEnv) upload(p *user, parent, rel, data string) *core.Node {
	e.t.Helper()
	n, err := e.put(p, parent, rel, data, core.ConflictFail)
	if err != nil {
		e.t.Fatalf("upload %q: %v", rel, err)
	}
	return n
}

func (e *lockEnv) read(p *user, id string) (string, error) {
	_, r, err := e.svc.Open(e.ctx, p.Principal, id, "")
	if err != nil {
		return "", err
	}
	defer r.Close()
	b, err := io.ReadAll(r)
	return string(b), err
}

func (e *lockEnv) wantRead(p *user, id, want string) {
	e.t.Helper()
	if got, err := e.read(p, id); err != nil || got != want {
		e.t.Fatalf("read %s: %q %v, want %q", id, got, err, want)
	}
}

func (e *lockEnv) wantLocked(what string, err error) {
	e.t.Helper()
	if code(err) != "node_locked" {
		e.t.Fatalf("%s: %v, want node_locked", what, err)
	}
}

func (e *lockEnv) lock(p *user, id string) *core.Node {
	e.t.Helper()
	n, err := e.svc.SetNodeLock(e.ctx, p.Principal, id, core.LockInput{Password: lockPw, Hint: "the harbour"})
	if err != nil {
		e.t.Fatalf("lock: %v", err)
	}
	return n
}

func (e *lockEnv) blobOf(id string) string {
	e.t.Helper()
	var b string
	if err := e.db.QueryRow(e.ctx, `SELECT v.blob_id FROM nodes n JOIN file_versions v ON v.id = n.version_id WHERE n.id = ?`, id).Scan(&b); err != nil {
		e.t.Fatal(err)
	}
	return b
}

// checkInvariant verifies, for every blob, that the server holds a key of
// its own exactly when an unlocked file uses it, that every covering lock has
// a sealed key and no other, and that locked rows show no content hash or
// thumbnail.
func (e *lockEnv) checkInvariant() {
	e.t.Helper()
	for what, q := range map[string]string{
		"a locked-only blob the server can read": `SELECT COUNT(*) FROM blobs b WHERE length(b.wrapped_dek) > 0
			AND EXISTS (SELECT 1 FROM file_versions v WHERE v.blob_id = b.id)
			AND NOT EXISTS (SELECT 1 FROM file_versions v JOIN nodes n ON n.id = v.node_id WHERE v.blob_id = b.id AND n.lock_id IS NULL)`,
		"an unlocked file without a key": `SELECT COUNT(*) FROM file_versions v JOIN nodes n ON n.id = v.node_id JOIN blobs b ON b.id = v.blob_id
			WHERE n.lock_id IS NULL AND length(b.wrapped_dek) = 0`,
		"a locked file without a sealed key": `SELECT COUNT(*) FROM file_versions v JOIN nodes n ON n.id = v.node_id
			WHERE n.lock_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM blob_locks bl WHERE bl.blob_id = v.blob_id AND bl.lock_id = n.lock_id)`,
		"a stale sealed key": `SELECT COUNT(*) FROM blob_locks bl WHERE NOT EXISTS (SELECT 1 FROM file_versions v JOIN nodes n ON n.id = v.node_id
			WHERE v.blob_id = bl.blob_id AND n.lock_id = bl.lock_id)`,
		"a content hash of a locked version":           `SELECT COUNT(*) FROM file_versions v JOIN nodes n ON n.id = v.node_id WHERE n.lock_id IS NOT NULL AND v.content_hash IS NOT NULL`,
		"a content hash or thumbnail of a locked node": `SELECT COUNT(*) FROM nodes WHERE lock_id IS NOT NULL AND (content_hash IS NOT NULL OR thumb_blob_id IS NOT NULL)`,
		"an unlocked version without a hash":           `SELECT COUNT(*) FROM file_versions v JOIN nodes n ON n.id = v.node_id WHERE n.lock_id IS NULL AND v.content_hash IS NULL`,
		"a content hash of a locked-only blob":         `SELECT COUNT(*) FROM blobs b WHERE length(b.wrapped_dek) = 0 AND b.content_hash IS NOT NULL`,
		"a node whose lock is not its folder's": `SELECT COUNT(*) FROM nodes n JOIN nodes p ON p.id = n.parent_id WHERE
			p.lock_id IS NOT NULL AND n.lock_id IS NOT p.lock_id`,
		"a node with a lock that is gone":                             `SELECT COUNT(*) FROM nodes n WHERE n.lock_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM node_locks l WHERE l.id = n.lock_id)`,
		"a locked-only blob without its date, or an open one with it": `SELECT COUNT(*) FROM blobs WHERE (length(wrapped_dek) = 0) <> (locked_at IS NOT NULL)`,
	} {
		if n := e.count(q); n != 0 {
			e.t.Fatalf("invariant: %d × %s", n, what)
		}
	}
}

// TestLockFolder: the whole life of a password on a folder that was uploaded
// before — nobody opens the content without it, not even an administrator or
// the server itself; with it, everything works; removing it restores all.
func TestLockFolder(t *testing.T) {
	e := newLockEnv(t)
	owner := session(e.user("olga", core.RoleMember), "ses_o1")
	other := session(owner, "ses_o2") // the same account on another device
	admin := session(e.user("adam", core.RoleAdmin), "ses_a")
	dir := e.mkdir(owner, owner.rootID, "Papers")
	sub := e.mkdir(owner, dir.ID, "Deep")
	doc := e.upload(owner, sub.ID, "plan.txt", "the secret plan")
	open := e.upload(owner, owner.rootID, "open.txt", "public words")
	e.wantRead(admin, doc.ID, "the secret plan") // admins open everything …

	n := e.lock(owner, dir.ID)
	if !n.Locked || !n.LockOpen || n.LockID == "" || n.ChildCount == nil {
		t.Fatalf("locked node %+v", n)
	}
	e.checkInvariant()
	e.wantRead(owner, doc.ID, "the secret plan") // the session that locked it has it open
	e.wantRead(owner, open.ID, "public words")

	// … except this. The other device and the admin see the folder, nothing in it.
	for _, p := range []*user{other, admin} {
		_, err := e.read(p, doc.ID)
		e.wantLocked("read", err)
		_, err = e.svc.List(e.ctx, p.Principal, dir.ID, core.ListQuery{})
		e.wantLocked("list", err)
		_, err = e.svc.Get(e.ctx, p.Principal, sub.ID)
		e.wantLocked("get inside", err)
		_, err = e.svc.Versions(e.ctx, p.Principal, doc.ID)
		e.wantLocked("versions", err)
		_, err = e.svc.Stats(e.ctx, p.Principal, dir.ID)
		e.wantLocked("stats", err)
		_, err = e.svc.Mkdir(e.ctx, p.Principal, dir.ID, "New")
		e.wantLocked("mkdir", err)
		_, err = e.svc.Copy(e.ctx, p.Principal, []string{dir.ID}, p.rootID, "")
		e.wantLocked("copy", err)
		_, err = e.svc.Move(e.ctx, p.Principal, []string{sub.ID}, p.rootID, "")
		e.wantLocked("move out", err)
		_, err = e.svc.CreateArchiveTicket(e.ctx, p.Principal, "", core.ArchiveInput{NodeIDs: []string{dir.ID}})
		e.wantLocked("archive", err)
		_, err = e.svc.Authorize(e.ctx, p.Principal, dir.ID, core.PermEdit)
		e.wantLocked("start an upload", err)
		_, err = e.svc.Rename(e.ctx, p.Principal, doc.ID, "x.txt")
		e.wantLocked("rename inside", err)
		e.wantLocked("trash inside", e.svc.Trash(e.ctx, p.Principal, []string{doc.ID}))
		g, err := e.svc.Get(e.ctx, p.Principal, dir.ID)
		if err != nil || !g.Locked || g.LockOpen || g.ChildCount != nil {
			t.Fatalf("the locked folder itself: %+v %v", g, err)
		}
		// A folder around it is refused as a whole.
		_, err = e.svc.CreateArchiveTicket(e.ctx, p.Principal, "", core.ArchiveInput{NodeIDs: []string{owner.rootID}})
		e.wantLocked("archive around it", err)
	}
	// Names inside do not show up anywhere.
	if got := e.search(other, core.SearchQuery{Q: "plan"}); len(got) != 0 {
		t.Fatalf("search finds %v", got)
	}
	if got := e.search(owner, core.SearchQuery{Q: "plan"}); len(got) != 1 {
		t.Fatalf("search in the open session: %v", got)
	}
	rec, err := e.svc.Recent(e.ctx, other.Principal, 10)
	if err != nil || len(rec) != 1 || rec[0].ID != open.ID {
		t.Fatalf("recent: %v %v", rec, err)
	}

	// The server itself cannot: no key in the database opens the blob.
	blob := e.blobOf(doc.ID)
	_, err = e.store.Open(e.ctx, blob)
	e.wantLocked("blob store", err)
	e.wantLocked("verify", e.store.Verify(e.ctx, blob))
	if _, _, err := e.svc.OpenSys(e.ctx, doc.ID); code(err) != "not_found" {
		t.Fatalf("system open: %v", err)
	}
	page, err := e.svc.ListSys(e.ctx, owner.rootID, core.ListQuery{})
	if err != nil || len(page.Items) != 1 || page.Items[0].ID != open.ID {
		t.Fatalf("public listing shows %+v %v", page.Items, err)
	}

	// Wrong password, then the right one.
	if _, err := e.svc.OpenNodeLock(e.ctx, other.Principal, doc.ID, "violet-harbour-20"); code(err) != "invalid" && code(err) != "validation" {
		t.Fatalf("wrong password: %v", err)
	}
	if e.audit.count(core.ActFileLockFail) != 1 {
		t.Fatal("wrong password not audited")
	}
	l, err := e.svc.OpenNodeLock(e.ctx, other.Principal, doc.ID, lockPw)
	if err != nil || !l.Open || l.NodeID != dir.ID || l.Hint != "the harbour" {
		t.Fatalf("open: %+v %v", l, err)
	}
	e.wantRead(other, doc.ID, "the secret plan")
	_, err = e.read(admin, doc.ID) // … for that session only
	e.wantLocked("admin after another session opened it", err)

	// Files added while it is open are locked too, and so are new versions.
	added := e.upload(other, dir.ID, "More/notes.txt", "more")
	if _, err := e.put(other, sub.ID, "plan.txt", "plan b", core.ConflictReplace); err != nil {
		t.Fatal(err)
	}
	e.checkInvariant()
	e.wantRead(owner, added.ID, "more")
	e.wantRead(owner, doc.ID, "plan b")
	vs, err := e.svc.Versions(e.ctx, owner.Principal, doc.ID)
	if err != nil || len(vs) != 2 {
		t.Fatalf("versions %v %v", vs, err)
	}
	if _, err := e.svc.RestoreVersion(e.ctx, owner.Principal, doc.ID, vs[1].ID); err != nil {
		t.Fatal(err)
	}
	e.checkInvariant()
	e.wantRead(owner, doc.ID, "the secret plan")

	// Closing it, and closing by itself.
	if err := e.svc.CloseNodeLock(e.ctx, other.Principal, dir.ID); err != nil {
		t.Fatal(err)
	}
	_, err = e.read(other, doc.ID)
	e.wantLocked("after closing", err)
	e.clock.Advance(20 * time.Minute)
	e.wantRead(owner, doc.ID, "the secret plan") // used: another idle period
	e.clock.Advance(20 * time.Minute)
	e.wantRead(owner, doc.ID, "the secret plan")
	e.clock.Advance(31 * time.Minute)
	_, err = e.read(owner, doc.ID)
	e.wantLocked("after the idle time", err)

	// Removing the password needs it, and gives everything back.
	if _, err := e.svc.RemoveNodeLock(e.ctx, admin.Principal, dir.ID, "not the password"); err == nil {
		t.Fatal("removed with a wrong password")
	}
	n, err = e.svc.RemoveNodeLock(e.ctx, owner.Principal, dir.ID, lockPw)
	if err != nil || n.LockID != "" || n.Locked {
		t.Fatalf("remove: %+v %v", n, err)
	}
	e.checkInvariant()
	if c := e.count(`SELECT (SELECT COUNT(*) FROM node_locks) + (SELECT COUNT(*) FROM blob_locks)`); c != 0 {
		t.Fatalf("%d lock rows left", c)
	}
	e.wantRead(admin, doc.ID, "the secret plan")
	if err := e.store.Verify(e.ctx, blob); err != nil {
		t.Fatalf("verify after removing the lock: %v", err)
	}
}

// TestLockOlderBackups: a lock counts the backups that were made while the
// server could still open its content, and forgets them when it is removed.
func TestLockOlderBackups(t *testing.T) {
	e := newLockEnv(t)
	u := session(e.user("uma", core.RoleMember), "ses_1")
	backup := func(id, state string) {
		t.Helper()
		if _, err := e.db.Exec(e.ctx, `INSERT INTO backups (id, scope, state, file_name, encryption, "trigger", created_at)
			VALUES (?, 'metadata', ?, ?, 'x25519', 'schedule', ?)`, id, state, id, db.Ms(e.clock.Now())); err != nil {
			t.Fatal(err)
		}
		e.clock.Advance(time.Hour)
	}
	want := func(what, node string, n int) {
		t.Helper()
		l, err := e.svc.NodeLock(e.ctx, u.Principal, node)
		if err != nil || l.OlderBackups != n {
			t.Fatalf("%s: %+v %v, want %d older backups", what, l, err, n)
		}
	}
	lockedAt := func(node string) int64 {
		t.Helper()
		return e.count(`SELECT COALESCE(b.locked_at, 0) FROM blobs b WHERE b.id = '` + e.blobOf(node) + `'`)
	}

	backup("bak_0", "ready") // before the file existed
	dir := e.mkdir(u, u.rootID, "Papers")
	doc := e.upload(u, dir.ID, "plan.txt", "the plan")
	e.clock.Advance(time.Hour)
	backup("bak_1", "ready")
	backup("bak_2", "failed")
	backup("bak_3", "ready")
	if at := lockedAt(doc.ID); at != 0 {
		t.Fatalf("locked_at %d before the lock", at)
	}
	e.lock(u, dir.ID)
	set := lockedAt(doc.ID)
	if set != db.Ms(e.clock.Now()) {
		t.Fatalf("locked_at %d", set)
	}
	e.clock.Advance(time.Hour)
	backup("bak_4", "ready") // holds only the locked form
	want("folder", dir.ID, 2)
	want("file inside", doc.ID, 2)

	// A new password changes no date; what is added later was never open.
	if _, err := e.svc.UpdateNodeLock(e.ctx, u.Principal, dir.ID, core.LockUpdate{Password: lockPw, NewPassword: "violet-harbour-21"}); err != nil {
		t.Fatal(err)
	}
	if at := lockedAt(doc.ID); at != set {
		t.Fatalf("locked_at moved from %d to %d", set, at)
	}
	e.upload(u, dir.ID, "later.txt", "written later")
	want("after an upload", dir.ID, 2)
	if _, err := e.svc.RemoveNodeLock(e.ctx, u.Principal, dir.ID, "violet-harbour-21"); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT COUNT(*) FROM blobs WHERE locked_at IS NOT NULL`); n != 0 {
		t.Fatalf("%d blobs still have locked_at", n)
	}
	if n := e.count(`SELECT COUNT(*) FROM blobs WHERE length(wrapped_dek) = 0`); n != 0 {
		t.Fatalf("%d blobs still locked", n)
	}
}

// TestLockSharedBlobs: copies share their content, so a lock on one of them
// must neither lock the other nor leave the server able to read the locked
// one once the other is gone.
func TestLockSharedBlobs(t *testing.T) {
	e := newLockEnv(t)
	u := session(e.user("uma", core.RoleMember), "ses_1")
	cold := session(u, "ses_2")
	a := e.upload(u, u.rootID, "a.txt", "shared words")
	dir := e.mkdir(u, u.rootID, "Copies")
	cp, err := e.svc.Copy(e.ctx, u.Principal, []string{a.ID}, dir.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	b := cp[0]
	if e.blobOf(a.ID) != e.blobOf(b.ID) {
		t.Fatal("the copy does not share the content")
	}
	e.lock(u, a.ID)
	e.checkInvariant()
	_, err = e.read(cold, a.ID)
	e.wantLocked("the locked copy", err)
	e.wantRead(cold, b.ID, "shared words")

	// A second lock on the other copy: now only passwords open the content.
	e.lock(u, dir.ID)
	e.checkInvariant()
	_, err = e.read(cold, b.ID)
	e.wantLocked("the second copy", err)
	e.wantRead(u, a.ID, "shared words")
	e.wantRead(u, b.ID, "shared words")

	// Purging one of them leaves the other as it is.
	if err := e.svc.Trash(e.ctx, u.Principal, []string{dir.ID}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Purge(e.ctx, u.Principal, []string{dir.ID}); err != nil {
		t.Fatal(err)
	}
	e.checkInvariant()
	e.wantRead(u, a.ID, "shared words")

	// Copying out of an open lock gives an ordinary file; purging that takes
	// the server's key away again.
	cp, err = e.svc.Copy(e.ctx, u.Principal, []string{a.ID}, u.rootID, "")
	if err != nil {
		t.Fatal(err)
	}
	e.checkInvariant()
	if cp[0].LockID != "" || cp[0].ContentHash == "" && e.count(`SELECT COUNT(*) FROM nodes WHERE id = ? AND content_hash IS NOT NULL`, cp[0].ID) != 1 {
		t.Fatalf("copy %+v", cp[0])
	}
	e.wantRead(cold, cp[0].ID, "shared words")
	if err := e.svc.Trash(e.ctx, u.Principal, []string{cp[0].ID}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.EmptyTrash(e.ctx, u.Principal); err != nil {
		t.Fatal(err)
	}
	e.checkInvariant()
	_, err = e.store.Open(e.ctx, e.blobOf(a.ID))
	e.wantLocked("the blob after its last unlocked copy is gone", err)
	e.wantRead(u, a.ID, "shared words")
}

// TestLockMoves: moving in, out and as a whole.
func TestLockMoves(t *testing.T) {
	e := newLockEnv(t)
	u := session(e.user("uma", core.RoleMember), "ses_1")
	cold := session(u, "ses_2")
	safe := e.mkdir(u, u.rootID, "Safe")
	plain := e.mkdir(u, u.rootID, "Plain")
	f := e.upload(u, plain.ID, "f.txt", "ffff")
	e.lock(u, safe.ID)

	_, err := e.svc.Move(e.ctx, cold.Principal, []string{f.ID}, safe.ID, "")
	e.wantLocked("move into a closed folder", err)
	if _, err := e.svc.Move(e.ctx, u.Principal, []string{f.ID}, safe.ID, ""); err != nil {
		t.Fatal(err)
	}
	e.checkInvariant()
	_, err = e.read(cold, f.ID)
	e.wantLocked("moved in", err)
	// The locked folder itself moves without its password and stays locked.
	if _, err := e.svc.Move(e.ctx, cold.Principal, []string{safe.ID}, plain.ID, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Rename(e.ctx, cold.Principal, safe.ID, "Safe 2"); err != nil {
		t.Fatal(err)
	}
	e.checkInvariant()
	_, err = e.read(cold, f.ID)
	e.wantLocked("after moving the folder", err)
	if _, err := e.svc.Move(e.ctx, u.Principal, []string{f.ID}, u.rootID, ""); err != nil {
		t.Fatal(err)
	}
	e.checkInvariant()
	e.wantRead(cold, f.ID, "ffff")

	// Locks do not nest, in either direction or by moving.
	inner := e.mkdir(u, safe.ID, "Inner")
	if _, err := e.svc.SetNodeLock(e.ctx, u.Principal, inner.ID, core.LockInput{Password: lockPw}); code(err) != "conflict" {
		t.Fatalf("lock inside a lock: %v", err)
	}
	if _, err := e.svc.SetNodeLock(e.ctx, u.Principal, plain.ID, core.LockInput{Password: lockPw}); code(err) != "conflict" {
		t.Fatalf("lock around a lock: %v", err)
	}
	if _, err := e.svc.SetNodeLock(e.ctx, u.Principal, u.rootID, core.LockInput{Password: lockPw}); err == nil {
		t.Fatal("locked a whole space")
	}
	second := e.mkdir(u, u.rootID, "Second")
	e.lock(u, second.ID)
	if _, err := e.svc.Move(e.ctx, u.Principal, []string{second.ID}, safe.ID, ""); code(err) != "conflict" {
		t.Fatalf("move a lock into a lock: %v", err)
	}
	e.checkInvariant()

	// An upload whose path leads into a closed folder is refused; one that was
	// started in the open folder finishes after it closed.
	_, err = e.put(cold, u.rootID, "Second/x.txt", "x", core.ConflictRename)
	e.wantLocked("upload into a closed subfolder", err)
	x := e.upload(cold, second.ID, "late.txt", "late")
	e.checkInvariant()
	e.wantRead(u, x.ID, "late")
	_, err = e.read(cold, x.ID)
	e.wantLocked("the finished upload", err)
	// A file-request visitor does not learn that the folder exists.
	visitor := *cold
	visitor.Principal = &core.Principal{UserID: u.UserID, Username: "uma", Role: core.RoleMember, Via: core.ViaShare, AuthLevel: core.AuthLevelFull}
	v, err := e.put(&visitor, u.rootID, "Second/x.txt", "from outside", core.ConflictRename)
	if err != nil || v.LockID != "" {
		t.Fatalf("visitor upload: %+v %v", v, err)
	}

	// Trash: the item inside cannot come back alone as a readable file.
	if err := e.svc.Trash(e.ctx, u.Principal, []string{x.ID}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Trash(e.ctx, cold.Principal, []string{second.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Restore(e.ctx, u.Principal, []string{x.ID}); code(err) != "conflict" {
		t.Fatalf("restore out of a locked folder: %v", err)
	}
	tr, err := e.svc.ListTrash(e.ctx, cold.Principal, core.ListQuery{})
	if err != nil || len(tr.Items) != 1 || tr.Items[0].ID != second.ID {
		t.Fatalf("trash of a session without the password: %+v %v", tr.Items, err)
	}
	if _, err := e.svc.Restore(e.ctx, cold.Principal, []string{second.ID}); err != nil {
		t.Fatal(err)
	}
	e.checkInvariant()
	// Emptying the trash works without the password.
	if err := e.svc.EmptyTrash(e.ctx, cold.Principal); err != nil {
		t.Fatal(err)
	}
	if e.count(`SELECT COUNT(*) FROM nodes WHERE id = ?`, x.ID) != 0 {
		t.Fatal("the item inside the locked folder survived the purge")
	}
	e.checkInvariant()
}

// TestLockArchive: a download as an archive carries only its ticket; the
// session's open locks apply to it.
func TestLockArchive(t *testing.T) {
	e := newLockEnv(t)
	u := session(e.user("uma", core.RoleMember), "ses_1")
	dir := e.mkdir(u, u.rootID, "Trip")
	e.upload(u, dir.ID, "a.txt", "aaaa")
	in := e.mkdir(u, dir.ID, "Private")
	e.upload(u, in.ID, "b.txt", "bbbb")
	e.lock(u, in.ID)
	tk, err := e.svc.CreateArchiveTicket(e.ctx, u.Principal, "", core.ArchiveInput{NodeIDs: []string{dir.ID}})
	if err != nil {
		t.Fatal(err)
	}
	at, err := e.svc.ConsumeArchiveTicket(e.ctx, tk)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := e.svc.WriteArchive(e.ctx, at, &buf); err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, f := range zr.File {
		if r, err := f.Open(); err == nil {
			b, _ := io.ReadAll(r)
			got[f.Name] = string(b)
		}
	}
	if got["Trip/a.txt"] != "aaaa" || got["Trip/Private/b.txt"] != "bbbb" {
		t.Fatalf("archive %v", got)
	}
	// The ticket of a session that lost the lock before the download fails.
	tk, err = e.svc.CreateArchiveTicket(e.ctx, u.Principal, "", core.ArchiveInput{NodeIDs: []string{dir.ID}})
	if err != nil {
		t.Fatal(err)
	}
	e.svc.ForgetLocks(u.Principal)
	if at, err = e.svc.ConsumeArchiveTicket(e.ctx, tk); err != nil {
		t.Fatal(err)
	}
	buf.Reset()
	e.wantLocked("archive after sign-out", e.svc.WriteArchive(e.ctx, at, &buf))
	if buf.Len() != 0 {
		t.Fatalf("%d bytes were written", buf.Len())
	}
}

// TestLockPasswordRules: who may lock, password checks, changing it, and the
// limit on wrong ones.
func TestLockPasswordRules(t *testing.T) {
	e := newLockEnv(t)
	boss := session(e.user("boss", core.RoleMember), "ses_b")
	mem := session(e.user("mem", core.RoleMember), "ses_m")
	admin := session(e.user("adam", core.RoleAdmin), "ses_a")
	gid, _, root := e.group("Design")
	e.member(gid, boss, core.GroupRoleManager)
	e.member(gid, mem, core.GroupRoleMember)
	dir := e.mkdir(mem, root, "Specs")
	f := e.upload(mem, dir.ID, "spec.txt", "spec")

	if _, err := e.svc.SetNodeLock(e.ctx, mem.Principal, dir.ID, core.LockInput{Password: lockPw}); code(err) != "forbidden" {
		t.Fatalf("a plain member locked a team folder: %v", err)
	}
	for _, bad := range []string{"", "short", "password123", "aaaaaaaaaa", "line\nbreak99", strings.Repeat("xy3$", 100)} {
		if _, err := e.svc.SetNodeLock(e.ctx, boss.Principal, dir.ID, core.LockInput{Password: core.Secret(bad)}); err == nil {
			t.Fatalf("accepted the password %q", bad)
		}
	}
	if _, err := e.svc.SetNodeLock(e.ctx, boss.Principal, dir.ID, core.LockInput{Password: lockPw, Hint: "it is " + lockPw}); err == nil {
		t.Fatal("accepted a hint that holds the password")
	}
	e.lock(boss, dir.ID) // a group manager may
	_, err := e.read(mem, f.ID)
	e.wantLocked("member without the password", err)
	if _, err := e.svc.OpenNodeLock(e.ctx, mem.Principal, dir.ID, lockPw); err != nil {
		t.Fatal(err)
	}
	e.wantRead(mem, f.ID, "spec")

	// Changing it closes every other session.
	const next = "amber-lantern-52"
	if _, err := e.svc.UpdateNodeLock(e.ctx, mem.Principal, dir.ID, core.LockUpdate{Password: lockPw, NewPassword: next}); code(err) != "forbidden" {
		t.Fatalf("a member changed the password: %v", err)
	}
	if _, err := e.svc.UpdateNodeLock(e.ctx, admin.Principal, dir.ID, core.LockUpdate{Password: "wrong-wrong-1", NewPassword: next}); err == nil {
		t.Fatal("changed with a wrong password")
	}
	l, err := e.svc.UpdateNodeLock(e.ctx, boss.Principal, dir.ID, core.LockUpdate{Password: lockPw, NewPassword: next})
	if err != nil || l.Hint != "" || !l.Open {
		t.Fatalf("change: %+v %v", l, err)
	}
	_, err = e.read(mem, f.ID)
	e.wantLocked("member after the change", err)
	if _, err := e.svc.OpenNodeLock(e.ctx, mem.Principal, dir.ID, lockPw); err == nil {
		t.Fatal("the old password still opens it")
	}
	if _, err := e.svc.OpenNodeLock(e.ctx, mem.Principal, dir.ID, next); err != nil {
		t.Fatal(err)
	}
	e.wantRead(mem, f.ID, "spec")
	// An administrator may lock as well (and is audited for it).
	if _, err := e.svc.RemoveNodeLock(e.ctx, boss.Principal, dir.ID, next); err != nil {
		t.Fatal(err)
	}
	e.lock(admin, dir.ID)
	if a := e.audit.last(core.ActFileLock); a == nil || a.ActorID != admin.UserID {
		t.Fatalf("audit %+v", a)
	}

	// Guessing: parallel attempts cannot get past the limit, and the right
	// password is refused as well until the window ends.
	var wg sync.WaitGroup
	for range 3 * lockFailsMine {
		wg.Go(func() { _, _ = e.svc.OpenNodeLock(e.ctx, mem.Principal, dir.ID, "guess-guess-7") })
	}
	wg.Wait()
	if n := e.audit.count(core.ActFileLockFail); n > lockFailsMine+4 {
		t.Fatalf("%d guesses were checked", n)
	}
	if _, err := e.svc.OpenNodeLock(e.ctx, mem.Principal, dir.ID, lockPw); code(err) != "rate_limited" {
		t.Fatalf("after too many guesses: %v", err)
	}
	if _, err := e.svc.OpenNodeLock(e.ctx, boss.Principal, dir.ID, lockPw); err != nil {
		t.Fatalf("someone else's guesses lock the manager out: %v", err)
	}
	e.clock.Advance(lockFailWindow + time.Second)
	if _, err := e.svc.OpenNodeLock(e.ctx, mem.Principal, dir.ID, lockPw); err != nil {
		t.Fatalf("after the window: %v", err)
	}
	// A session never keeps a lock open longer than lockMaxOpen.
	for range int(lockMaxOpen / (20 * time.Minute)) {
		e.clock.Advance(20 * time.Minute)
		_, _ = e.read(mem, f.ID)
	}
	_, err = e.read(mem, f.ID)
	e.wantLocked("after the longest time", err)
}

// TestLockKeyRotation: rotating the server's keys keeps locks working, and
// needs no password.
func TestLockKeyRotation(t *testing.T) {
	e := newLockEnv(t)
	u := session(e.user("uma", core.RoleMember), "ses_1")
	f := e.upload(u, u.rootID, "f.txt", "ffff")
	g := e.upload(u, u.rootID, "g.txt", "gggg")
	e.lock(u, f.ID)
	for _, purpose := range []string{core.KEKBlob, core.KEKField} {
		if err := e.keys.RotateKEK(e.ctx, purpose, func(int64, int64) {}); err != nil {
			t.Fatalf("rotate %s: %v", purpose, err)
		}
	}
	e.checkInvariant()
	e.svc.ForgetLocks(u.Principal)
	if _, err := e.svc.OpenNodeLock(e.ctx, u.Principal, f.ID, lockPw); err != nil {
		t.Fatalf("open after the rotation: %v", err)
	}
	e.wantRead(u, f.ID, "ffff")
	e.wantRead(u, g.ID, "gggg")
	if _, err := e.svc.RemoveNodeLock(e.ctx, u.Principal, f.ID, lockPw); err != nil {
		t.Fatal(err)
	}
	e.checkInvariant()
	e.svc.ForgetLocks(u.Principal)
	e.wantRead(u, f.ID, "ffff")
}

// TestLockLeavesNoKeyBehind: after locking, the wrapped data key and the
// content hash are gone from the database file and its write-ahead log.
func TestLockLeavesNoKeyBehind(t *testing.T) {
	e := newLockEnv(t)
	u := session(e.user("uma", core.RoleMember), "ses_1")
	f := e.upload(u, u.rootID, "f.txt", "ffff")
	var wrapped []byte
	var hash string
	if err := e.db.QueryRow(e.ctx, `SELECT wrapped_dek, content_hash FROM blobs WHERE id = ?`, e.blobOf(f.ID)).Scan(&wrapped, &hash); err != nil {
		t.Fatal(err)
	}
	e.lock(u, f.ID)
	for _, suffix := range []string{"", "-wal"} {
		b := readFileIfAny(t, e.db.Path()+suffix)
		if bytes.Contains(b, wrapped) {
			t.Errorf("the wrapped key is still in fp.db%s", suffix)
		}
		if bytes.Contains(b, []byte(hash)) {
			t.Errorf("the content hash is still in fp.db%s", suffix)
		}
	}
}

// TestLockSweep: unlocked copies that disappear by a cascade (their account
// or group is deleted) take the server's key with them at the next
// maintenance run.
func TestLockSweep(t *testing.T) {
	e := newLockEnv(t)
	u := session(e.user("uma", core.RoleMember), "ses_1")
	gid, _, root := e.group("Temp")
	e.member(gid, u, core.GroupRoleMember)
	f := e.upload(u, u.rootID, "f.txt", "ffff")
	if _, err := e.svc.Copy(e.ctx, u.Principal, []string{f.ID}, root, ""); err != nil {
		t.Fatal(err)
	}
	e.lock(u, f.ID)
	if _, err := e.db.Exec(e.ctx, `DELETE FROM groups WHERE id = ?`, gid); err != nil {
		t.Fatal(err)
	}
	res := e.jobs.run(t, core.JobMaintVersions, map[string]any{}).(map[string]any)
	if res["locks_repaired"] != 1 {
		t.Fatalf("job result %v", res)
	}
	e.checkInvariant()
	e.wantRead(u, f.ID, "ffff")
}

// TestLockThumbnails: a locked image has no thumbnail, and one that was
// being generated while it was locked is not kept.
func TestLockThumbnails(t *testing.T) {
	e := newLockEnv(t)
	u := session(e.user("uma", core.RoleMember), "ses_1")
	f := e.upload(u, u.rootID, "p.png", testPNG(t))
	if n := e.jobs.drain(t, core.JobThumbsGenerate); n != 1 {
		t.Fatalf("%d thumbnail jobs", n)
	}
	if _, err := e.svc.Thumbnail(e.ctx, u.Principal, f.ID); err != nil {
		t.Fatal(err)
	}
	e.lock(u, f.ID)
	e.checkInvariant()
	if _, err := e.svc.Thumbnail(e.ctx, u.Principal, f.ID); code(err) != "not_found" {
		t.Fatalf("thumbnail of a locked image: %v", err)
	}
	in := e.upload(u, u.rootID, "q.png", testPNG(t))
	dir := e.mkdir(u, u.rootID, "D")
	e.lock(u, dir.ID)
	if _, err := e.svc.Move(e.ctx, u.Principal, []string{in.ID}, dir.ID, ""); err != nil {
		t.Fatal(err)
	}
	e.jobs.drain(t, core.JobThumbsGenerate)
	e.checkInvariant()
	if _, err := e.svc.RemoveNodeLock(e.ctx, u.Principal, f.ID, lockPw); err != nil {
		t.Fatal(err)
	}
	e.jobs.drain(t, core.JobThumbsGenerate)
	if _, err := e.svc.Thumbnail(e.ctx, u.Principal, f.ID); err != nil {
		t.Fatalf("no thumbnail after removing the lock: %v", err)
	}
}

func testPNG(t *testing.T) string { return string(pngImage(t, 64, 48, false)) }

func readFileIfAny(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return b
}
