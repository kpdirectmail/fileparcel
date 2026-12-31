package wire

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"fileparcel/internal/app"
	"fileparcel/internal/config"
	"fileparcel/internal/core"
	"fileparcel/internal/home"
)

// storeEnv is a complete installation without its network side.
type storeEnv struct {
	*app.Deps
	t   *testing.T
	ctx context.Context
}

func newStoreEnv(t *testing.T) *storeEnv {
	t.Helper()
	ctx := context.Background()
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
	d, cleanup, err := Build(ctx, h, app.ModeOffline)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cleanup)
	if _, err := d.Keys.Init(ctx, false, nil); err != nil {
		t.Fatal(err)
	}
	if err := Start(ctx, d); err != nil {
		t.Fatal(err)
	}
	return &storeEnv{Deps: d, t: t, ctx: ctx}
}

func (e *storeEnv) must(err error) {
	e.t.Helper()
	if err != nil {
		e.t.Fatal(err)
	}
}

// user creates an account and returns it with the root of its files.
func (e *storeEnv) user(name string, quota int64) (*core.Principal, string) {
	e.t.Helper()
	in := core.NewUser{Username: name}
	if quota > 0 {
		in.QuotaBytes = &quota
	}
	u, err := e.Users.Create(e.ctx, core.SystemPrincipal(core.ViaOffline), in)
	e.must(err)
	p, err := e.Files.SysPrincipalFor(e.ctx, u.ID)
	e.must(err)
	p.Via, p.SessionID = core.ViaSession, "ses_"+name
	sp, err := e.Files.Spaces(e.ctx, p)
	e.must(err)
	return p, sp[0].RootID
}

// team creates a group with its members and returns its id and folder.
func (e *storeEnv) team(name string, members ...*core.Principal) (id, root string) {
	e.t.Helper()
	sys := core.SystemPrincipal(core.ViaOffline)
	g, err := e.Users.CreateGroup(e.ctx, sys, core.GroupInput{Name: name})
	e.must(err)
	for _, m := range members {
		e.must(e.Users.SetMember(e.ctx, sys, g.ID, m.UserID, core.GroupRoleManager))
	}
	e.must(e.DB.QueryRow(e.ctx, `SELECT n.id FROM spaces s JOIN nodes n ON n.space_id = s.id AND n.parent_id IS NULL WHERE s.group_id = ?`,
		g.ID).Scan(&root))
	return g.ID, root
}

func (e *storeEnv) mkdir(p *core.Principal, parent, name string) string {
	e.t.Helper()
	n, err := e.Files.Mkdir(e.ctx, p, parent, name)
	e.must(err)
	return n.ID
}

func (e *storeEnv) file(p *core.Principal, parent, name string, data []byte) string {
	e.t.Helper()
	w, err := e.Blobs.Create(e.ctx)
	e.must(err)
	_, err = w.Write(data)
	e.must(err)
	bi, err := w.Commit(e.ctx)
	e.must(err)
	n, err := e.Files.CommitFile(e.ctx, p, parent, name, bi, core.FileMeta{}, core.ConflictRename)
	e.must(err)
	return n.ID
}

func (e *storeEnv) list(q string, args ...any) string {
	e.t.Helper()
	rows, err := e.DB.Query(e.ctx, q, args...)
	e.must(err)
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		e.must(rows.Scan(&s))
		out = append(out, s)
	}
	e.must(rows.Err())
	slices.Sort(out)
	return strings.Join(out, " ")
}

func trashNames(t *testing.T, e *storeEnv, p *core.Principal) string {
	t.Helper()
	page, err := e.Files.ListTrash(e.ctx, p, core.ListQuery{})
	e.must(err)
	var out []string
	for _, n := range page.Items {
		out = append(out, n.Name)
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

// TestMoveLeavesTrashBehind: a folder that moved to a team folder took along
// what its owner had deleted from it, and the team could read and restore it.
func TestMoveLeavesTrashBehind(t *testing.T) {
	e := newStoreEnv(t)
	alice, aroot := e.user("alice", 0)
	bob, _ := e.user("bob", 0)
	_, troot := e.team("Design", alice, bob)

	proj := e.mkdir(alice, aroot, "Project")
	sub := e.mkdir(alice, proj, "Notes")
	e.file(alice, proj, "plan.txt", []byte("plan"))
	secret := e.file(alice, sub, "salaries.txt", []byte("alice 5000"))
	old := e.mkdir(alice, proj, "Old")
	e.file(alice, old, "draft.txt", []byte("draft"))
	e.must(e.Files.Trash(e.ctx, alice, []string{secret, old}))

	_, err := e.Files.Move(e.ctx, alice, []string{proj}, troot, core.ConflictFail)
	e.must(err)
	if got := trashNames(t, e, bob); got != "" {
		t.Errorf("the team sees %q in the trash", got)
	}
	if _, r, err := e.Files.Open(e.ctx, bob, secret, ""); err == nil {
		r.Close()
		t.Error("the team can read the deleted file")
	}
	if got := trashNames(t, e, alice); got != "Old salaries.txt" {
		t.Errorf("alice's trash holds %q", got)
	}
	back, err := e.Files.Restore(e.ctx, alice, []string{secret, old})
	e.must(err)
	if back[0].ParentID != aroot || back[1].ParentID != aroot {
		t.Errorf("restored to %s and %s, want alice's files %s", back[0].ParentID, back[1].ParentID, aroot)
	}
	// What each space is charged is what is in it.
	if got := e.list(`SELECT s.kind FROM spaces s WHERE s.used_bytes <> (SELECT COALESCE(SUM(v.size), 0)
		FROM file_versions v JOIN nodes n ON n.id = v.node_id WHERE n.space_id = s.id)`); got != "" {
		t.Errorf("wrong usage in: %s", got)
	}
}

func (e *storeEnv) sendPart(a core.UploadActor, id string, n int, b []byte) error {
	sum := sha256.Sum256(b)
	return e.Uploads.PutPart(e.ctx, a, id, n, bytes.NewReader(b), int64(len(b)), sum[:])
}

func (e *storeEnv) sendSmall(a core.UploadActor, batch, ref string, b []byte) {
	e.t.Helper()
	sum := sha256.Sum256(b)
	if _, err := e.Uploads.PutSmall(e.ctx, a, batch, ref, bytes.NewReader(b), int64(len(b)), sum[:]); err != nil {
		e.t.Fatalf("send %s: %v", ref, err)
	}
}

// TestFinishedUploadSurvivesFullQuota: a copy made during an upload can take
// the space that was left. The file was sent completely, then thrown away.
func TestFinishedUploadSurvivesFullQuota(t *testing.T) {
	e := newStoreEnv(t)
	alice, root := e.user("alice", 40<<20)
	have := e.file(alice, root, "have.bin", bytes.Repeat([]byte("h"), 15<<20))
	a := core.UploadActor{P: alice}
	b, err := e.Uploads.CreateBatch(e.ctx, a, core.BatchInput{FolderID: root, Files: []core.UploadFileInput{
		{ClientRef: "x", RelPath: "movie.bin", Size: 2 * core.PartSize}}})
	e.must(err)
	id := b.Files[0].ID
	for n := range 2 {
		e.must(e.sendPart(a, id, n, bytes.Repeat([]byte("m"), core.PartSize)))
	}
	cp, err := e.Files.Copy(e.ctx, alice, []string{have}, root, core.ConflictRename)
	e.must(err)
	if _, err := e.Uploads.CompleteFile(e.ctx, a, id); core.AsError(err) == nil || core.AsError(err).Code != core.ErrQuota.Code {
		t.Fatalf("with a full quota: %v", err)
	}
	e.must(e.Files.Trash(e.ctx, alice, []string{cp[0].ID}))
	e.must(e.Files.Purge(e.ctx, alice, []string{cp[0].ID}))
	st, err := e.Uploads.CompleteFile(e.ctx, a, id)
	if err != nil || st.State != core.UploadCommitted {
		t.Fatalf("after making room: %+v %v", st, err)
	}
}

// TestTwinNamesInOneUpload: Makefile and makefile are two files on the disk
// they come from and one name here. The second replaced the first, or was
// left out as if it had been here already.
func TestTwinNamesInOneUpload(t *testing.T) {
	for _, tt := range []struct {
		policy core.ConflictPolicy
		before bool // src/Makefile exists already
		want   string
	}{
		{core.ConflictReplace, false, "Makefile makefile (1)"},
		{core.ConflictSkip, false, "Makefile makefile (1)"},
		{core.ConflictRename, false, "Makefile makefile (1)"},
		{core.ConflictReplace, true, "Makefile makefile (1)"},
		{core.ConflictSkip, true, "Makefile"},
	} {
		t.Run(fmt.Sprintf("%s before=%v", tt.policy, tt.before), func(t *testing.T) {
			e := newStoreEnv(t)
			alice, root := e.user("alice", 0)
			if tt.before {
				e.file(alice, e.mkdir(alice, root, "src"), "Makefile", []byte("old"))
			}
			a := core.UploadActor{P: alice}
			b, err := e.Uploads.CreateBatch(e.ctx, a, core.BatchInput{FolderID: root, Conflict: tt.policy, Files: []core.UploadFileInput{
				{ClientRef: "1", RelPath: "src/Makefile", Size: 5}, {ClientRef: "2", RelPath: "src/makefile", Size: 5}}})
			e.must(err)
			for _, f := range b.Files {
				if f.State == core.UploadPending {
					e.sendSmall(a, b.ID, f.ClientRef, []byte("file"+f.ClientRef))
				}
			}
			_, err = e.Uploads.CompleteBatch(e.ctx, a, b.ID)
			e.must(err)
			if got := e.list(`SELECT name FROM nodes WHERE kind = 'file' AND trashed_at IS NULL`); got != tt.want {
				t.Errorf("stored %q, want %q", got, tt.want)
			}
		})
	}
}

// TestFileNamedLikeUploadedFolder: a disk that tells BUILD and build/ apart
// can hold both in one folder. Sent after a file of the folder, BUILD was left
// out as if it had been here already ("skip"), or failed ("replace").
func TestFileNamedLikeUploadedFolder(t *testing.T) {
	for _, tt := range []struct {
		policy core.ConflictPolicy
		before bool // the folder build exists already
		want   string
	}{
		{core.ConflictReplace, false, "BUILD (1) out.txt"},
		{core.ConflictSkip, false, "BUILD (1) out.txt"},
		{core.ConflictSkip, true, "out.txt"},
	} {
		for _, later := range []bool{false, true} { // BUILD is declared when the folder is there
			t.Run(fmt.Sprintf("%s before=%v later=%v", tt.policy, tt.before, later), func(t *testing.T) {
				e := newStoreEnv(t)
				alice, root := e.user("alice", 0)
				if tt.before {
					id := e.mkdir(alice, root, "build")
					_, err := e.DB.Exec(e.ctx, `UPDATE nodes SET created_at = created_at - 1000 WHERE id = ?`, id)
					e.must(err)
				}
				files := []core.UploadFileInput{{ClientRef: "1", RelPath: "build/out.txt", Size: 5}, {ClientRef: "2", RelPath: "BUILD", Size: 5}}
				n := 2
				if later {
					n = 1
				}
				a := core.UploadActor{P: alice}
				b, err := e.Uploads.CreateBatch(e.ctx, a, core.BatchInput{FolderID: root, Conflict: tt.policy, Files: files[:n]})
				e.must(err)
				_, err = e.DB.Exec(e.ctx, `UPDATE upload_batches SET created_at = created_at - 10`) // the folder comes later
				e.must(err)
				e.sendSmall(a, b.ID, "1", []byte("file1"))
				state := b.Files[n-1].State
				if later {
					st, err := e.Uploads.AddFiles(e.ctx, a, b.ID, files[1:])
					e.must(err)
					state = st[0].State
				}
				if state == core.UploadPending {
					e.sendSmall(a, b.ID, "2", []byte("file2"))
				}
				_, err = e.Uploads.CompleteBatch(e.ctx, a, b.ID)
				e.must(err)
				if got := e.list(`SELECT name FROM nodes WHERE kind = 'file' AND trashed_at IS NULL`); got != tt.want {
					t.Errorf("stored %q, want %q", got, tt.want)
				}
			})
		}
	}
}

// TestUploadsOfAnyNamesAreStored: whatever names the files and folders of an
// upload into an empty folder have, in whatever order they arrive and are
// declared, each file is stored: none replaces another one or is left out.
func TestUploadsOfAnyNamesAreStored(t *testing.T) {
	names := []string{"a", "A", "a (1)", "A (1)", "a (2)", "a (1) (1)"} // easily one name, or the number of one
	e := newStoreEnv(t)
	rnd := rand.New(rand.NewPCG(9, 9))
	for run := range 200 {
		p, root := e.user(fmt.Sprint("user", run), 0)
		a := core.UploadActor{P: p}
		// What a disk that tells upper and lower case apart can hold.
		isDir, isFile := map[string]bool{}, map[string]bool{}
		var files []core.UploadFileInput
		for range 2 + rnd.IntN(5) {
			path, dir := names[rnd.IntN(len(names))], ""
			if rnd.IntN(2) == 0 {
				dir = path
				path += "/" + names[rnd.IntN(len(names))]
			}
			if isFile[dir] || isFile[path] || isDir[path] {
				continue
			}
			isFile[path], isDir[dir] = true, true
			files = append(files, core.UploadFileInput{ClientRef: fmt.Sprint(len(files)), RelPath: path, Size: 1})
		}
		policy := []core.ConflictPolicy{core.ConflictReplace, core.ConflictSkip, core.ConflictRename}[rnd.IntN(3)]
		first := 1 + rnd.IntN(len(files)) // the others are declared later
		b, err := e.Uploads.CreateBatch(e.ctx, a, core.BatchInput{FolderID: root, Conflict: policy, Files: files[:first]})
		e.must(err)
		_, err = e.DB.Exec(e.ctx, `UPDATE upload_batches SET created_at = created_at - 10 WHERE id = ?`, b.ID)
		e.must(err)
		var sent []string
		send := func(states []core.UploadFileState) {
			for _, i := range rnd.Perm(len(states)) {
				f := states[i]
				sent = append(sent, f.RelPath+" "+f.State)
				if f.State != core.UploadPending {
					continue
				}
				data := []byte(f.ClientRef)
				sum := sha256.Sum256(data)
				if _, err := e.Uploads.PutSmall(e.ctx, a, b.ID, f.ClientRef, bytes.NewReader(data), 1, sum[:]); err != nil {
					t.Errorf("%s of %q: %v", policy, sent, err)
				}
			}
		}
		send(b.Files)
		if first < len(files) {
			more, err := e.Uploads.AddFiles(e.ctx, a, b.ID, files[first:])
			e.must(err)
			send(more)
		}
		// Every content is the only version of a file of its own.
		got := e.list(`SELECT v.node_id FROM file_versions v JOIN nodes n ON n.id = v.node_id AND n.version_id = v.id
			JOIN spaces s ON s.id = n.space_id WHERE s.owner_user_id = ?`, p.UserID)
		if n := len(strings.Fields(got)); n != len(files) {
			t.Errorf("%s of %q: %d of %d files stored", policy, sent, n, len(files))
		}
	}
}

// TestTwinTakesNumberedName: the second of two twins is stored as "name (1)",
// which can be the name of a third file of the same upload. That one replaced
// the twin, or was left out as if it had been here already.
func TestTwinTakesNumberedName(t *testing.T) {
	for _, policy := range []core.ConflictPolicy{core.ConflictReplace, core.ConflictSkip} {
		t.Run(string(policy), func(t *testing.T) {
			e := newStoreEnv(t)
			alice, root := e.user("alice", 0)
			a := core.UploadActor{P: alice}
			b, err := e.Uploads.CreateBatch(e.ctx, a, core.BatchInput{FolderID: root, Conflict: policy, Files: []core.UploadFileInput{
				{ClientRef: "1", RelPath: "src/a.txt", Size: 5}, {ClientRef: "2", RelPath: "src/A.txt", Size: 5},
				{ClientRef: "3", RelPath: "src/a (1).txt", Size: 5}, {ClientRef: "4", RelPath: "a (1).txt", Size: 5}}})
			e.must(err)
			for _, f := range b.Files {
				e.sendSmall(a, b.ID, f.ClientRef, []byte("file"+f.ClientRef))
			}
			_, err = e.Uploads.CompleteBatch(e.ctx, a, b.ID)
			e.must(err)
			if got, want := e.list(`SELECT name FROM nodes WHERE kind = 'file' AND trashed_at IS NULL`), "A (1).txt a (1) (1).txt a (1).txt a.txt"; got != want {
				t.Errorf("stored %q, want %q", got, want)
			}
			if got := e.list(`SELECT COUNT(*) FROM file_versions GROUP BY node_id HAVING COUNT(*) > 1`); got != "" {
				t.Errorf("a file of the upload replaced another one (versions: %s)", got)
			}
		})
	}
}

// TestTwinDeclaredLater: a declaration may come in chunks, and files may be
// sent in between. A twin of a file that this upload has stored was "skipped",
// as if the name had been taken before.
func TestTwinDeclaredLater(t *testing.T) {
	e := newStoreEnv(t)
	alice, root := e.user("alice", 0)
	e.file(alice, root, "old.txt", []byte("old"))
	a := core.UploadActor{P: alice}
	b, err := e.Uploads.CreateBatch(e.ctx, a, core.BatchInput{FolderID: root, Conflict: core.ConflictSkip,
		Files: []core.UploadFileInput{{ClientRef: "1", RelPath: "a.txt", Size: 5}}})
	e.must(err)
	e.sendSmall(a, b.ID, "1", []byte("file1"))
	st, err := e.Uploads.AddFiles(e.ctx, a, b.ID, []core.UploadFileInput{{ClientRef: "2", RelPath: "A.txt", Size: 5},
		{ClientRef: "3", RelPath: "Old.txt", Size: 5}})
	e.must(err)
	if st[0].State != core.UploadPending || st[1].State != core.UploadSkipped {
		t.Fatalf("declared %s and %s, want pending and skipped", st[0].State, st[1].State)
	}
	e.sendSmall(a, b.ID, "2", []byte("file2")) // stored as "A (1).txt"
	st, err = e.Uploads.AddFiles(e.ctx, a, b.ID, []core.UploadFileInput{{ClientRef: "4", RelPath: "a (1).txt", Size: 5}})
	e.must(err)
	if st[0].State != core.UploadPending {
		t.Fatalf("declared %s, want pending", st[0].State)
	}
	e.sendSmall(a, b.ID, "4", []byte("file4"))
	_, err = e.Uploads.CompleteBatch(e.ctx, a, b.ID)
	e.must(err)
	if got, want := e.list(`SELECT name FROM nodes WHERE kind = 'file' AND trashed_at IS NULL`), "A (1).txt a (1) (1).txt a.txt old.txt"; got != want {
		t.Errorf("stored %q, want %q", got, want)
	}
}

// TestTwinByDisplacedFolder: a file holds the name of the uploaded folder
// "docs", so that one becomes "docs (1)" here, where the upload has a folder
// of its own. Files with the same name in both replaced each other, or the
// second was left out as if it had been here already.
func TestTwinByDisplacedFolder(t *testing.T) {
	paths := []string{"docs/a.txt", "docs (1)/a.txt"}
	send := func(e *storeEnv, a core.UploadActor, root string, policy core.ConflictPolicy, order []int, later bool) {
		e.t.Helper()
		var files []core.UploadFileInput
		for _, i := range order {
			files = append(files, core.UploadFileInput{ClientRef: fmt.Sprint(i), RelPath: paths[i], Size: 5})
		}
		first := files
		if later {
			first = files[:1]
		}
		b, err := e.Uploads.CreateBatch(e.ctx, a, core.BatchInput{FolderID: root, Conflict: policy, Files: first})
		e.must(err)
		for n, f := range files {
			if later && n == 1 {
				st, err := e.Uploads.AddFiles(e.ctx, a, b.ID, files[1:])
				e.must(err)
				if st[0].State != core.UploadPending {
					e.t.Fatalf("%s declared %s", f.RelPath, st[0].State)
				}
			}
			e.sendSmall(a, b.ID, f.ClientRef, []byte("file"+f.ClientRef))
		}
		_, err = e.Uploads.CompleteBatch(e.ctx, a, b.ID)
		e.must(err)
	}
	stored := func(e *storeEnv, p *core.Principal) string {
		e.t.Helper()
		page, err := e.Files.Search(e.ctx, p, core.SearchQuery{Q: "a"})
		e.must(err)
		var got []string
		for _, n := range page.Items {
			if n.Kind != core.KindFile {
				continue
			}
			_, r, err := e.Files.Open(e.ctx, p, n.ID, "")
			e.must(err)
			data, err := io.ReadAll(r)
			r.Close()
			e.must(err)
			got = append(got, string(data))
		}
		slices.Sort(got)
		return strings.Join(got, " ")
	}
	for _, policy := range []core.ConflictPolicy{core.ConflictReplace, core.ConflictSkip} {
		for _, order := range [][]int{{0, 1}, {1, 0}} {
			for _, later := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s %v later=%v", policy, order, later), func(t *testing.T) {
					e := newStoreEnv(t)
					alice, root := e.user("alice", 0)
					e.file(alice, root, "docs", []byte("a file"))
					a := core.UploadActor{P: alice}
					send(e, a, root, policy, order, later)
					if got, want := stored(e, alice), "file0 file1"; got != want {
						t.Errorf("stored %q, want %q", got, want)
					}
					if policy != core.ConflictReplace {
						return
					}
					// The same upload again: the first one finds its content
					// there and stores nothing.
					send(e, a, root, policy, order, later)
					if got := stored(e, alice); !strings.Contains(got, "file0") || !strings.Contains(got, "file1") {
						t.Errorf("sent again: stored %q", got)
					}
				})
			}
		}
	}
}

// TestDeleteDeeplyNested: deleting an account or a group takes its folders
// along by cascade, which SQLite limits to 1000 levels: whoever nested their
// folders deeper could not be deleted.
func TestDeleteDeeplyNested(t *testing.T) {
	e := newStoreEnv(t)
	alice, aroot := e.user("alice", 0)
	group, groot := e.team("Design", alice)
	for _, root := range []string{aroot, groot} {
		cur := root
		for range 1100 {
			cur = e.mkdir(alice, cur, "d")
		}
		e.file(alice, cur, "x.txt", []byte("x"))
	}
	sys := core.SystemPrincipal(core.ViaOffline)
	if err := e.Users.DeleteGroup(e.ctx, sys, group); err != nil {
		t.Errorf("delete the group: %v", err)
	}
	if err := e.Users.Delete(e.ctx, sys, alice.UserID, ""); err != nil {
		t.Errorf("delete the account: %v", err)
	}
	if got := e.list(`SELECT n.name FROM nodes n JOIN spaces s ON s.id = n.space_id LEFT JOIN groups g ON g.id = s.group_id WHERE COALESCE(g.everyone, 0) = 0`); got != "" {
		t.Errorf("left behind: %.100s", got)
	}
}
