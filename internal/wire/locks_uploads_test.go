package wire

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"fileparcel/internal/core"
)

// people creates accounts (name → role) on a server without required 2FA
// and returns their ids.
func (fs *funnelServer) people(roles map[string]string) map[string]string {
	fs.t.Helper()
	if code, raw := fs.adminCall(http.MethodPatch, "/admin/settings", map[string]any{"auth.require_2fa": "off"}, nil); code != http.StatusOK {
		fs.t.Fatalf("auth.require_2fa off: %d %s", code, raw)
	}
	ids := map[string]string{}
	for name, role := range roles {
		var res core.UserCreated
		if code, raw := fs.adminCall(http.MethodPost, "/admin/users", core.NewUser{Username: name, Password: password(name),
			RoleID: role}, &res); code != http.StatusCreated {
			fs.t.Fatalf("create %s: %d %s", name, code, raw)
		}
		ids[name] = res.User.ID
	}
	return ids
}

func (c *v4Client) mkdir(parent, name string) string {
	c.fs.t.Helper()
	var n core.Node
	if code, raw := c.do(http.MethodPost, "/api/v1/nodes/"+parent+"/folders", core.NameInput{Name: name}, &n); code != http.StatusCreated {
		c.fs.t.Fatalf("mkdir %s: %d %s", name, code, raw)
	}
	return n.ID
}

func (c *v4Client) lock(id, pw string) {
	c.fs.t.Helper()
	if code, raw := c.do(http.MethodPost, "/api/v1/nodes/"+id+"/lock", map[string]string{"password": pw}, nil); code != http.StatusOK {
		c.fs.t.Fatalf("lock %s: %d %s", id, code, raw)
	}
}

func (c *v4Client) declare(in core.BatchInput, out any) (int, string) {
	c.fs.t.Helper()
	code, raw := c.do(http.MethodPost, "/api/v1/upload-batches", in, out)
	return code, string(raw)
}

func oneFile(rel string, size int) []core.UploadFileInput {
	return []core.UploadFileInput{{ClientRef: "a", RelPath: rel, Size: int64(size)}}
}

// TestUploadsAndLocks: what an upload may learn about a locked folder and
// what it leaves behind there.
func TestUploadsAndLocks(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a server")
	}
	fs := startFunnelServer(t)
	ctx := context.Background()
	ids := fs.people(map[string]string{"mel": "member", "bob": "member"})
	mel, bob := fs.signIn("mel"), fs.signIn("bob")
	const pw = "violet kettle 47 harbour"
	root := mel.spaces()[0].RootID
	plain := mel.mkdir(root, "Plain")
	vault := mel.mkdir(plain, "Vault")
	mel.upload(vault, "merger.docx", "before the lock")
	if code, raw := mel.do(http.MethodPost, "/api/v1/nodes/"+plain+"/grants", core.GrantInput{SubjectType: core.SubjectUser,
		SubjectID: ids["bob"], Role: core.GrantEditor}, nil); code >= 300 {
		t.Fatalf("grant: %d %s", code, raw)
	}
	mel.lock(vault, pw)

	t.Run("names are not told", func(t *testing.T) {
		for _, policy := range []core.ConflictPolicy{core.ConflictFail, core.ConflictSkip, core.ConflictRename, core.ConflictReplace} {
			var answers []string
			for _, name := range []string{"merger.docx", "other.docx"} {
				code, raw := bob.declare(core.BatchInput{FolderID: plain, Conflict: policy, Files: oneFile("Vault/"+name, 1)}, nil)
				if code != http.StatusLocked {
					t.Errorf("%s: Vault/%s without the password: %d %s", policy, name, code, raw)
				}
				if i := strings.Index(raw, `"request_id"`); i > 0 {
					raw = raw[:i]
				}
				answers = append(answers, raw)
			}
			if answers[0] != answers[1] {
				t.Errorf("%s: a taken and a free name are answered differently: %s / %s", policy, answers[0], answers[1])
			}
		}
		// The session that has it open is told, and can upload.
		if code, raw := mel.declare(core.BatchInput{FolderID: plain, Conflict: core.ConflictFail, Files: oneFile("Vault/merger.docx", 1)}, nil); code != http.StatusConflict {
			t.Errorf("mel: a taken name: %d %s", code, raw)
		}
		if code, raw := mel.declare(core.BatchInput{FolderID: plain, Conflict: core.ConflictFail, Files: oneFile("Vault/other.docx", 1)}, nil); code != http.StatusCreated {
			t.Errorf("mel: a free name: %d %s", code, raw)
		}
	})

	t.Run("no digest is kept", func(t *testing.T) {
		parts := func(name string) (n int) {
			t.Helper()
			if err := fs.d.DB.QueryRow(ctx, `SELECT COUNT(*) FROM upload_parts p JOIN upload_files f ON f.id = p.upload_id
				WHERE f.rel_path = ?`, name).Scan(&n); err != nil {
				t.Fatal(err)
			}
			return n
		}
		data := []byte("uploaded into the locked folder")
		mel.upload(plain, "open.txt", "an ordinary file")
		if parts("open.txt") != 1 {
			t.Error("an ordinary upload has no recorded part: this test looks in the wrong place")
		}
		var b core.UploadBatch
		if code, raw := mel.declare(core.BatchInput{FolderID: vault, Files: oneFile("later.txt", len(data))}, &b); code != http.StatusCreated {
			t.Fatalf("batch: %d %s", code, raw)
		}
		mel.putSmall(b.ID, "a", data)
		if n := parts("later.txt"); n != 0 {
			t.Errorf("%d digests of a locked file", n)
		}
		mel.putSmall(b.ID, "a", data) // a repeated send still succeeds
		if code, raw := mel.do(http.MethodPost, "/api/v1/upload-batches/"+b.ID+"/complete", nil, nil); code >= 300 {
			t.Fatalf("complete: %d %s", code, raw)
		}
		// The same for files packed into a .zip there …
		zip := func(folder, name string) core.UploadBatch {
			t.Helper()
			var b core.UploadBatch
			if code, raw := mel.declare(core.BatchInput{FolderID: folder, Mode: core.UploadModeZip, ZipName: name + ".zip",
				Files: oneFile(name+".txt", len(data))}, &b); code != http.StatusCreated {
				t.Fatalf("zip batch: %d %s", code, raw)
			}
			mel.putSmall(b.ID, "a", data)
			if code, raw := mel.do(http.MethodPost, "/api/v1/upload-batches/"+b.ID+"/complete", nil, nil); code >= 300 {
				t.Fatalf("complete: %d %s", code, raw)
			}
			fs.waitBatch(b.ID, "done")
			return b
		}
		zip(vault, "packed")
		if n := parts("packed.txt"); n != 0 {
			t.Errorf("%d digests of a file in a locked .zip", n)
		}
		// The jobs list is the administrators': nothing of it names the .zip
		// or its files, while a .zip elsewhere keeps its name there.
		named := func(what string) (n int) {
			t.Helper()
			if err := fs.d.DB.QueryRow(ctx, `SELECT COUNT(*) FROM jobs WHERE kind = 'upload.zip' AND state = 'succeeded'
				AND COALESCE(note,'') || COALESCE(result,'') || COALESCE(error,'') LIKE ?`, "%"+what+"%").Scan(&n); err != nil {
				t.Fatal(err)
			}
			return n
		}
		for end := time.Now().Add(5 * time.Second); named("node_id") == 0 && time.Now().Before(end); {
			time.Sleep(20 * time.Millisecond) // the job's own record follows the batch's
		}
		if named("node_id") != 1 || named("packed") != 0 {
			t.Errorf("jobs of a .zip in a locked folder: %d, naming it: %d", named("node_id"), named("packed"))
		}
		// … and for a .zip that gets its password later.
		zip(plain, "later-locked")
		if parts("later-locked.txt") != 1 {
			t.Error("no part recorded for an ordinary zip upload")
		}
		var id string
		if err := fs.d.DB.QueryRow(ctx, `SELECT id FROM nodes WHERE name = 'later-locked.zip'`).Scan(&id); err != nil {
			t.Fatal(err)
		}
		mel.lock(id, pw)
		if n := parts("later-locked.txt"); n != 0 {
			t.Errorf("%d digests of a file in a .zip that was locked", n)
		}
	})

	t.Run("jobs of a folder locked later", func(t *testing.T) {
		jobs := func() string {
			t.Helper()
			code, raw := fs.adminCall(http.MethodGet, "/admin/jobs?kind=upload.zip", nil, nil)
			if code != http.StatusOK {
				t.Fatalf("jobs: %d %s", code, raw)
			}
			return string(raw)
		}
		later := mel.mkdir(plain, "Later")
		inner := mel.mkdir(later, "Inner")
		moved := mel.mkdir(root, "Moved")
		zips := map[string]string{later: "divorce", inner: "deep", moved: "medical"}
		for folder, name := range zips {
			var b core.UploadBatch
			if code, raw := mel.declare(core.BatchInput{FolderID: folder, Mode: core.UploadModeZip, ZipName: name + ".zip",
				Files: oneFile("a.txt", 5)}, &b); code != http.StatusCreated {
				t.Fatalf("zip batch: %d %s", code, raw)
			}
			mel.putSmall(b.ID, "a", []byte("hello"))
			if code, raw := mel.do(http.MethodPost, "/api/v1/upload-batches/"+b.ID+"/complete", nil, nil); code >= 300 {
				t.Fatalf("complete: %d %s", code, raw)
			}
			fs.waitBatch(b.ID, "done")
			for end := time.Now().Add(5 * time.Second); !strings.Contains(jobs(), name+".zip") && time.Now().Before(end); {
				time.Sleep(20 * time.Millisecond)
			}
			if !strings.Contains(jobs(), name+".zip") {
				t.Fatalf("the job list does not name %s.zip: this test looks in the wrong place", name)
			}
		}
		mel.lock(later, pw)
		if code, raw := mel.do(http.MethodPost, "/api/v1/nodes/move", core.MoveInput{IDs: []string{moved}, Dest: later}, nil); code >= 300 {
			t.Fatalf("move: %d %s", code, raw)
		}
		list := jobs()
		for _, name := range zips {
			if strings.Contains(list, name) {
				t.Errorf("the job list names %s.zip in a locked folder", name)
			}
		}
	})

	t.Run("replacing a locked zip", func(t *testing.T) {
		id := mel.upload(root, "backup.zip", "PK not really")
		mel.lock(id, pw)
		in := core.BatchInput{FolderID: root, Mode: core.UploadModeZip, ZipName: "backup.zip", Conflict: core.ConflictReplace, Files: oneFile("x.txt", 5)}
		if code, raw := mel.declare(in, nil); code != http.StatusConflict || !strings.Contains(raw, "password") {
			t.Errorf("refused only after the upload: %d %s", code, raw)
		}
		// Inside a locked folder a new version is fine: the folder's lock covers it.
		inside := mel.upload(vault, "backup.zip", "PK not really")
		in.FolderID = vault
		var b core.UploadBatch
		if code, raw := mel.declare(in, &b); code != http.StatusCreated {
			t.Fatalf("a .zip of a locked folder: %d %s", code, raw)
		}
		mel.putSmall(b.ID, "a", []byte("hello"))
		if code, raw := mel.do(http.MethodPost, "/api/v1/upload-batches/"+b.ID+"/complete", nil, nil); code >= 300 {
			t.Fatalf("complete: %d %s", code, raw)
		}
		fs.waitBatch(b.ID, "done")
		if code, got := mel.raw(http.MethodGet, "/api/v1/nodes/"+inside+"/content"); code != http.StatusOK || !strings.HasPrefix(got, "PK\x03\x04") {
			t.Errorf("the new version: %d %.20q", code, got)
		}
	})

	t.Run("replacing a locked file", func(t *testing.T) {
		id := mel.upload(plain, "notes.txt", "secret")
		mel.lock(id, pw)
		in := core.BatchInput{FolderID: plain, Conflict: core.ConflictReplace, Files: oneFile("notes.txt", 5)}
		if code, raw := bob.declare(in, nil); code != http.StatusLocked {
			t.Errorf("without the password: %d %s", code, raw)
		}
		if code, raw := mel.declare(in, nil); code != http.StatusCreated {
			t.Errorf("with it: %d %s", code, raw)
		}
	})
}

// waitBatch waits for the background job of a zip batch.
func (fs *funnelServer) waitBatch(id, want string) {
	fs.t.Helper()
	var state, msg string
	for range 100 {
		if err := fs.d.DB.QueryRow(context.Background(), `SELECT state, COALESCE(error, '') FROM upload_batches WHERE id = ?`, id).Scan(&state, &msg); err != nil {
			fs.t.Fatal(err)
		}
		if state == want {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	fs.t.Fatalf("batch %s is %s (%s), want %s", id, state, msg, want)
}

// TestLinksOfAdministrators: a public link works while its creator has
// access. The administrators' access to everyone's files counts only for
// links made with it, so turning it on revives no old link.
func TestLinksOfAdministrators(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a server")
	}
	fs := startFunnelServer(t)
	ids := fs.people(map[string]string{"mel": "member", "adam": "admin"})
	access := func(on bool) {
		t.Helper()
		if code, raw := fs.adminCall(http.MethodPatch, "/admin/settings", map[string]any{"auth.admin_can_access_files": on}, nil); code != http.StatusOK {
			t.Fatalf("admin access: %d %s", code, raw)
		}
	}
	var team core.Group
	if code, raw := fs.adminCall(http.MethodPost, "/admin/groups", core.GroupInput{Name: "Design"}, &team); code != http.StatusCreated {
		t.Fatalf("group: %d %s", code, raw)
	}
	for _, n := range []string{"mel", "adam"} {
		if code, raw := fs.adminCall(http.MethodPut, "/admin/groups/"+team.ID+"/members/"+ids[n], core.RoleInput{Role: core.GroupRoleManager}, nil); code != http.StatusNoContent {
			t.Fatalf("%s into Design: %d %s", n, code, raw)
		}
	}
	mel, adam := fs.signIn("mel"), fs.signIn("adam")
	var root string
	for _, s := range mel.spaces() {
		if s.ID == team.SpaceID {
			root = s.RootID
		}
	}
	file := mel.upload(root, "budget.txt", "numbers")
	visitor := &v4Client{fs: fs, name: "visitor"}
	link := func(id string) func(string, int) {
		t.Helper()
		var s struct {
			ID  string `json:"id"`
			URL string `json:"url"`
		}
		if code, raw := adam.do(http.MethodPost, "/api/v1/shares", map[string]any{"node_id": id, "kind": "link"}, &s); code >= 300 {
			t.Fatalf("link: %d %s", code, raw)
		}
		u, err := url.Parse(s.URL)
		if err != nil {
			t.Fatal(err)
		}
		return func(when string, want int) {
			t.Helper()
			if code, _ := visitor.raw(http.MethodGet, u.Path+"/dl/"+id); code != want {
				t.Errorf("%s: a visitor gets %d, want %d", when, code, want)
			}
			// The owner's list says the same.
			var got struct {
				Unavailable bool `json:"unavailable"`
			}
			if code, raw := adam.do(http.MethodGet, "/api/v1/shares/"+s.ID, nil, &got); code != http.StatusOK || got.Unavailable != (want != http.StatusOK) {
				t.Errorf("%s: the link's page says unavailable: %v (%d %s)", when, got.Unavailable, code, raw)
			}
		}
	}

	access(false)
	asMember := link(file)
	asMember("made as a manager of the group", http.StatusOK)
	if code, raw := fs.adminCall(http.MethodDelete, "/admin/groups/"+team.ID+"/members/"+ids["adam"], nil, nil); code >= 300 {
		t.Fatalf("adam leaves: %d %s", code, raw)
	}
	asMember("after leaving the group", http.StatusNotFound)
	access(true)
	asMember("after leaving, with access to everyone's files", http.StatusNotFound)

	asAdmin := link(file)
	asAdmin("made as an administrator", http.StatusOK)
	access(false)
	asAdmin("made as an administrator, who lost the access", http.StatusNotFound)
	access(true)
	asAdmin("made as an administrator, who got it back", http.StatusOK)
}

// TestLocksAfterADeletion: when the last unlocked copy of a locked file goes
// with its account or its group, the server's own key goes at once.
func TestLocksAfterADeletion(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a server")
	}
	fs := startFunnelServer(t)
	ids := fs.people(map[string]string{"mel": "member", "bob": "member"})
	mel, bob := fs.signIn("mel"), fs.signIn("bob")
	const pw = "violet kettle 47 harbour"
	var team core.Group
	if code, raw := fs.adminCall(http.MethodPost, "/admin/groups", core.GroupInput{Name: "Temp"}, &team); code != http.StatusCreated {
		t.Fatalf("group: %d %s", code, raw)
	}
	if code, raw := fs.adminCall(http.MethodPut, "/admin/groups/"+team.ID+"/members/"+ids["mel"], core.RoleInput{Role: core.GroupRoleManager}, nil); code != http.StatusNoContent {
		t.Fatalf("member: %d %s", code, raw)
	}
	root := mel.spaces()[0].RootID
	var teamRoot string
	for _, s := range mel.spaces() {
		if s.ID == team.SpaceID {
			teamRoot = s.RootID
		}
	}
	keyOf := func(id string) (n int) {
		t.Helper()
		if err := fs.d.DB.QueryRow(context.Background(), `SELECT length(b.wrapped_dek) FROM nodes n JOIN file_versions v ON v.id = n.version_id
			JOIN blobs b ON b.id = v.blob_id WHERE n.id = ?`, id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for name, remove := range map[string]struct {
		copyTo string
		by     *v4Client
		path   string
	}{
		"group.txt":   {teamRoot, mel, "/admin/groups/" + team.ID},
		"account.txt": {bob.spaces()[0].RootID, bob, "/admin/users/" + ids["bob"]},
	} {
		file := mel.upload(root, name, "the same content in two places: "+name)
		if remove.by == bob {
			if code, raw := mel.do(http.MethodPost, "/api/v1/nodes/"+file+"/grants", core.GrantInput{SubjectType: core.SubjectUser,
				SubjectID: ids["bob"], Role: core.GrantViewer}, nil); code >= 300 {
				t.Fatalf("grant: %d %s", code, raw)
			}
		}
		if code, raw := remove.by.do(http.MethodPost, "/api/v1/nodes/copy", core.MoveInput{IDs: []string{file}, Dest: remove.copyTo}, nil); code >= 300 {
			t.Fatalf("copy: %d %s", code, raw)
		}
		mel.lock(file, pw)
		if keyOf(file) == 0 {
			t.Fatalf("%s: no key although an unlocked copy exists", name)
		}
		if code, raw := fs.adminCall(http.MethodDelete, remove.path, nil, nil); code >= 300 {
			t.Fatalf("delete: %d %s", code, raw)
		}
		if n := keyOf(file); n != 0 {
			t.Errorf("%s: the server still has a key after the last unlocked copy was deleted", name)
		}
		if code, got := mel.raw(http.MethodGet, "/api/v1/nodes/"+file+"/content"); code != http.StatusOK || !strings.HasSuffix(got, name) {
			t.Errorf("%s with its password: %d %q", name, code, got)
		}
	}
}
