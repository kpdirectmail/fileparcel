package wire

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"fileparcel/internal/core"
)

// raw is a request of the session whose answer is not JSON.
func (c *v4Client) raw(method, path string) (int, string) {
	c.fs.t.Helper()
	req, err := http.NewRequest(method, c.fs.https+path, nil)
	if err != nil {
		c.fs.t.Fatal(err)
	}
	for k, v := range c.headers() {
		req.Header.Set(k, v)
	}
	resp, err := c.fs.main.Do(req)
	if err != nil {
		c.fs.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// upload stores data as name in the folder and returns the file's id.
func (c *v4Client) upload(folder, name, data string) string {
	c.fs.t.Helper()
	var b core.UploadBatch
	if code, raw := c.do(http.MethodPost, "/api/v1/upload-batches", core.BatchInput{FolderID: folder,
		Files: []core.UploadFileInput{{ClientRef: "a", RelPath: name, Size: int64(len(data))}}}, &b); code != http.StatusCreated {
		c.fs.t.Fatalf("batch for %s: %d %s", name, code, raw)
	}
	c.putSmall(b.ID, "a", []byte(data))
	if code, raw := c.do(http.MethodPost, "/api/v1/upload-batches/"+b.ID+"/complete", nil, nil); code >= 300 {
		c.fs.t.Fatalf("complete %s: %d %s", name, code, raw)
	}
	var kids core.Page[core.Node]
	c.do(http.MethodGet, "/api/v1/nodes/"+folder+"/children", nil, &kids)
	for _, n := range kids.Items {
		if n.Name == name {
			return n.ID
		}
	}
	c.fs.t.Fatalf("%s was not stored", name)
	return ""
}

func (c *v4Client) spaces() []core.Space {
	c.fs.t.Helper()
	var out []core.Space
	if code, raw := c.do(http.MethodGet, "/api/v1/spaces", nil, &out); code != http.StatusOK {
		c.fs.t.Fatalf("spaces of %s: %d %s", c.name, code, raw)
	}
	return out
}

// TestLocksOverHTTP drives a password lock (DESIGN §7.9) through a running
// server: every route that could reveal the content of a locked folder
// refuses each session that has not entered the password, the owner's other
// session and an administrator included.
func TestLocksOverHTTP(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a server")
	}
	fs := startFunnelServer(t)
	ctx := context.Background()
	if code, raw := fs.adminCall(http.MethodPatch, "/admin/settings", map[string]any{"auth.require_2fa": "off"}, nil); code != http.StatusOK {
		t.Fatalf("auth.require_2fa off: %d %s", code, raw)
	}
	for name, role := range map[string]string{"mel": "member", "bob": "member", "adam": "admin"} {
		if code, raw := fs.adminCall(http.MethodPost, "/admin/users", core.NewUser{Username: name, Password: password(name),
			RoleID: role}, nil); code != http.StatusCreated {
			t.Fatalf("create %s: %d %s", name, code, raw)
		}
	}
	mel, mel2, adam, bob := fs.signIn("mel"), fs.signIn("mel"), fs.signIn("adam"), fs.signIn("bob")

	const pw, body = "violet kettle 47 harbour", "the plans for the harbour\n"
	root := mel.spaces()[0].RootID
	var dir core.Node
	if code, raw := mel.do(http.MethodPost, "/api/v1/nodes/"+root+"/folders", core.NameInput{Name: "Private"}, &dir); code != http.StatusCreated {
		t.Fatalf("mkdir: %d %s", code, raw)
	}
	file := mel.upload(dir.ID, "blueprint.txt", body)
	outside := mel.upload(root, "outside.txt", "not a secret\n")

	// A public link made before the lock works until then.
	var link struct {
		URL string `json:"url"`
	}
	if code, raw := mel.do(http.MethodPost, "/api/v1/shares", map[string]any{"node_id": file, "kind": "link"}, &link); code >= 300 || link.URL == "" {
		t.Fatalf("share: %d %s", code, raw)
	}
	u, err := url.Parse(link.URL)
	if err != nil {
		t.Fatal(err)
	}
	visitor := &v4Client{fs: fs, name: "visitor"}
	if code, got := visitor.raw(http.MethodGet, u.Path+"/dl/"+file); code != http.StatusOK || got != body {
		t.Fatalf("the link before the lock: %d %q", code, got)
	}
	// Bob may edit the folder.
	var bobID string
	if err := fs.d.DB.QueryRow(ctx, `SELECT id FROM users WHERE username = 'bob'`).Scan(&bobID); err != nil {
		t.Fatal(err)
	}
	if code, raw := mel.do(http.MethodPost, "/api/v1/nodes/"+dir.ID+"/grants", core.GrantInput{SubjectType: core.SubjectUser,
		SubjectID: bobID, Role: core.GrantEditor}, nil); code >= 300 {
		t.Fatalf("grant: %d %s", code, raw)
	}

	lock := "/api/v1/nodes/" + dir.ID + "/lock"
	pass := map[string]string{"password": pw}
	if code, _ := bob.do(http.MethodPost, lock, pass, nil); code != http.StatusForbidden {
		t.Fatalf("an editor may not lock: %d", code)
	}
	if code, raw := mel.do(http.MethodPost, lock, map[string]string{"password": "short"}, nil); code != http.StatusBadRequest && code != http.StatusUnprocessableEntity {
		t.Fatalf("a short password: %d %s", code, raw)
	}
	var locked core.Node
	if code, raw := mel.do(http.MethodPost, lock, pass, &locked); code != http.StatusOK || !locked.Locked || !locked.LockOpen ||
		strings.Contains(string(raw), pw) {
		t.Fatalf("lock: %d %s", code, raw)
	}

	// The server keeps no key of its own to the content.
	var plain int
	if err := fs.d.DB.QueryRow(ctx, `SELECT COUNT(*) FROM blobs b JOIN file_versions v ON v.blob_id = b.id
		WHERE v.node_id = ? AND length(COALESCE(b.wrapped_dek, x'')) > 0`, file).Scan(&plain); err != nil || plain != 0 {
		t.Fatalf("%d blobs of the locked file still have a server key (%v)", plain, err)
	}

	if code, got := mel.raw(http.MethodGet, "/api/v1/nodes/"+file+"/content"); code != http.StatusOK || got != body {
		t.Fatalf("the session that locked it: %d %q", code, got)
	}
	closed := func(t *testing.T, c *v4Client) {
		t.Helper()
		for _, rt := range []struct {
			method, path string
			body         any
		}{
			{"GET", "/api/v1/nodes/" + file, nil},
			{"GET", "/api/v1/nodes/" + file + "/content", nil},
			{"GET", "/api/v1/nodes/" + file + "/content?inline=1", nil},
			{"GET", "/api/v1/nodes/" + file + "/thumb", nil},
			{"GET", "/api/v1/nodes/" + file + "/versions", nil},
			{"GET", "/api/v1/nodes/" + file + "/breadcrumbs", nil},
			{"GET", "/api/v1/nodes/" + dir.ID + "/children", nil},
			{"GET", "/api/v1/nodes/" + dir.ID + "/stats", nil},
			{"POST", "/api/v1/archives", map[string]any{"node_ids": []string{dir.ID}}},
			{"POST", "/api/v1/nodes/copy", map[string]any{"ids": []string{dir.ID}, "dest": c.spaces()[0].RootID}},
			{"POST", "/api/v1/nodes/move", map[string]any{"ids": []string{file}, "dest": c.spaces()[0].RootID}},
			{"POST", "/api/v1/nodes/" + dir.ID + "/folders", map[string]string{"name": "x"}},
			{"PATCH", "/api/v1/nodes/" + file, map[string]string{"name": "x"}},
			{"POST", "/api/v1/upload-batches", core.BatchInput{FolderID: dir.ID, Files: []core.UploadFileInput{{ClientRef: "a",
				RelPath: "x.txt", Size: 1}}}},
		} {
			code, raw := c.do(rt.method, rt.path, rt.body, nil)
			if code != http.StatusLocked || !strings.Contains(string(raw), "node_locked") || strings.Contains(string(raw), "harbour\n") {
				t.Errorf("%s %s as %s: %d %.200s, want 423 node_locked", rt.method, rt.path, c.name, code, raw)
			}
		}
		for _, p := range []string{"/api/v1/search?q=blueprint", "/api/v1/recent", "/api/v1/starred", "/api/v1/shared-with-me"} {
			if code, raw := c.raw(http.MethodGet, p); code != http.StatusOK || strings.Contains(raw, "blueprint") {
				t.Errorf("%s as %s: %d %.300s", p, c.name, code, raw)
			}
		}
	}
	t.Run("the owner's other session", func(t *testing.T) { closed(t, mel2) })
	t.Run("someone it is shared with", func(t *testing.T) { closed(t, bob) })
	t.Run("an administrator", func(t *testing.T) {
		closed(t, adam)
		if code, got := adam.raw(http.MethodGet, "/api/v1/nodes/"+outside+"/content"); code != http.StatusOK || got != "not a secret\n" {
			t.Errorf("an unlocked file: %d %q", code, got)
		}
		adam.elevate()
		for _, pass := range []string{"not the password", pw} { // it is mel's folder: nobody else decides about its password
			if code, _ := adam.do(http.MethodPost, lock+"/remove", map[string]string{"password": pass}, nil); code != http.StatusForbidden {
				t.Errorf("an administrator removes the password: %d", code)
			}
		}
		closed(t, adam)
	})

	t.Run("public links", func(t *testing.T) {
		if code, got := visitor.raw(http.MethodGet, u.Path+"/dl/"+file); code == http.StatusOK || strings.Contains(got, "harbour") {
			t.Errorf("the old link still opens the file: %d", code)
		}
		if code, raw := visitor.do(http.MethodGet, u.Path+"/api", nil, nil); code == http.StatusOK || strings.Contains(string(raw), "blueprint") {
			t.Errorf("the old link still shows the file: %d %s", code, raw)
		}
		for _, id := range []string{file, dir.ID} {
			if code, raw := mel.do(http.MethodPost, "/api/v1/shares", map[string]any{"node_id": id, "kind": "link"}, nil); code != http.StatusLocked {
				t.Errorf("a new link to a locked item: %d %s", code, raw)
			}
		}
	})

	t.Run("wrong and right passwords", func(t *testing.T) {
		if code, raw := bob.do(http.MethodPost, lock+"/open", map[string]string{"password": pw + "!"}, nil); code != http.StatusUnprocessableEntity {
			t.Fatalf("a wrong password: %d %s", code, raw)
		}
		var nl core.NodeLock
		if code, raw := bob.do(http.MethodPost, lock+"/open", pass, &nl); code != http.StatusOK || !nl.Open || nl.OpenUntil == nil {
			t.Fatalf("open: %d %s", code, raw)
		}
		if code, got := bob.raw(http.MethodGet, "/api/v1/nodes/"+file+"/content"); code != http.StatusOK || got != body {
			t.Fatalf("after opening: %d %q", code, got)
		}
		closed(t, mel2) // only bob's session opened it
		// Signing out closes it: a new session has to enter the password.
		if code, raw := bob.do(http.MethodPost, "/api/v1/auth/logout", nil, nil); code >= 300 {
			t.Fatalf("sign-out: %d %s", code, raw)
		}
		bob = fs.signIn("bob")
		closed(t, bob)
	})

	t.Run("guessing is limited", func(t *testing.T) {
		limited := false
		for range 15 {
			code, _ := bob.do(http.MethodPost, lock+"/open", map[string]string{"password": "guess guess guess"}, nil)
			if code == http.StatusTooManyRequests {
				limited = true
				break
			}
		}
		if !limited {
			t.Error("15 wrong passwords in a row were all checked")
		}
		if code, _ := bob.do(http.MethodPost, lock+"/open", pass, nil); code != http.StatusTooManyRequests {
			t.Errorf("the right password while limited: %d", code)
		}
		if code, raw := mel2.do(http.MethodPost, lock+"/open", pass, nil); code != http.StatusOK {
			t.Errorf("another account is limited too: %d %s", code, raw)
		}
	})

	t.Run("audit", func(t *testing.T) {
		for _, a := range []string{core.ActFileLock, core.ActFileLockOpen, core.ActFileLockFail} {
			page, err := fs.d.Audit.Query(ctx, core.AuditQuery{Action: a})
			if err != nil || len(page.Items) == 0 {
				t.Errorf("no %s entry (%v)", a, err)
			}
			for _, r := range page.Items {
				if strings.Contains(string(r.Details), pw) || strings.Contains(string(r.Details), "guess") {
					t.Errorf("a password in the audit log: %s", r.Details)
				}
			}
		}
	})

	t.Run("remove", func(t *testing.T) {
		if code, _ := bob.do(http.MethodPost, lock+"/remove", pass, nil); code != http.StatusForbidden && code != http.StatusTooManyRequests {
			t.Fatalf("an editor removes the password: %d", code)
		}
		if code, raw := mel.do(http.MethodPost, lock+"/remove", pass, nil); code != http.StatusOK {
			t.Fatalf("remove: %d %s", code, raw)
		}
		if code, got := bob.raw(http.MethodGet, "/api/v1/nodes/"+file+"/content"); code != http.StatusOK || got != body {
			t.Fatalf("after removing the password: %d %q", code, got)
		}
		if code, got := visitor.raw(http.MethodGet, u.Path+"/dl/"+file); code != http.StatusOK || got != body {
			t.Fatalf("the old link works again: %d %q", code, got)
		}
	})
}

// TestAdminOpensEveryonesFiles checks the default of
// auth.admin_can_access_files: a built-in administrator lists every personal
// and group space and opens what is in them, recorded in the audit log; a
// member sees nothing of others, and neither does the administrator once the
// setting is off.
func TestAdminOpensEveryonesFiles(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a server")
	}
	fs := startFunnelServer(t)
	ctx := context.Background()
	if code, raw := fs.adminCall(http.MethodPatch, "/admin/settings", map[string]any{"auth.require_2fa": "off"}, nil); code != http.StatusOK {
		t.Fatalf("auth.require_2fa off: %d %s", code, raw)
	}
	ids := map[string]string{}
	for name, role := range map[string]string{"mel": "member", "bob": "member", "adam": "admin"} {
		var res core.UserCreated
		if code, raw := fs.adminCall(http.MethodPost, "/admin/users", core.NewUser{Username: name, Password: password(name),
			RoleID: role}, &res); code != http.StatusCreated {
			t.Fatalf("create %s: %d %s", name, code, raw)
		}
		ids[name] = res.User.ID
	}
	var team core.Group
	if code, raw := fs.adminCall(http.MethodPost, "/admin/groups", core.GroupInput{Name: "Design"}, &team); code != http.StatusCreated {
		t.Fatalf("group: %d %s", code, raw)
	}
	if code, raw := fs.adminCall(http.MethodPut, "/admin/groups/"+team.ID+"/members/"+ids["mel"],
		core.RoleInput{Role: core.GroupRoleMember}, nil); code != http.StatusNoContent {
		t.Fatalf("mel into Design: %d %s", code, raw)
	}
	mel, adam, bob := fs.signIn("mel"), fs.signIn("adam"), fs.signIn("bob")
	var files []string
	for _, s := range mel.spaces() {
		if s.Kind == core.SpaceUser || s.ID == team.SpaceID {
			files = append(files, mel.upload(s.RootID, "of-mel.txt", "from "+s.ID))
		}
	}
	if len(files) != 2 {
		t.Fatalf("mel has %d places", len(files))
	}
	seen := map[string]bool{}
	for _, s := range adam.spaces() {
		seen[s.ID] = true
		if s.ID == team.SpaceID && s.Member {
			t.Error("the administrator is shown as a member of Design")
		}
	}
	if !seen[team.SpaceID] || len(seen) != 6 { // 4 accounts, Design, the public workspace
		t.Fatalf("spaces of the administrator: %v", seen)
	}
	for _, f := range files {
		if code, got := adam.raw(http.MethodGet, "/api/v1/nodes/"+f+"/content"); code != http.StatusOK || !strings.HasPrefix(got, "from ") {
			t.Errorf("administrator: %d %q", code, got)
		}
		if code, _ := bob.raw(http.MethodGet, "/api/v1/nodes/"+f+"/content"); code != http.StatusNotFound {
			t.Errorf("another member: %d, want 404", code)
		}
	}
	page, err := fs.d.Audit.Query(ctx, core.AuditQuery{Action: core.ActAdminFileAccess})
	if err != nil || len(page.Items) == 0 {
		t.Errorf("no admin.file_access entry (%v)", err)
	}
	// The usage an administrator sees counts the group folder too.
	var acc core.UserAccess
	if code, raw := adam.do(http.MethodGet, "/api/v1/admin/users/"+ids["mel"]+"/access", nil, &acc); code != http.StatusOK ||
		acc.Usage == nil || acc.Usage.SharedBytes == 0 || acc.Usage.UsedBytes <= acc.Usage.SharedBytes {
		t.Errorf("access preview usage: %d %s", code, raw)
	}

	if code, raw := fs.adminCall(http.MethodPatch, "/admin/settings", map[string]any{"auth.admin_can_access_files": false}, nil); code != http.StatusOK {
		t.Fatalf("setting off: %d %s", code, raw)
	}
	for _, f := range files {
		if code, _ := adam.raw(http.MethodGet, "/api/v1/nodes/"+f+"/content"); code != http.StatusNotFound {
			t.Errorf("administrator with the setting off: %d, want 404", code)
		}
	}
}
