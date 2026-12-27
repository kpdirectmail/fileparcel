package cli

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fileparcel/internal/core"
	"fileparcel/internal/ids"
)

// TestFilesLock runs "files lock" against the fake API: the right request,
// the password only in the body, and output that says what happened.
func TestFilesLock(t *testing.T) {
	f := newFakeAPI(t)
	docs := f.addFolder(f.myRoot(), "Docs")
	url := "/api/v1/nodes/" + docs + "/lock"
	now := time.Now()
	lock := core.NodeLock{ID: ids.New(ids.PrefixLock), NodeID: docs, NodeName: "Docs", NodeKind: core.KindFolder, Hint: "usual",
		CreatedAt: now, UpdatedAt: now, Open: true}
	node := core.Node{ID: docs, Kind: core.KindFolder, Name: "Docs", LockID: lock.ID, Locked: true, LockOpen: true}
	f.handle("POST", "/api/v1/nodes/{id}/lock", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, node) })
	f.handle("GET", "/api/v1/nodes/{id}/lock", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, lock) })
	f.handle("PATCH", "/api/v1/nodes/{id}/lock", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, lock) })
	f.handle("POST", "/api/v1/nodes/{id}/lock/open", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, lock) })
	f.handle("POST", "/api/v1/nodes/{id}/lock/close", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	f.handle("POST", "/api/v1/nodes/{id}/lock/remove", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, node) })
	dir := t.TempDir()
	cur, next := filepath.Join(dir, "cur"), filepath.Join(dir, "next")
	for p, s := range map[string]string{cur: "violet-harbour-19\n", next: "amber-lantern-52\n"} {
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		args  []string
		stdin string
		req   string
		body  string
		out   string
	}{
		{[]string{"set", "/My files/Docs", "--hint", "usual", "--password-stdin"}, "violet-harbour-19\n", "POST " + url,
			`{"password":"violet-harbour-19","hint":"usual"}`, "cannot be recovered"},
		{[]string{"open", "Docs", "--password-file", cur}, "", "POST " + url + "/open", `{"password":"violet-harbour-19"}`, "opened /My files/Docs"},
		{[]string{"close", "Docs"}, "", "POST " + url + "/close", "", "closed /My files/Docs"},
		{[]string{"edit", "Docs", "--password-file", cur, "--new-password-file", next}, "", "PATCH " + url,
			`{"password":"violet-harbour-19","new_password":"amber-lantern-52"}`, "changed the password"},
		{[]string{"edit", "Docs", "--password-file", cur, "--hint", ""}, "", "PATCH " + url,
			`{"password":"violet-harbour-19","hint":""}`, "changed the hint"},
		{[]string{"remove", "Docs", "--password-file", cur}, "", "POST " + url + "/remove", `{"password":"violet-harbour-19"}`, "removed the password"},
	} {
		res := f.run(t, c.stdin, append([]string{"files", "lock"}, c.args...)...)
		if res.code != 0 || !strings.Contains(res.stdout+res.stderr, c.out) {
			t.Fatalf("%v: %+v", c.args, res)
		}
		if got := strings.TrimSpace(string(f.body(c.req))); got != c.body {
			t.Fatalf("%v sent %s, want %s", c.args, got, c.body)
		}
		if strings.Contains(res.stdout+res.stderr, "violet-harbour") {
			t.Fatalf("%v prints the password: %+v", c.args, res)
		}
	}
	if res := f.run(t, "", "files", "lock", "show", "Docs"); res.code != 0 || !strings.Contains(res.stdout+res.stderr, "no password") {
		t.Fatalf("show without a lock: %+v", res)
	}
	f.nodes[docs].LockID, f.nodes[docs].Locked = lock.ID, true
	if res := f.run(t, "", "files", "lock", "show", "Docs"); res.code != 0 || !strings.Contains(res.stdout, "usual") {
		t.Fatalf("show: %+v", res)
	}
	if res := f.run(t, "", "files", "ls"); res.code != 0 || !strings.Contains(res.stdout, "locked") {
		t.Fatalf("ls does not mark the folder: %+v", res)
	}
	if res := f.run(t, "", "files", "tree"); res.code != 0 || !strings.Contains(res.stdout, "Docs") {
		t.Fatalf("tree stops at a locked folder: %+v", res)
	}
	if res := f.run(t, "", "files", "lock", "edit", "Docs"); res.code != ExitUsage {
		t.Fatalf("edit with nothing to change: %+v", res)
	}
	// The refusal of a closed item says what to do.
	f.handle("GET", "/api/v1/nodes/"+docs+"/children", func(w http.ResponseWriter, r *http.Request) {
		writeErr(w, core.Errorf(core.ErrNodeLocked, "“Docs” is locked with a password"))
	})
	if res := f.run(t, "", "files", "get", "Docs/a.txt", dir); res.code == 0 || !strings.Contains(res.stderr, "files lock open") {
		t.Fatalf("no hint how to open it: %+v", res)
	}
}

// TestLockAndWorkspaceOffline runs the commands against a real installation
// whose server is stopped.
func TestLockAndWorkspaceOffline(t *testing.T) {
	h, _ := lcInitTestHome(t)
	off := func(stdin string, args ...string) cliResult {
		t.Helper()
		return runArgs(t, stdin, append([]string{"--home", h.Dir(), "--offline"}, args...)...)
	}
	must := func(stdin string, args ...string) string {
		t.Helper()
		res := off(stdin, args...)
		if res.code != 0 {
			t.Fatalf("%v: %+v", args, res)
		}
		return res.stdout + res.stderr
	}
	local := filepath.Join(t.TempDir(), "plan.txt")
	if err := os.WriteFile(local, []byte("the plan"), 0o600); err != nil {
		t.Fatal(err)
	}
	must("", "files", "mkdir", "Docs")
	must("", "files", "put", local, "/My files/Docs")
	must("violet-harbour-19\n", "files", "lock", "set", "Docs", "--password-stdin")
	if res := off("", "files", "ls", "Docs"); res.code == 0 || !strings.Contains(res.stderr, "password") {
		t.Fatalf("ls of a locked folder: %+v", res)
	}
	if res := off("violet-harbour-19\n", "files", "lock", "open", "Docs", "--password-stdin"); res.code == 0 || !strings.Contains(res.stderr, "service start") {
		t.Fatalf("open offline: %+v", res)
	}
	if res := off("not-the-password\n", "files", "lock", "remove", "Docs", "--password-stdin"); res.code == 0 {
		t.Fatalf("removed with a wrong password: %+v", res)
	}
	must("violet-harbour-19\n", "files", "lock", "remove", "Docs", "--password-stdin")
	if out := must("", "files", "ls", "Docs"); !strings.Contains(out, "plan.txt") {
		t.Fatalf("after removing the password: %s", out)
	}

	// The public workspace.
	if out := must("", "group", "workspace"); !strings.Contains(out, "Public workspace") || !strings.Contains(out, "always") {
		t.Fatalf("workspace: %s", out)
	}
	must("", "group", "workspace", "set", "member", "view")
	must("", "role", "create", "Finance")
	must("", "group", "workspace", "set", "finance", "manage")
	var ws core.Workspace
	if err := json.Unmarshal([]byte(must("", "--json", "group", "workspace", "show")), &ws); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, a := range ws.Access {
		got[a.Name] = a.Access
	}
	if got["Member"] != "view" || got["Finance"] != "manage" || got["Owner"] != "manage" {
		t.Fatalf("access %v", got)
	}
	if out := must("", "group", "workspace", "set", "finance", "default"); !strings.Contains(out, "base role") {
		t.Fatal(out)
	}
	if res := off("", "group", "workspace", "set", "member", "write"); res.code != ExitUsage {
		t.Fatalf("bad level: %+v", res)
	}
	if res := off("", "group", "workspace", "set", "admin", "none"); res.code == 0 {
		t.Fatalf("took the admins' access away: %+v", res)
	}
	if res := off("", "-y", "group", "delete", "Public workspace"); res.code == 0 {
		t.Fatalf("deleted the public workspace: %+v", res)
	}
	if out := must("", "group", "members", "Public workspace"); !strings.Contains(out, "everyone") {
		t.Fatalf("members: %s", out)
	}
	must("", "files", "put", local, "/Team/Public workspace")
	if out := must("", "--as", "admin", "whoami"); !strings.Contains(out, "Public workspace") {
		t.Fatalf("whoami: %s", out)
	}
}
