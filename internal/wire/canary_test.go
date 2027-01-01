package wire

import (
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"fileparcel/internal/core"
)

// canary marks what somebody must not see: every name, text and file that
// was written after they lost access holds it.
const canary = "zqxcanary"

// TestNothingAfterAccessIsLost walks every route as a person who was taken
// out of a group (with links, stars, uploads and a token from before), as a
// member and a guest who never belonged to it, and as a stranger. None of
// them may learn what happened there since, whatever id they know.
func TestNothingAfterAccessIsLost(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a server")
	}
	fs := startFunnelServer(t)
	id := fs.people(map[string]string{"mel": "member", "bob": "member", "eve": "member", "gus": "guest"})
	must := func(code int, raw []byte) {
		t.Helper()
		if code >= 300 {
			t.Fatalf("%d %s", code, raw)
		}
	}
	var team core.Group
	must(fs.adminCall(http.MethodPost, "/admin/groups", core.GroupInput{Name: "Team"}, &team))
	for _, n := range []string{"mel", "bob"} {
		must(fs.adminCall(http.MethodPut, "/admin/groups/"+team.ID+"/members/"+id[n], map[string]string{"role": "manager"}, nil))
	}
	// Thousands of questions, all from one address.
	must(fs.adminCall(http.MethodPatch, "/admin/settings", map[string]any{"ratelimit.api_rps": 10000, "ratelimit.api_burst": 100000, "ratelimit.share_per_min": 100000}, nil))
	mel, bob, eve, gus := fs.signIn("mel"), fs.signIn("bob"), fs.signIn("eve"), fs.signIn("gus")
	groupRoot := func(c *v4Client) string {
		for _, s := range c.spaces() {
			if s.GroupID == team.ID {
				return s.RootID
			}
		}
		return ""
	}
	root := groupRoot(mel)
	known := []string{root, team.ID, id["bob"], id["mel"]}
	know := func(ids ...string) { known = append(known, ids...) }

	// What mel has from her time in the group and from a folder of bob's.
	folder := mel.mkdir(root, "Harbour")
	inner := mel.mkdir(folder, "Quay")
	file := mel.upload(folder, "plan.txt", "as it was")
	private := bob.mkdir(bob.spaces()[0].RootID, "Notes")
	note := bob.upload(private, "note.txt", "as it was")
	var grant core.Grant
	must(bob.do(http.MethodPost, "/api/v1/nodes/"+private+"/grants", core.GrantInput{SubjectType: core.SubjectUser, SubjectID: id["mel"], Role: core.GrantManager}, &grant))
	know(folder, inner, file, private, note, grant.ID)
	for _, n := range []string{folder, file, private, note} {
		must(mel.do(http.MethodPut, "/api/v1/nodes/"+n+"/star", nil, nil))
		must(mel.do(http.MethodGet, "/api/v1/nodes/"+n, nil, nil))
	}
	var paths []string // of mel's links
	share := func(in map[string]any) {
		t.Helper()
		var s core.Share
		must(mel.do(http.MethodPost, "/api/v1/shares", in, &s))
		u, err := url.Parse(s.URL)
		if err != nil {
			t.Fatal(err)
		}
		know(s.ID, strings.TrimPrefix(u.Path, "/s/"))
		paths = append(paths, u.Path)
	}
	share(map[string]any{"node_id": folder, "kind": "link", "password": "violet kettle 47"})
	share(map[string]any{"node_id": file, "kind": "link"})
	share(map[string]any{"node_id": inner, "kind": "request", "title": "Photos"})
	share(map[string]any{"node_id": private, "kind": "link"})
	visitor := &v4Client{fs: fs, name: "a visitor"}
	if code, _ := visitor.do(http.MethodPost, paths[0]+"/api/password", map[string]string{"password": "wrong"}, nil); code != http.StatusUnauthorized {
		t.Fatalf("a wrong link password: %d", code)
	}
	must(visitor.do(http.MethodGet, paths[1]+"/api", nil, nil))
	var open core.UploadBatch
	if code, raw := mel.declare(core.BatchInput{FolderID: folder, Files: oneFile("unfinished.txt", 4)}, &open); code != http.StatusCreated {
		t.Fatalf("batch: %d %s", code, raw)
	}
	know(open.ID, open.Files[0].ID)
	announce := func(c *v4Client, title string) {
		t.Helper()
		var a core.Announcement
		must(c.do(http.MethodPost, "/api/v1/announcements", map[string]any{"group_id": team.ID, "title": title, "body": title, "important": true}, &a))
		know(a.ID)
	}
	announce(bob, "Welcome")
	ticket := func(ids ...string) string {
		t.Helper()
		var a core.ArchiveTicketResponse
		must(mel.do(http.MethodPost, "/api/v1/archives", core.ArchiveInput{NodeIDs: ids}, &a))
		return a.URL
	}
	archives := []string{ticket(folder), ticket(private)}
	var tok struct {
		Secret string `json:"secret"`
	}
	must(mel.do(http.MethodPost, "/api/v1/me/tokens", core.TokenInput{Name: "laptop", Scopes: []string{core.ScopeFilesRead, core.ScopeFilesWrite, core.ScopeShares}}, &tok))
	events := map[string]*v4Stream{"mel": mel.stream(), "eve": eve.stream(), "gus": gus.stream()}

	// She loses both …
	must(fs.adminCall(http.MethodDelete, "/admin/groups/"+team.ID+"/members/"+id["mel"], nil, nil))
	must(bob.do(http.MethodDelete, "/api/v1/nodes/"+private+"/grants/"+grant.ID, nil, nil))
	// … and everything there changes.
	rename := func(c *v4Client, n, name string) {
		t.Helper()
		must(c.do(http.MethodPatch, "/api/v1/nodes/"+n, map[string]string{"name": name}, nil))
	}
	rename(bob, folder, canary+" folder")
	rename(bob, inner, canary+" inner")
	rename(bob, file, canary+".txt")
	rename(bob, private, canary+" private")
	rename(bob, note, canary+" note.txt")
	later := bob.upload(folder, canary+" later.txt", canary+" content")
	gone := bob.upload(folder, canary+" gone.txt", canary+" content")
	secret := bob.upload(private, canary+" secret.txt", canary+" content")
	vault := bob.mkdir(folder, canary+" vault")
	know(later, gone, secret, vault, bob.upload(vault, canary+" vault.txt", canary+" content"))
	must(bob.do(http.MethodPost, "/api/v1/nodes/trash", map[string]any{"ids": []string{gone}}, nil))
	bob.lock(vault, "violet kettle 47 harbour")
	var vs []core.FileVersion
	must(bob.do(http.MethodGet, "/api/v1/nodes/"+later+"/versions", nil, &vs))
	know(vs[0].ID)
	var theirs core.Share
	must(bob.do(http.MethodPost, "/api/v1/shares", map[string]any{"node_id": folder, "kind": "link", "title": "For visitors", "password": "violet kettle 47"}, &theirs))
	u, _ := url.Parse(theirs.URL)
	know(theirs.ID)
	known = append(known, strings.TrimPrefix(u.Path, "/s/")) // a link is for whoever has it, but it has a password
	must(fs.adminCall(http.MethodPatch, "/admin/groups/"+team.ID, map[string]string{"name": canary + " team", "description": canary}, nil))
	announce(bob, canary+" news")
	tree := func() string {
		t.Helper()
		var out []string
		for _, n := range []string{root, folder, private} {
			var p core.Page[core.Node]
			must(bob.do(http.MethodGet, "/api/v1/nodes/"+n+"/children?limit=200", nil, &p))
			for _, c := range p.Items {
				out = append(out, c.ID+" "+c.Name+" "+c.VersionID+" "+c.ParentID)
			}
		}
		slices.Sort(out)
		return strings.Join(out, "\n")
	}
	before := tree()
	if strings.Count(before, canary) < 6 {
		t.Fatalf("the canaries are not where they should be:\n%s", before)
	}

	leak := func(who, what, body string) {
		t.Helper()
		if i := strings.Index(strings.ToLower(body), canary); i >= 0 {
			t.Errorf("%s: %s tells: …%s…", who, what, body[max(0, i-160):min(len(body), i+80)])
		}
	}
	token := &v4Client{fs: fs, name: "mel's token"}
	people := map[string]func(method, path string, body any) (int, []byte){}
	for _, c := range []*v4Client{mel, eve, gus, visitor} {
		people[c.name] = func(method, path string, body any) (int, []byte) { return c.do(method, path, body, nil) }
	}
	people[token.name] = func(method, path string, body any) (int, []byte) {
		code, raw, _ := call(t, fs.main, method, fs.https+path, map[string]string{"Authorization": "Bearer " + tok.Secret}, body, nil)
		return code, raw
	}

	param := regexp.MustCompile(`\{[^}]+\}`)
	expand := func(route string) []string {
		out := []string{route}
		for range param.FindAllString(route, -1) {
			var next []string
			for _, r := range out {
				loc := param.FindStringIndex(r)
				for _, k := range known {
					next = append(next, r[:loc[0]]+k+r[loc[1]:])
				}
			}
			out = next
		}
		return out
	}
	queries := map[string][]string{"/api/v1/search": {"?q=zqx", "?q=later", "?q=txt&kind=file"}, "/api/v1/users/lookup": {"?q=zqx", "?q=bob"},
		"/api/v1/chat/people": {"?q=zqx", ""}, "/api/v1/groups": {"", "?q=zqx"}, "/api/v1/shares": {"", "?kind=request", "?status=inactive"}}
	answers := map[int]int{}
	for _, rt := range mountedRoutes(t, fs.d) {
		method, route, _ := strings.Cut(rt, " ")
		if method != http.MethodGet || route == "/api/v1/events" || strings.Contains(route, "*") {
			continue
		}
		qs := queries[route]
		if qs == nil {
			qs = []string{""}
		}
		for who, do := range people {
			for _, path := range expand(route) {
				for _, q := range qs {
					code, raw := do(method, path+q, nil)
					if code == http.StatusTooManyRequests && route == "/api/v1/auth/invite/{token}" {
						break // nobody gets to guess invitations
					}
					answers[code]++
					leak(who, method+" "+path+q, string(raw))
				}
			}
		}
	}
	t.Logf("the answers: %v", answers)
	if answers[http.StatusTooManyRequests] > 0 || answers[http.StatusOK] < 100 {
		t.Errorf("too many questions were not answered: %v", answers)
	}
	for _, a := range archives { // tickets from before
		_, raw := mel.do(http.MethodGet, a, nil, nil)
		leak("mel", "her old archive "+a, string(raw))
	}

	// Changing something there fails, and the refusal names nothing.
	own := mel.spaces()[0].RootID
	str := func(s string) json.RawMessage { b, _ := json.Marshal(s); return b }
	for who, do := range people {
		for _, k := range known {
			for _, w := range []struct {
				method, path string
				body         any
			}{
				{"POST", "/api/v1/nodes/copy", map[string]any{"ids": []string{k}, "dest": own}},
				{"POST", "/api/v1/nodes/move", map[string]any{"ids": []string{k}, "dest": own}},
				{"POST", "/api/v1/nodes/copy", map[string]any{"ids": []string{own}, "dest": k}},
				{"POST", "/api/v1/nodes/trash", map[string]any{"ids": []string{k}}},
				{"POST", "/api/v1/trash/restore", map[string]any{"ids": []string{k}}},
				{"POST", "/api/v1/trash/purge", map[string]any{"ids": []string{k}}},
				{"PATCH", "/api/v1/nodes/" + k, map[string]string{"name": "mine"}},
				{"POST", "/api/v1/nodes/" + k + "/folders", map[string]string{"name": "mine"}},
				{"PUT", "/api/v1/nodes/" + k + "/star", nil},
				{"DELETE", "/api/v1/nodes/" + k + "/star", nil},
				{"POST", "/api/v1/nodes/" + k + "/grants", core.GrantInput{SubjectType: core.SubjectUser, SubjectID: id["eve"], Role: core.GrantViewer}},
				{"DELETE", "/api/v1/nodes/" + folder + "/grants/" + k, nil},
				{"POST", "/api/v1/nodes/" + k + "/versions/" + vs[0].ID + "/restore", nil},
				{"POST", "/api/v1/nodes/" + k + "/lock", map[string]string{"password": "violet kettle 48 harbour"}},
				{"POST", "/api/v1/nodes/" + k + "/lock/open", map[string]string{"password": "violet kettle 48 harbour"}},
				{"POST", "/api/v1/nodes/" + k + "/lock/remove", map[string]string{"password": "violet kettle 48 harbour"}},
				{"POST", "/api/v1/archives", core.ArchiveInput{NodeIDs: []string{k}}},
				{"POST", "/api/v1/shares", map[string]any{"node_id": k, "kind": "link"}},
				{"PATCH", "/api/v1/shares/" + k, map[string]any{"title": str("mine")}},
				{"POST", "/api/v1/upload-batches", core.BatchInput{FolderID: k, Files: oneFile("mine.txt", 4)}},
				{"POST", "/api/v1/upload-batches/" + k + "/complete", nil},
				{"POST", "/api/v1/uploads/" + k + "/complete", nil},
				{"PATCH", "/api/v1/announcements/" + k, map[string]any{"title": "mine"}},
				{"POST", "/api/v1/announcements/read", map[string]any{"ids": []string{k}}},
				{"POST", "/api/v1/announcements", map[string]any{"group_id": k, "title": "mine", "body": "mine"}},
				{"DELETE", "/api/v1/announcements/" + k, nil},
				{"POST", "/api/v1/chat/direct", map[string]any{"user_id": k}},
				{"DELETE", "/api/v1/upload-batches/" + k, nil},
				{"DELETE", "/api/v1/uploads/" + k, nil},
			} {
				code, raw := do(w.method, w.path, w.body)
				leak(who, w.method+" "+w.path, string(raw))
				if code >= 500 {
					t.Errorf("%s: %s %s: %d %s", who, w.method, w.path, code, raw)
				}
			}
		}
	}
	if after := tree(); after != before {
		t.Errorf("somebody without access changed the folders:\n%s\n\nbefore:\n%s", after, before)
	}

	time.Sleep(300 * time.Millisecond) // for the last events
	for who, s := range events {
		s.mu.Lock()
		for _, e := range s.events {
			leak(who, "an event", e)
		}
		s.mu.Unlock()
	}
}
