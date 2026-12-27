package wire

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"fileparcel/internal/core"
)

// TestAccessEndsEverywhere: what stayed open, or was still told, after
// somebody's access had ended (through a running server).
func TestAccessEndsEverywhere(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a server")
	}
	fs := startFunnelServer(t)
	id := fs.people(map[string]string{"mel": "member", "bob": "member", "ada": "admin"})
	mel, bob, ada := fs.signIn("mel"), fs.signIn("bob"), fs.signIn("ada")
	root := mel.spaces()[0].RootID
	grant := func(node, user, role string) string {
		t.Helper()
		var g core.Grant
		if code, raw := mel.do(http.MethodPost, "/api/v1/nodes/"+node+"/grants", core.GrantInput{SubjectType: core.SubjectUser, SubjectID: user, Role: role}, &g); code >= 300 {
			t.Fatalf("grant: %d %s", code, raw)
		}
		return g.ID
	}

	// A link that takes uploads: its creator could change files, then only look.
	inbox := mel.mkdir(root, "Inbox")
	grant(inbox, id["bob"], core.GrantManager)
	var link core.Share
	if code, raw := bob.do(http.MethodPost, "/api/v1/shares", map[string]any{"node_id": inbox, "kind": "link", "allow_upload": true}, &link); code >= 300 {
		t.Fatalf("share: %d %s", code, raw)
	}
	u, err := url.Parse(link.URL)
	if err != nil {
		t.Fatal(err)
	}
	visitor := &v4Client{fs: fs, name: "visitor"}
	offers := func() bool {
		t.Helper()
		var in core.PublicShareInfo
		if code, raw := visitor.do(http.MethodGet, u.Path+"/api", nil, &in); code != http.StatusOK {
			t.Fatalf("the link: %d %s", code, raw)
		}
		return in.Share.AllowUpload
	}
	if !offers() {
		t.Fatal("the link does not take uploads")
	}
	var b core.UploadBatch
	if code, raw := visitor.do(http.MethodPost, u.Path+"/api/upload-batches", core.BatchInput{Files: oneFile("a.txt", 3)}, &b); code != http.StatusCreated {
		t.Fatalf("upload: %d %s", code, raw)
	}
	g := grant(inbox, id["bob"], core.GrantViewer)
	if offers() {
		t.Error("the link still offers uploads that would be refused")
	}
	if code, raw := visitor.do(http.MethodPost, u.Path+"/api/upload-batches/"+b.ID+"/files", oneFile("b.txt", 3), nil); code != http.StatusForbidden || strings.Contains(string(raw), "Inbox") {
		t.Errorf("more files for an upload that was open: %d %s", code, raw)
	}

	// Without any access the list of links does not follow a new name.
	names := func() string {
		t.Helper()
		var page core.Page[core.Share]
		if code, raw := bob.do(http.MethodGet, "/api/v1/shares", nil, &page); code != http.StatusOK || len(page.Items) != 1 {
			t.Fatalf("bob's links: %d %s", code, raw)
		}
		return page.Items[0].NodeName
	}
	if names() != "Inbox" {
		t.Fatalf("bob's link is named %q", names())
	}
	if code, raw := mel.do(http.MethodDelete, "/api/v1/nodes/"+inbox+"/grants/"+g, nil, nil); code >= 300 {
		t.Fatalf("revoke: %d %s", code, raw)
	}
	if code, raw := mel.do(http.MethodPatch, "/api/v1/nodes/"+inbox, map[string]any{"name": "Layoffs"}, nil); code >= 300 {
		t.Fatalf("rename: %d %s", code, raw)
	}
	if got := names(); got != "" {
		t.Errorf("bob's list of links names the folder %q", got)
	}

	// A token does not tell where its owner signs in.
	bob.elevate()
	var tok struct {
		Secret string `json:"secret"`
	}
	if code, raw := bob.do(http.MethodPost, "/api/v1/me/tokens", map[string]any{"name": "t", "scopes": []string{core.ScopeFilesRead}}, &tok); code >= 300 || tok.Secret == "" {
		t.Fatalf("token: %d %s", code, raw)
	}
	var act core.Page[core.AuditRecord]
	if code, raw, _ := call(t, fs.main, http.MethodGet, fs.https+"/api/v1/activity", map[string]string{"Authorization": "Bearer " + tok.Secret}, nil, &act); code != http.StatusOK || len(act.Items) == 0 {
		t.Fatalf("activity for the token: %d %s", code, raw)
	}
	for _, r := range act.Items {
		if r.IP != "" || r.UserAgent != "" {
			t.Errorf("the token reads %s from %q with %q", r.Action, r.IP, r.UserAgent)
		}
	}
	if code, raw := bob.do(http.MethodGet, "/api/v1/activity", nil, &act); code != http.StatusOK || act.Items[0].IP == "" {
		t.Errorf("bob's own session: %d %s", code, raw)
	}

	// The event stream of a disabled or deleted account ends at once.
	ada.elevate()
	for _, end := range []struct {
		who          *v4Client
		method, path string
	}{{bob, http.MethodPost, "/disable"}, {mel, http.MethodDelete, ""}} {
		s := end.who.stream()
		if code, raw := ada.do(end.method, "/api/v1/admin/users/"+id[end.who.name]+end.path, nil, nil); code >= 300 {
			t.Fatalf("close the account of %s: %d %s", end.who.name, code, raw)
		}
		if !s.closed(5 * time.Second) {
			t.Errorf("the event stream of %s is still open", end.who.name)
		}
	}
}
