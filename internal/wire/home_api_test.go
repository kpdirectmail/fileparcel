package wire

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"fileparcel/internal/core"
	"fileparcel/internal/homepage"
	"fileparcel/internal/settings"
	"fileparcel/internal/web/pages"
)

// TestHomeOverHTTP: what each person finds on the home screen, and that it
// names nothing they could not see elsewhere.
func TestHomeOverHTTP(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a server")
	}
	fs := startFunnelServer(t)
	id := fs.people(map[string]string{"mel": "member", "bob": "member", "gus": "guest", "adam": "admin"})
	mel, bob, gus, adam := fs.signIn("mel"), fs.signIn("bob"), fs.signIn("gus"), fs.signIn("adam")
	home := func(c *v4Client) core.HomePage {
		t.Helper()
		var h core.HomePage
		if code, raw := c.do(http.MethodGet, "/api/v1/home", nil, &h); code != http.StatusOK {
			t.Fatalf("home of %s: %d %s", c.name, code, raw)
		}
		return h
	}
	kinds := func(h core.HomePage) []string {
		var out []string
		for _, n := range h.Notices {
			out = append(out, n.Kind)
		}
		slices.Sort(out)
		return out
	}
	settings := func(in map[string]any) {
		t.Helper()
		if code, raw := fs.adminCall(http.MethodPatch, "/admin/settings", in, nil); code != http.StatusOK {
			t.Fatalf("settings %v: %d %s", in, code, raw)
		}
	}

	// As installed: everything on, nothing to report.
	h := home(mel)
	if h.Title != "" || h.Message != "" || !slices.Equal(h.Sections, homepage.DefaultSections) ||
		!slices.Equal(h.Functions, homepage.Functions) || h.Notices == nil || len(h.Notices) != 0 {
		t.Fatalf("a fresh home screen: %+v", h)
	}
	for _, c := range []*v4Client{{fs: fs, name: "nobody"}} {
		if code, _ := c.do(http.MethodGet, "/api/v1/home", nil, nil); code != http.StatusUnauthorized {
			t.Errorf("home of nobody: %d", code)
		}
	}

	// A visitor sends a file, and guesses the password of another link.
	root := mel.spaces()[0].RootID
	inbox, private := mel.mkdir(root, "Inbox"), mel.mkdir(root, "Harbour")
	share := func(in map[string]any) string {
		t.Helper()
		var s core.Share
		if code, raw := mel.do(http.MethodPost, "/api/v1/shares", in, &s); code >= 300 {
			t.Fatalf("share: %d %s", code, raw)
		}
		u, err := url.Parse(s.URL)
		if err != nil {
			t.Fatal(err)
		}
		return u.Path
	}
	request := share(map[string]any{"node_id": inbox, "kind": "request", "title": "Party photos"})
	link := share(map[string]any{"node_id": private, "kind": "link", "password": "violet kettle 47"})
	visitor := &v4Client{fs: fs, name: "visitor"}
	data := []byte("sunset")
	var b core.UploadBatch
	if code, raw := visitor.do(http.MethodPost, request+"/api/upload-batches", core.BatchInput{Uploader: "Anna", Files: oneFile("a.txt", len(data))}, &b); code != http.StatusCreated {
		t.Fatalf("batch: %d %s", code, raw)
	}
	req, err := http.NewRequest(http.MethodPut, fs.https+request+"/api/upload-batches/"+b.ID+"/small?ref="+b.Files[0].ClientRef, bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	for k, v := range visitor.headers() {
		req.Header.Set(k, v)
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("X-FP-SHA256", hex.EncodeToString(sum[:]))
	resp, err := fs.main.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if code, raw := visitor.do(http.MethodPost, request+"/api/upload-batches/"+b.ID+"/complete", nil, nil); code >= 300 || resp.StatusCode >= 300 {
		t.Fatalf("upload: %d, complete: %d %s", resp.StatusCode, code, raw)
	}
	for range 2 {
		if code, _ := visitor.do(http.MethodPost, link+"/api/password", map[string]string{"password": "wrong"}, nil); code != http.StatusUnauthorized {
			t.Fatalf("a wrong link password: %d", code)
		}
	}
	h = home(mel)
	if got := kinds(h); !slices.Equal(got, []string{core.NoticeLinkPassword, core.NoticeUpload}) {
		t.Fatalf("mel's notices: %v", got)
	}
	for _, n := range h.Notices {
		switch n.Kind {
		case core.NoticeUpload:
			if n.Who != "Anna" || n.Files != 1 || n.Bytes != int64(len(data)) || n.ShareKind != core.ShareRequest ||
				n.ShareTitle != "Party photos" || n.NodeID != inbox || n.NodeName != "Inbox" {
				t.Errorf("upload: %+v", n)
			}
		case core.NoticeLinkPassword:
			if n.Count != 2 || n.NodeName != "Harbour" || n.ShareKind != core.ShareLink {
				t.Errorf("wrong passwords: %+v", n)
			}
		}
	}

	// Bob learns that something was shared with him; he learns nothing of
	// mel's links, and mel is not told what she did herself.
	if code, raw := mel.do(http.MethodPost, "/api/v1/nodes/"+inbox+"/grants", core.GrantInput{SubjectType: core.SubjectUser, SubjectID: id["bob"],
		Role: core.GrantViewer}, nil); code >= 300 {
		t.Fatalf("grant: %d %s", code, raw)
	}
	if got := home(bob).Notices; len(got) != 1 || got[0].Kind != core.NoticeShared || got[0].Who != "mel" || got[0].NodeID != inbox ||
		got[0].NodeName != "Inbox" || got[0].Role != core.GrantViewer {
		t.Errorf("bob's notices: %+v", got)
	}
	for _, c := range []*v4Client{gus, adam} {
		if got := home(c).Notices; len(got) != 0 {
			t.Errorf("%s's notices: %+v", c.name, got)
		}
	}

	// A lock hides names, in links as well as in what was shared.
	deep := mel.mkdir(inbox, "Plans")
	if code, raw := mel.do(http.MethodPost, "/api/v1/nodes/"+deep+"/grants", core.GrantInput{SubjectType: core.SubjectUser, SubjectID: id["bob"],
		Role: core.GrantViewer}, nil); code >= 300 {
		t.Fatalf("grant: %d %s", code, raw)
	}
	if got := home(bob).Notices; len(got) != 2 {
		t.Errorf("bob's notices before the lock: %+v", got)
	}
	inner := mel.mkdir(private, "Quay")
	share(map[string]any{"node_id": inner, "kind": "link"})
	mel.lock(inbox, "violet kettle 47 harbour")
	if got := home(bob).Notices; len(got) != 1 || got[0].NodeID != inbox {
		t.Errorf("bob's notices after the lock: %+v", got)
	}

	// What is in the trash is over: its link is closed.
	if got := kinds(home(mel)); !slices.Equal(got, []string{core.NoticeLinkPassword, core.NoticeUpload}) {
		t.Errorf("mel's notices before the trash: %v", got)
	}
	if code, raw := mel.do(http.MethodPost, "/api/v1/nodes/trash", map[string]any{"ids": []string{private}}, nil); code >= 300 {
		t.Fatalf("trash: %d %s", code, raw)
	}
	if got := kinds(home(mel)); !slices.Equal(got, []string{core.NoticeUpload}) {
		t.Errorf("mel's notices after the trash: %v", got)
	}

	// A new password set by somebody else, and a token.
	if code, raw := fs.adminCall(http.MethodPost, "/admin/users/"+id["bob"]+"/password", map[string]any{"password": password("bob"), "must_change": false}, nil); code >= 300 {
		t.Fatalf("reset: %d %s", code, raw)
	}
	bob = fs.signIn("bob")
	var tok struct {
		Secret string `json:"secret"`
	}
	if code, raw := bob.do(http.MethodPost, "/api/v1/me/tokens", core.TokenInput{Name: "laptop", Scopes: []string{core.ScopeFilesRead}}, &tok); code >= 300 {
		t.Fatalf("token: %d %s", code, raw)
	}
	h = home(bob)
	if got := kinds(h); !slices.Equal(got, []string{core.NoticePasswordReset, core.NoticeShared, core.NoticeToken}) {
		t.Errorf("bob's notices: %v", got)
	}
	if !slices.IsSortedFunc(h.Notices, func(a, b core.HomeNotice) int { return b.At.Compare(a.At) }) || h.Notices[0].Name != "laptop" {
		t.Errorf("the order of bob's notices: %+v", h.Notices)
	}
	// Whoever finds the token does not get to read them.
	if code, _, _ := call(t, fs.main, http.MethodGet, fs.https+"/api/v1/home", map[string]string{"Authorization": "Bearer " + tok.Secret}, nil, nil); code != http.StatusForbidden {
		t.Errorf("home with a token: %d", code)
	}

	// Cleared up to the newest: gone, and the next one shows again.
	if code, raw := bob.do(http.MethodPatch, "/api/v1/me/profile", map[string]any{"prefs": map[string]any{homepage.PrefCleared: h.Notices[0].At}}, nil); code != http.StatusOK {
		t.Fatalf("clear: %d %s", code, raw)
	}
	if got := home(bob).Notices; len(got) != 0 {
		t.Errorf("bob's notices after clearing them: %+v", got)
	}
	if code, raw := bob.do(http.MethodPost, "/api/v1/me/tokens", core.TokenInput{Name: "phone", Scopes: []string{core.ScopeFilesRead}}, nil); code >= 300 {
		t.Fatalf("token: %d %s", code, raw)
	}
	if got := home(bob).Notices; len(got) != 1 || got[0].Name != "phone" {
		t.Errorf("bob's notices after another token: %+v", got)
	}

	// What an administrator chooses; everybody's open pages hear of it, but
	// not of settings that are not theirs to know.
	events := gus.stream()
	settings(map[string]any{"auth.lockout_threshold": 7, "home.title": "The harbour office", "home.message": "Ask Mel.",
		"home.sections": []string{"functions", "announcements"}, "home.functions": []string{"messages", "files"}, "messages.enabled": false})
	if data, ok := events.wait("settings.changed", 5*time.Second); !ok || !strings.Contains(data, "messages.enabled") || strings.Contains(data, "auth.") {
		t.Errorf("gus heard %q (%v)", data, ok)
	}
	h = home(mel)
	if h.Title != "The harbour office" || h.Message != "Ask Mel." || !slices.Equal(h.Sections, []string{"functions", "announcements"}) ||
		!slices.Equal(h.Functions, []string{"messages", "files"}) || len(h.Notices) != 0 {
		t.Errorf("the chosen home screen: %+v", h)
	}
	var me core.Me
	if mel.do(http.MethodGet, "/api/v1/me", nil, &me); me.Features["messages"] || !me.Features["home"] {
		t.Errorf("features: %v", me.Features)
	}
	for _, bad := range []map[string]any{
		{"home.sections": []string{"weather"}}, {"home.sections": []string{"recent", "recent"}}, {"home.functions": []string{"root"}},
		{"home.title": strings.Repeat("x", 81)}, {"home.title": "a\nb"}, {"home.message": "a\x00b"}, {"home.message": strings.Repeat("x", 2001)},
	} {
		if code, raw := fs.adminCall(http.MethodPatch, "/admin/settings", bad, nil); code != http.StatusUnprocessableEntity {
			t.Errorf("%v: %d %s", bad, code, raw)
		}
	}
	if code, _ := mel.do(http.MethodPatch, "/api/v1/admin/settings", map[string]any{"home.title": "Mine"}, nil); code != http.StatusForbidden {
		t.Errorf("a member changes the home screen: %d", code)
	}

	// Switched off: people start in their files again, guests with what was
	// shared with them.
	start := func(c *v4Client) string {
		t.Helper()
		_, _, hdr := call(t, &http.Client{Transport: fs.main.Transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
			http.MethodGet, fs.https+"/", c.headers(), nil, nil)
		return hdr.Get("Location")
	}
	if a, b := start(mel), start(gus); a != "/home" || b != "/home" {
		t.Errorf("people start at %s and %s", a, b)
	}
	settings(map[string]any{"home.enabled": false})
	if code, _ := mel.do(http.MethodGet, "/api/v1/home", nil, nil); code != http.StatusNotFound {
		t.Errorf("a home screen that is off: %d", code)
	}
	if a, b := start(mel), start(gus); a != "/files" || b != "/shared" {
		t.Errorf("people start at %s and %s without a home screen", a, b)
	}
}

// TestHomeForgetsLostItems: a link stays with the person who made it, the
// name of what it leads to does not when they may not see that any more.
func TestHomeForgetsLostItems(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a server")
	}
	fs := startFunnelServer(t)
	id := fs.people(map[string]string{"mel": "member", "bob": "member"})
	var team core.Group
	if code, raw := fs.adminCall(http.MethodPost, "/admin/groups", core.GroupInput{Name: "Team"}, &team); code != http.StatusCreated {
		t.Fatalf("group: %d %s", code, raw)
	}
	for _, n := range []string{"mel", "bob"} {
		if code, raw := fs.adminCall(http.MethodPut, "/admin/groups/"+team.ID+"/members/"+id[n], map[string]string{"role": "manager"}, nil); code >= 300 {
			t.Fatalf("member: %d %s", code, raw)
		}
	}
	mel, bob := fs.signIn("mel"), fs.signIn("bob")
	root := ""
	for _, s := range mel.spaces() {
		if s.GroupID == team.ID {
			root = s.RootID
		}
	}
	folder := mel.mkdir(root, "Harbour")
	var s core.Share
	if code, raw := mel.do(http.MethodPost, "/api/v1/shares", map[string]any{"node_id": folder, "kind": "link", "password": "violet kettle 47"}, &s); code >= 300 {
		t.Fatalf("share: %d %s", code, raw)
	}
	u, err := url.Parse(s.URL)
	if err != nil {
		t.Fatal(err)
	}
	visitor := &v4Client{fs: fs, name: "visitor"}
	if code, _ := visitor.do(http.MethodPost, u.Path+"/api/password", map[string]string{"password": "wrong"}, nil); code != http.StatusUnauthorized {
		t.Fatalf("a wrong link password: %d", code)
	}
	notices := func() []core.HomeNotice {
		var h core.HomePage
		if code, raw := mel.do(http.MethodGet, "/api/v1/home", nil, &h); code != http.StatusOK {
			t.Fatalf("home: %d %s", code, raw)
		}
		return h.Notices
	}
	if got := notices(); len(got) != 1 || got[0].NodeName != "Harbour" || got[0].NodeID != folder || got[0].NoAccess {
		t.Errorf("as a member: %+v", got)
	}
	if code, raw := fs.adminCall(http.MethodDelete, "/admin/groups/"+team.ID+"/members/"+id["mel"], nil, nil); code >= 300 {
		t.Fatalf("remove: %d %s", code, raw)
	}
	if code, raw := bob.do(http.MethodPatch, "/api/v1/nodes/"+folder, map[string]string{"name": "Layoffs 2027"}, nil); code >= 300 {
		t.Fatalf("rename: %d %s", code, raw)
	}
	if got := notices(); len(got) != 1 || got[0].NodeName != "" || got[0].NodeID != "" || !got[0].NoAccess {
		t.Errorf("after leaving the group: %+v", got)
	}
}

// TestFeatureSettingsArePublic: an open page follows every setting that turns
// something on or off for the account (GET /me), so the event about it must
// reach people who change no settings (pages.PublicSettings).
func TestFeatureSettingsArePublic(t *testing.T) {
	d := buildForAudit(t)
	ctx := context.Background()
	sys := core.SystemPrincipal(core.ViaOffline)
	mel := &core.Principal{UserID: "usr_mel", Username: "mel", Role: core.RoleMember, Via: core.ViaSession, AuthLevel: core.AuthLevelFull}
	mel.Caps = core.BuiltinCaps(core.RoleMember, false)
	found := 0
	for _, def := range settings.Defs() {
		if def.Type != settings.TypeBool {
			continue
		}
		before := pages.Features(d, mel)
		flip, _ := json.Marshal(!d.Settings.Bool(def.Key))
		if _, err := d.Settings.Set(core.WithPrincipal(ctx, sys), sys, map[string]json.RawMessage{def.Key: flip}); err != nil {
			continue // not on its own (it needs another setting first)
		}
		changed := !maps.Equal(before, pages.Features(d, mel))
		if changed {
			found++
		}
		if changed && len(pages.PublicSettings([]string{def.Key})) == 0 {
			t.Errorf("%s changes the features of a member, who does not hear of it", def.Key)
		}
		if err := d.Settings.Reset(core.WithPrincipal(ctx, sys), sys, def.Key); err != nil {
			t.Fatal(err)
		}
	}
	if found < 8 {
		t.Errorf("only %d settings change a feature", found)
	}
}
