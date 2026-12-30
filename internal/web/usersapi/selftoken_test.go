package usersapi

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"fileparcel/internal/core"
)

// With an API token — even an elevated admin one — PATCH /admin/users/{own
// id} changes neither the own e-mail address nor the display name, as PATCH
// /me/profile refuses them: a leaked token must not redirect the security
// alerts. Other fields of one's own account, and other people's accounts,
// are unaffected.
func TestOwnProfileNotWithTokens(t *testing.T) {
	te := newTestEnv(t)
	tok := te.principal(te.owner, true)
	tok.Via, tok.TokenID, tok.Scopes = core.ViaToken, "tok_x", []string{core.ScopeFilesRead, core.ScopeAdmin}
	self := "/api/v1/admin/users/" + te.owner.ID
	for name, in := range map[string]core.UserUpdate{
		"e-mail":       {Email: ptr("tok-b@example.org")},
		"display name": {DisplayName: ptr("TOKEN SET")},
	} {
		if st, code := te.as(tok).do(t, "PATCH", self, in, nil); st != http.StatusForbidden || code != "forbidden" {
			t.Errorf("own %s with a token: %d %s", name, st, code)
		}
	}
	if u, _ := te.d.Users.Get(context.Background(), te.owner.ID); u.Email != "owner@example.com" || u.DisplayName == "TOKEN SET" {
		t.Fatalf("changed through a token: %+v", u)
	}
	var u core.User
	if st, code := te.as(tok).do(t, "PATCH", "/api/v1/admin/users/"+te.member.ID, core.UserUpdate{DisplayName: ptr("Mia")}, &u); st != 200 || u.DisplayName != "Mia" {
		t.Fatalf("another account with a token: %d %s %+v", st, code, u)
	}
}

// GET /activity names what its owner did. An API token reads the names of
// files only with a files scope, as on the routes for them; the shares scope
// is enough for those with a link.
func TestActivityNamesNeedTheirScope(t *testing.T) {
	te := newTestEnv(t)
	te.audit.rows = []core.AuditRecord{
		{Seq: 4, Action: core.ActAuthLogin, TargetType: "user", TargetName: "member", IP: "192.0.2.7", Details: json.RawMessage(`{"method":"password"}`)},
		{Seq: 3, Action: core.ActShareCreate, TargetType: "share", TargetName: "LINKED.pdf", Details: json.RawMessage(`{"kind":"link"}`)},
		{Seq: 2, Action: core.ActArchiveDownload, TargetType: "archive", TargetName: "PACKED.zip", Details: json.RawMessage(`{"nodes":2}`)},
		{Seq: 1, Action: core.ActFileRename, TargetType: "node", TargetName: "NEWNAME.pdf", Details: json.RawMessage(`{"from":"OLDNAME.pdf"}`)},
	}
	files, links := []string{"PACKED.zip", "NEWNAME.pdf", "OLDNAME.pdf"}, []string{"LINKED.pdf"}
	for _, tc := range []struct {
		who          string
		user         *core.User
		scopes       []string // nil: a session
		files, links bool
	}{
		{"session", te.member, nil, true, true},
		{"files:read", te.member, []string{core.ScopeFilesRead}, true, true},
		{"files:write", te.member, []string{core.ScopeFilesWrite}, true, true},
		{"shares", te.member, []string{core.ScopeShares}, false, true},
		{"admin of a member", te.member, []string{core.ScopeAdmin}, false, false},
		{"admin", te.admin, []string{core.ScopeAdmin}, true, true}, // GET /admin/audit shows them too
	} {
		p := te.principal(tc.user, false)
		if tc.scopes != nil {
			p.Via, p.TokenID, p.Scopes = core.ViaToken, "tok_x", tc.scopes
		}
		var raw json.RawMessage
		if st, code := te.as(p).do(t, "GET", "/api/v1/activity", nil, &raw); st != http.StatusOK {
			t.Fatalf("%s: %d %s", tc.who, st, code)
		}
		var page core.Page[core.AuditRecord]
		if err := json.Unmarshal(raw, &page); err != nil || len(page.Items) != 4 || page.Items[0].TargetName != "member" {
			t.Fatalf("%s: %v %s", tc.who, err, raw)
		}
		for _, n := range files {
			if strings.Contains(string(raw), n) != tc.files {
				t.Errorf("%s: %s shown = %v, want %v", tc.who, n, !tc.files, tc.files)
			}
		}
		for _, n := range links {
			if strings.Contains(string(raw), n) != tc.links {
				t.Errorf("%s: %s shown = %v, want %v", tc.who, n, !tc.links, tc.links)
			}
		}
	}
}
