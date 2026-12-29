package meapi_test

import (
	"maps"
	"net/http"
	"strings"
	"testing"

	"fileparcel/internal/core"
	"fileparcel/internal/web/pages"
)

// GET /me carries the whole feature map of the page boot (pages.Features),
// not a subset, so the client's merge (/me winning) cannot disagree with it.
func TestMeFeaturesAreThePageFeatures(t *testing.T) {
	e, h := server(t)
	e.AddUser(t, "meg", pw, core.RoleMember)
	c := newClient(t, h)
	c.login("meg", pw)
	me := decode[core.Me](t, c.do(http.MethodGet, "/me", nil), http.StatusOK)
	want := pages.Features(nil, &core.Principal{Role: core.RoleMember, AuthLevel: core.AuthLevelFull})
	for _, k := range []string{"thumbnails", "mtls_self_service", "share_password_required"} {
		if _, ok := me.Features[k]; !ok {
			t.Errorf("/me lacks %s: %v", k, me.Features)
		}
	}
	if !maps.Equal(me.Features, want) {
		t.Errorf("/me features %v, pages.Features (defaults) %v", me.Features, want)
	}
}

// As for /activity and /me/sessions: whoever finds an API token must not learn
// from which addresses its owner signs in, or uses the other tokens.
func TestTokenDoesNotSeeItsOwnersAddresses(t *testing.T) {
	e, h := server(t)
	e.AddUser(t, "alice", pw, core.RoleMember)
	c := newClient(t, h)
	c.ip = "198.51.100.7"
	c.login("alice", pw)
	secrets := map[string]string{}
	for _, name := range []string{"home", "leaked"} {
		secrets[name] = decode[core.TokenCreated](t, c.do(http.MethodPost, "/me/tokens",
			core.TokenInput{Name: name, Scopes: []string{core.ScopeFilesRead}}), http.StatusCreated).Secret
	}
	home := newClient(t, h)
	home.ip, home.bearer = "198.51.100.8", secrets["home"]
	home.do(http.MethodGet, "/me", nil)

	for _, req := range []struct {
		method, path string
		body         any
	}{{http.MethodGet, "/me", nil}, {http.MethodGet, "/me/tokens", nil}, {http.MethodPatch, "/me/profile", core.ProfileUpdate{}}} {
		leaked := newClient(t, h)
		leaked.ip, leaked.bearer = "203.0.113.5", secrets["leaked"]
		w := leaked.do(req.method, req.path, req.body)
		if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "198.51.100.") {
			t.Errorf("%s %s with a token: %d %s", req.method, req.path, w.Code, w.Body)
		}
		if w = c.do(req.method, req.path, req.body); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "198.51.100.") {
			t.Errorf("%s %s in the browser: %d %s", req.method, req.path, w.Code, w.Body)
		}
	}
}
