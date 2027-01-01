package wire

import (
	"context"
	"slices"
	"strings"
	"testing"

	"fileparcel/internal/core"
)

// routeClass says who gets through the middleware to the handler of a route.
type routeClass string

const (
	forEveryone   routeClass = "everyone"                           // the handler decides (a share password, a ticket)
	forAnyToken   routeClass = "signed in, any API token"           // the handler filters by scope where it matters
	forNoToken    routeClass = "signed in, no API token"            // sessions, passwords, passkeys
	forStepUp     routeClass = "confirmed identity, no API token"   // what protects the account itself
	forFilesRead  routeClass = "signed in, a token with files:read" // the others: a token needs exactly this scope
	forFilesWrite routeClass = "signed in, a token with files:write"
	forShares     routeClass = "signed in, a token with shares"
	forAdminToken routeClass = "signed in, a token with admin" // the command line on another computer
)

// routeClasses is the class of every route that is not administration
// (routeCaps has those) and not a page. A new route must be added here: that
// is the moment to decide who may call it.
var routeClasses = map[routeClass][]string{
	forEveryone: {
		"GET /api/v1/archives/{ticket}", "POST /api/v1/auth/invite/{token}/accept", "GET /api/v1/auth/invite/{token}",
		"POST /api/v1/auth/login", "POST /api/v1/auth/passkey/begin", "POST /api/v1/auth/passkey/finish",
		"POST /api/v1/auth/setup", "GET /api/v1/auth/state", "GET /api/v1/system/status", "POST /api/v1/system/unlock",
		"POST /s/{token}/api/archive", "GET /s/{token}/api/list", "POST /s/{token}/api/password",
		"POST /s/{token}/api/upload-batches/{id}/complete", "POST /s/{token}/api/upload-batches/{id}/files",
		"PUT /s/{token}/api/upload-batches/{id}/small", "DELETE /s/{token}/api/upload-batches/{id}",
		"GET /s/{token}/api/upload-batches/{id}", "POST /s/{token}/api/upload-batches",
		"POST /s/{token}/api/uploads/{id}/complete", "PUT /s/{token}/api/uploads/{id}/parts/{n}",
		"DELETE /s/{token}/api/uploads/{id}", "GET /s/{token}/api/uploads/{id}", "GET /s/{token}/api",
		"GET /s/{token}/dl/{nodeId}", "GET /s/{token}/thumb/{nodeId}", "GET /s/{token}/zip/{ticket}", "GET /s/{token}",
		"POST /share-target",
	},
	forAnyToken: {
		"GET /api/v1/activity", "POST /api/v1/auth/elevate", "POST /api/v1/auth/logout", "POST /api/v1/auth/recovery",
		"POST /api/v1/auth/totp", "GET /api/v1/events", "GET /api/v1/groups", "GET /api/v1/jobs/{id}",
		"GET /api/v1/me/client-certs/download", "DELETE /api/v1/me/client-certs/{id}", "GET /api/v1/me/client-certs",
		"GET /api/v1/me/mfa", "PATCH /api/v1/me/profile", "DELETE /api/v1/me/tokens/{id}", "GET /api/v1/me/tokens",
		"POST /api/v1/me/tokens", "GET /api/v1/me/usage", "GET /api/v1/me", "GET /api/v1/network/urls",
		"GET /api/v1/qr.svg", "GET /api/v1/roles", "GET /api/v1/users/lookup",
	},
	forNoToken: {
		"POST /api/v1/me/client-certs", "PATCH /api/v1/me/passkeys/{id}", "GET /api/v1/me/passkeys",
		"POST /api/v1/me/password", "POST /api/v1/me/sessions/revoke-others", "DELETE /api/v1/me/sessions/{id}",
		"GET /api/v1/me/sessions",
		"GET /api/v1/chat", "GET /api/v1/chat/people", "POST /api/v1/chat/direct", "POST /api/v1/chat/identity",
		"PATCH /api/v1/chat/identity", "POST /api/v1/chat/identity/unlock", "GET /api/v1/chat/conversations/{id}",
		"PATCH /api/v1/chat/conversations/{id}", "POST /api/v1/chat/conversations/{id}/epochs",
		"GET /api/v1/chat/conversations/{id}/messages", "POST /api/v1/chat/conversations/{id}/messages",
		"DELETE /api/v1/chat/messages/{id}", "GET /api/v1/home",
	},
	forStepUp: {
		"POST /api/v1/me/passkeys/begin", "POST /api/v1/me/passkeys/finish", "DELETE /api/v1/me/passkeys/{id}",
		"POST /api/v1/me/recovery-codes", "POST /api/v1/me/totp/begin", "POST /api/v1/me/totp/confirm",
		"DELETE /api/v1/me/totp",
	},
	forFilesRead: {
		"POST /api/v1/archives", "GET /api/v1/nodes/{id}/breadcrumbs", "GET /api/v1/nodes/{id}/children",
		"GET /api/v1/nodes/{id}/content", "GET /api/v1/nodes/{id}/grants", "POST /api/v1/nodes/{id}/lock/close",
		"POST /api/v1/nodes/{id}/lock/open", "GET /api/v1/nodes/{id}/lock", "GET /api/v1/nodes/{id}/stats",
		"GET /api/v1/nodes/{id}/thumb", "GET /api/v1/nodes/{id}/versions", "GET /api/v1/nodes/{id}", "GET /api/v1/recent",
		"GET /api/v1/search", "GET /api/v1/shared-with-me", "GET /api/v1/spaces", "GET /api/v1/starred",
		"GET /api/v1/trash",
	},
	forFilesWrite: {
		"POST /api/v1/nodes/copy", "POST /api/v1/nodes/move", "POST /api/v1/nodes/trash",
		"POST /api/v1/nodes/{id}/folders", "DELETE /api/v1/nodes/{id}/grants/{gid}", "POST /api/v1/nodes/{id}/grants",
		"POST /api/v1/nodes/{id}/lock/remove", "PATCH /api/v1/nodes/{id}/lock", "POST /api/v1/nodes/{id}/lock",
		"DELETE /api/v1/nodes/{id}/star", "PUT /api/v1/nodes/{id}/star", "POST /api/v1/nodes/{id}/versions/{vid}/restore",
		"PATCH /api/v1/nodes/{id}", "POST /api/v1/trash/purge", "POST /api/v1/trash/restore", "DELETE /api/v1/trash",
		"POST /api/v1/upload-batches/{id}/complete", "POST /api/v1/upload-batches/{id}/files",
		"PUT /api/v1/upload-batches/{id}/small", "DELETE /api/v1/upload-batches/{id}", "GET /api/v1/upload-batches/{id}",
		"GET /api/v1/upload-batches", "POST /api/v1/upload-batches", "POST /api/v1/uploads/{id}/complete",
		"PUT /api/v1/uploads/{id}/parts/{n}", "DELETE /api/v1/uploads/{id}", "GET /api/v1/uploads/{id}",
	},
	forAdminToken: {
		"GET /api/v1/announcements", "POST /api/v1/announcements", "POST /api/v1/announcements/read",
		"PATCH /api/v1/announcements/{id}", "DELETE /api/v1/announcements/{id}",
	},
	forShares: {
		"GET /api/v1/shares/{id}/log", "GET /api/v1/shares/{id}/qr.svg", "DELETE /api/v1/shares/{id}",
		"GET /api/v1/shares/{id}", "PATCH /api/v1/shares/{id}", "GET /api/v1/shares", "POST /api/v1/shares",
	},
}

// TestRouteClasses runs every route outside /api/v1/admin/ through its real
// middleware as a stranger, a guest, a member with and without a confirmed
// identity, and an API token of each scope, and checks that a request that
// changes something is refused without the CSRF token and from another site.
func TestRouteClasses(t *testing.T) {
	g := newGuardEnv(t)
	adam, err := g.d.Users.GetByUsername(context.Background(), "adam")
	if err != nil {
		t.Fatal(err)
	}
	scopes := []string{core.ScopeFilesRead, core.ScopeFilesWrite, core.ScopeShares, core.ScopeAdmin}
	for _, s := range scopes {
		_, secret, err := g.d.Auth.CreateToken(context.Background(), core.SystemPrincipal(core.ViaOffline),
			core.TokenInput{Name: s, Scopes: []string{s}, UserID: adam.ID})
		if err != nil {
			t.Fatal(err)
		}
		g.creds[s] = cred{bearer: secret}
	}
	mel := g.creds["mel"]
	g.creds["no CSRF token"] = cred{cookie: mel.cookie}
	g.creds["cross-site"] = cred{cookie: mel.cookie, csrf: mel.csrf, crossSite: true}
	g.creds["cross-site stranger"] = cred{crossSite: true}

	class := map[string]routeClass{}
	for c, list := range routeClasses {
		for _, r := range list {
			if class[r] != "" {
				t.Errorf("%s is listed twice", r)
			}
			class[r] = c
		}
	}
	for _, rt := range g.routes(func(path string) bool { return !strings.HasPrefix(path, "/api/v1/admin/") }) {
		api, share := strings.HasPrefix(rt.path, "/api/"), strings.HasPrefix(rt.path, "/s/{token}/")
		reads := rt.method == "GET" || rt.method == "HEAD"
		c, ok := class[rt.key]
		delete(class, rt.key)
		if !ok {
			if api || share || !reads {
				t.Errorf("route without a class (add it to routeClasses): %s", rt.key)
			}
			continue // a page: it holds nothing private, its scripts ask the API
		}
		want := map[string]bool{
			"":                   c == forEveryone,
			"gus":                true,
			"mel":                true,
			"mel (not elevated)": c != forStepUp,
		}
		for _, s := range scopes {
			want[s] = c == forEveryone || c == forAnyToken || c == routeClass("signed in, a token with "+s)
		}
		if !reads {
			// The public share pages and the share target of the installed app
			// have no CSRF token: they rely on the check of the origin.
			want["no CSRF token"] = !api
			want["cross-site"], want["cross-site stranger"] = false, false
		}
		for who, through := range want {
			if a := g.call(rt, who); a.reached() != through {
				t.Errorf("%s (%s): %q %s", rt.key, c, who, a)
			} else if !through && !slices.Contains([]int{401, 403}, a.status) {
				t.Errorf("%s (%s): %q answered %s", rt.key, c, who, a)
			}
		}
	}
	for r := range class {
		t.Errorf("routeClasses lists a route that is not mounted: %s", r)
	}
}
