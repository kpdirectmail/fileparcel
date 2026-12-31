package wire

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"fileparcel/internal/core"
	"fileparcel/internal/web"
)

// Requiring client certificates while nobody has one that works would refuse
// every browser, the caller's own included: it needs ?force=1, like an access
// policy that shuts the caller out.
func TestRequiringClientCertsNeedsOne(t *testing.T) {
	g := newGuardEnv(t)
	ctx, sys := context.Background(), core.SystemPrincipal(core.ViaOffline)
	h := web.NewRouter(g.d)
	set := func(mode, query string) (int, string, string) {
		t.Helper()
		r := httptest.NewRequest(http.MethodPatch, "/api/v1/admin/settings"+query, strings.NewReader(`{"mtls.mode":"`+mode+`"}`))
		g.creds["olive"].apply(r)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		var e struct {
			Error struct{ Code, Field string } `json:"error"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &e)
		return rec.Code, e.Error.Code, e.Error.Field
	}
	refused := func(when string) {
		t.Helper()
		if st, code, field := set("required", ""); st != http.StatusConflict || code != "conflict" || field != "mtls.mode" {
			t.Errorf("%s: %d %s %s, want 409 conflict mtls.mode", when, st, code, field)
		}
		if m := g.d.Settings.String("mtls.mode"); m == "required" {
			t.Fatalf("%s: the refused change was made", when)
		}
	}
	accepted := func(when, mode, query string) {
		t.Helper()
		if st, code, _ := set(mode, query); st != http.StatusOK || g.d.Settings.String("mtls.mode") != mode {
			t.Errorf("%s: %d %s, mode %s", when, st, code, g.d.Settings.String("mtls.mode"))
		}
	}

	refused("without any certificate")
	accepted("optional shuts nobody out", "optional", "")
	mel, err := g.d.Users.GetByUsername(ctx, "mel")
	if err != nil {
		t.Fatal(err)
	}
	cc, _, err := g.d.Certs.IssueClient(ctx, sys, core.ClientCertInput{UserID: mel.ID, Name: "phone", Password: "abcdef"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.d.DB.Exec(ctx, `UPDATE users SET status = 'disabled' WHERE id = ?`, mel.ID); err != nil {
		t.Fatal(err)
	}
	refused("with the certificate of a disabled account only")
	if _, err := g.d.DB.Exec(ctx, `UPDATE users SET status = 'active' WHERE id = ?`, mel.ID); err != nil {
		t.Fatal(err)
	}
	accepted("with a certificate", "required", "")
	if err := g.d.Certs.RevokeClient(ctx, sys, cc.ID, ""); err != nil {
		t.Fatal(err)
	}
	accepted("sent back unchanged by a form", "required", "")
	accepted("off", "off", "")
	refused("with a revoked certificate only")
	accepted("confirmed", "required", "?force=1")
}
