package wire

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"fileparcel/internal/core"
	"fileparcel/internal/web"
)

// endReader runs meanwhile when the reader before it is used up.
type endReader struct{ meanwhile func() }

func (r *endReader) Read([]byte) (int, error) {
	if f := r.meanwhile; f != nil {
		r.meanwhile = nil
		f()
	}
	return 0, io.EOF
}

// A client sends the body of a request at its own pace (server.bodyTimeout
// allows minutes). What the caller may do is decided when all of it is there,
// not when it began: an administrator who was disabled, demoted or signed out
// meanwhile must not finish a change they had begun before.
func TestRightsAtTheEndOfASlowRequest(t *testing.T) {
	ctx := context.Background()
	sys := core.SystemPrincipal(core.ViaOffline)
	member := core.RoleMember
	for _, tc := range []struct {
		name string
		who  string
		do   func(g *guardEnv, id string) error
		want int
	}{
		{"unchanged", "adam", func(*guardEnv, string) error { return nil }, http.StatusCreated},
		{"unchanged token", "adam admin token", func(*guardEnv, string) error { return nil }, http.StatusCreated},
		{"stepped up in another tab", "adam", func(g *guardEnv, _ string) error {
			_, err := g.d.Auth.RotateSession(ctx, g.principal(g.creds["adam"])) // the cookie has a new value now
			return err
		}, http.StatusCreated},
		{"disabled", "adam", func(g *guardEnv, id string) error { return g.d.Users.SetStatus(ctx, sys, id, core.UserDisabled) }, http.StatusUnauthorized},
		{"disabled token", "adam admin token", func(g *guardEnv, id string) error { return g.d.Users.SetStatus(ctx, sys, id, core.UserDisabled) }, http.StatusUnauthorized},
		{"signed out", "adam", func(g *guardEnv, id string) error { return g.d.Auth.RevokeAllSessions(ctx, sys, id, "") }, http.StatusUnauthorized},
		{"demoted", "adam", func(g *guardEnv, id string) error {
			_, err := g.d.Users.Update(ctx, sys, id, core.UserUpdate{Role: &member})
			return err
		}, http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newGuardEnv(t)
			adam, err := g.d.Users.GetByUsername(ctx, "adam")
			if err != nil {
				t.Fatal(err)
			}
			body, _ := json.Marshal(core.NewUser{Username: "backdoor", Role: core.RoleAdmin, Password: "Correct-horse-battery-1x"})
			r := httptest.NewRequest(http.MethodPost, "/api/v1/admin/users", io.MultiReader(bytes.NewReader(body), &endReader{func() {
				if err := tc.do(g, adam.ID); err != nil {
					t.Error(err)
				}
			}}))
			r.Header.Set("Content-Type", "application/json")
			g.creds[tc.who].apply(r)
			rec := httptest.NewRecorder()
			web.NewRouter(g.d).ServeHTTP(rec, r)
			if rec.Code != tc.want {
				t.Errorf("status %d %s, want %d", rec.Code, rec.Body, tc.want)
			}
			if u, err := g.d.Users.GetByUsername(ctx, "backdoor"); (err == nil) != (tc.want == http.StatusCreated) {
				t.Errorf("the new account: %+v %v", u, err)
			}
		})
	}
}
