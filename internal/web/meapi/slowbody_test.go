package meapi_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"fileparcel/internal/auth"
	"fileparcel/internal/auth/authtest"
	"fileparcel/internal/core"
	"fileparcel/internal/web/mw"
)

// slowBody is a request body whose sender keeps the end back until meanwhile
// has happened.
type slowBody struct {
	data      []byte
	meanwhile func()
}

func (b *slowBody) Read(p []byte) (int, error) {
	if len(b.data) == 0 {
		if b.meanwhile != nil {
			b.meanwhile()
			b.meanwhile = nil
		}
		return 0, io.EOF
	}
	n := copy(p, b.data)
	b.data = b.data[n:]
	return n, nil
}

// doSlowly is do with such a body.
func (c *client) doSlowly(method, path string, body any, meanwhile func()) *httptest.ResponseRecorder {
	c.t.Helper()
	b, err := json.Marshal(body)
	if err != nil {
		c.t.Fatal(err)
	}
	r := httptest.NewRequest(method, "/api/v1"+path, &slowBody{data: b, meanwhile: meanwhile})
	r.RemoteAddr = c.ip + ":41000"
	r.Header.Set("Content-Type", "application/json")
	r.AddCookie(&http.Cookie{Name: auth.CookieName, Value: c.token})
	r.Header.Set(mw.HeaderCSRF, c.csrf)
	w := httptest.NewRecorder()
	c.h.ServeHTTP(w, r)
	return w
}

// Whoever holds a hijacked session must not come out of a reset with a new
// credential by keeping the end of a request back until the reset is done.
func TestNoNewCredentialFromARevokedSession(t *testing.T) {
	sys := core.SystemPrincipal(core.ViaOffline)
	setup := func(t *testing.T) (*authtest.Env, *core.User, *client) {
		e, h := server(t)
		u := e.AddUser(t, "alice", pw, core.RoleMember)
		c := newClient(t, h)
		c.login("alice", pw)
		c.elevate(core.ElevateInput{Password: pw})
		return e, u, c
	}
	reset := func(t *testing.T, e *authtest.Env, u *core.User) func() {
		return func() {
			if err := e.Auth.AdminSetPassword(context.Background(), sys, u.ID, newPW, false); err != nil {
				t.Error(err)
			}
			if err := e.Auth.ResetMFA(context.Background(), sys, u.ID); err != nil {
				t.Error(err)
			}
		}
	}
	t.Run("token", func(t *testing.T) {
		e, u, c := setup(t)
		w := c.doSlowly(http.MethodPost, "/me/tokens", core.TokenInput{Name: "x", Scopes: []string{core.ScopeFilesRead}}, reset(t, e, u))
		if w.Code != http.StatusUnauthorized {
			t.Errorf("status %d %s", w.Code, w.Body)
		}
		list, err := e.Auth.ListTokens(context.Background(), u.ID)
		if err != nil || len(list) != 0 {
			t.Fatalf("tokens after the reset: %+v %v", list, err)
		}
	})
	t.Run("passkey", func(t *testing.T) {
		e, u, c := setup(t)
		begin := decode[core.PasskeyBegin](t, c.do(http.MethodPost, "/me/passkeys/begin", nil), http.StatusOK)
		cred, err := (&authtest.Authenticator{Origin: origin, UV: true}).Create(begin.Options)
		if err != nil {
			t.Fatal(err)
		}
		w := c.doSlowly(http.MethodPost, "/me/passkeys/finish", core.PasskeyFinishInput{FlowID: begin.FlowID, Credential: cred}, reset(t, e, u))
		if w.Code != http.StatusUnauthorized {
			t.Errorf("status %d %s", w.Code, w.Body)
		}
		if st, err := e.Auth.MFAStatus(context.Background(), u.ID); err != nil || st.PasskeyCount != 0 {
			t.Fatalf("second factors after the reset: %+v %v", st, err)
		}
	})
}
