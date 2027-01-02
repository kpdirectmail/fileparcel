package chatapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"fileparcel/internal/app"
	"fileparcel/internal/core"
)

type fakeChat struct {
	core.Chat
	err error
}

func (f *fakeChat) SetIdentity(_ context.Context, p *core.Principal, in core.ChatIdentityInput) (*core.ChatIdentity, error) {
	if f.err != nil {
		return nil, f.err
	}
	return &core.ChatIdentity{ID: in.ID, UserID: p.UserID}, nil
}

type fakeAnnouncements struct{ core.Announcements }

type fakeUsers struct{ core.Users }

func (fakeUsers) Get(_ context.Context, id string) (*core.User, error) {
	return &core.User{ID: id, Username: "ria", Email: "ria@example.test"}, nil
}

type mail struct {
	to   []string
	tmpl string
	data map[string]any
}

type fakeNotify struct {
	core.Notify
	off  bool
	sent []mail
}

func (n *fakeNotify) Enabled() bool { return !n.off }

func (n *fakeNotify) Send(_ context.Context, to []string, tmpl string, data any) error {
	m, _ := data.(map[string]any)
	n.sent = append(n.sent, mail{to, tmpl, m})
	return nil
}

// Whoever replaces the message keys of an account from an open session reads
// what is written to it from then on: its owner is told. The first keys, a
// refused request and a server without e-mail send nothing.
func TestReplacedMessageKeysAreEmailed(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		err        error
		off        bool
		code, want int
	}{
		{"first keys", `{"id":"new"}`, nil, false, http.StatusCreated, 0},
		{"replaced", `{"id":"new","replace":"old"}`, nil, false, http.StatusCreated, 1},
		{"refused", `{"id":"new","replace":"old"}`, core.ErrElevationRequired, false, http.StatusForbidden, 0},
		{"no e-mail", `{"id":"new","replace":"old"}`, nil, true, http.StatusCreated, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := &fakeNotify{off: tc.off}
			r := chi.NewRouter()
			Mount(r, &app.Deps{Env: &core.Env{}, Chat: &fakeChat{err: tc.err}, Announcements: fakeAnnouncements{},
				Users: fakeUsers{}, Notify: n})
			req := httptest.NewRequest(http.MethodPost, "/chat/identity", strings.NewReader(tc.body))
			req.Header.Set("Content-Type", "application/json")
			req = req.WithContext(core.WithPrincipal(req.Context(), &core.Principal{UserID: "usr_ria", Username: "ria",
				Role: core.RoleMember, Via: core.ViaSession, AuthLevel: core.AuthLevelFull, IP: netip.MustParseAddr("192.0.2.7")}))
			rec := httptest.NewRecorder()
			r.ServeHTTP(rec, req)
			if rec.Code != tc.code || len(n.sent) != tc.want {
				t.Fatalf("%d %s, %d e-mails: %+v", rec.Code, rec.Body, len(n.sent), n.sent)
			}
			if tc.want == 0 {
				return
			}
			m := n.sent[0]
			if m.tmpl != "security_alert" || len(m.to) != 1 || m.to[0] != "ria@example.test" ||
				m.data["kind"] != "message_keys_replaced" || m.data["username"] != "ria" || m.data["ip"] != "192.0.2.7" {
				t.Fatalf("alert %+v", m)
			}
		})
	}
}
