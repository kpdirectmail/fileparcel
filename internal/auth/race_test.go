package auth_test

import (
	"context"
	"testing"

	"fileparcel/internal/auth"
	"fileparcel/internal/auth/authtest"
	"fileparcel/internal/core"
)

// slowUsers runs meanwhile once, right after the service has read the account
// a request is about: what another request does while this one is still
// checking the password (argon2 takes its time, and waits for its turn).
type slowUsers struct {
	*authtest.Users
	meanwhile func()
}

func (u *slowUsers) run() {
	if f := u.meanwhile; f != nil {
		u.meanwhile = nil
		f()
	}
}

func (u *slowUsers) GetByUsername(ctx context.Context, name string) (*core.User, error) {
	got, err := u.Users.GetByUsername(ctx, name)
	u.run()
	return got, err
}

func (u *slowUsers) Get(ctx context.Context, id string) (*core.User, error) {
	got, err := u.Users.Get(ctx, id)
	u.run()
	return got, err
}

// slowAuth is a second service on the same database that runs meanwhile
// while it checks a password.
func slowAuth(t *testing.T, e *authtest.Env, meanwhile func()) *auth.Service {
	t.Helper()
	s, err := auth.New(e.Env, &slowUsers{Users: e.Users, meanwhile: meanwhile}, e.Limiter)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

const otherPW = "another long enough passphrase"

// A sign-in whose password was checked before the password was reset, the
// second factor was turned on or the account was disabled must not end in a
// session that the change could not revoke.
func TestLoginDuringCredentialChange(t *testing.T) {
	sys := core.SystemPrincipal(core.ViaOffline)
	for _, tc := range []struct {
		name   string
		change func(t *testing.T, e *authtest.Env, u *core.User)
	}{
		{"password reset", func(t *testing.T, e *authtest.Env, u *core.User) {
			if err := e.Auth.AdminSetPassword(context.Background(), sys, u.ID, otherPW, false); err != nil {
				t.Fatal(err)
			}
		}},
		{"second factor turned on", func(t *testing.T, e *authtest.Env, _ *core.User) { enrollTOTP(t, e, "alice") }},
		{"account disabled", func(t *testing.T, e *authtest.Env, u *core.User) {
			if err := e.Users.SetStatus(context.Background(), sys, u.ID, core.UserDisabled); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := authtest.New(t)
			u := e.AddUser(t, "alice", pw, core.RoleMember)
			s := slowAuth(t, e, func() { tc.change(t, e, u) })
			res, err := s.Login(context.Background(), core.LoginInput{Username: "alice", Password: pw}, clientMeta)
			if err == nil && res.MFARequired {
				return // asked for the second factor: as good as refused
			}
			if err == nil {
				if err := e.Users.SetStatus(context.Background(), sys, u.ID, core.UserActive); err != nil {
					t.Fatal(err)
				}
				t.Fatalf("signed in with what was changed meanwhile: session %+v, principal %+v", res.Session, authenticate(t, e, res.Token))
			}
			if !isCode(err, core.ErrUnauthorized) {
				t.Fatalf("err = %v, want unauthorized", err)
			}
		})
	}
}

// A password change verified against the old password must not undo a reset
// made meanwhile.
func TestChangePasswordDuringReset(t *testing.T) {
	e := authtest.New(t)
	u := e.AddUser(t, "alice", pw, core.RoleMember)
	p := authenticate(t, e, login(t, e, "alice", pw).Token)
	s := slowAuth(t, e, func() {
		if err := e.Auth.AdminSetPassword(context.Background(), core.SystemPrincipal(core.ViaOffline), u.ID, otherPW, false); err != nil {
			t.Fatal(err)
		}
	})
	err := s.ChangePassword(ctxWith(p), p, core.PasswordChangeInput{CurrentPassword: pw, NewPassword: "the intruder keeps this one"})
	if err == nil {
		t.Error("the change was accepted")
	}
	got, err := e.Users.Get(context.Background(), u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := e.Auth.VerifyPassword(got.PasswordHash, otherPW); !ok {
		t.Error("the password set by the administrator was overwritten")
	}
}
