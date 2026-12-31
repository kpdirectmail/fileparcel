package auth_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"fileparcel/internal/auth"
	"fileparcel/internal/auth/authtest"
	"fileparcel/internal/core"
	"fileparcel/internal/ratelimit"
)

// Known browsers (browsers.go): nobody who knows a username can keep its
// owner from signing in over the public address.

// funnelFull signs user in with password and code from network n and returns
// the result of the second step and its principal.
func funnelFull(t *testing.T, e *authtest.Env, n int, user, secret, browser string) (*core.LoginResult, *core.Principal) {
	t.Helper()
	e.Clock.Advance(time.Minute) // a fresh code
	res, err := funnelLoginFrom(e, n, user, pw, browser)
	if err != nil || !res.MFARequired {
		t.Fatalf("password of %s: %+v %v", user, res, err)
	}
	if res.Browser != "" {
		t.Fatal("the browser is known before the second factor")
	}
	p := browserPrincipal(t, e, res.Token, browser)
	full, err := e.Auth.VerifyTOTP(core.WithPrincipal(funnelCtx(context.Background(), core.IngressFunnel), p), p, code(t, secret, e.Clock.Now()))
	if err != nil {
		t.Fatalf("code of %s: %v", user, err)
	}
	if browser == "" {
		browser = full.Browser
	}
	return full, browserPrincipal(t, e, full.Token, browser)
}

// browserPrincipal is who a request over Funnel with both cookies is.
func browserPrincipal(t *testing.T, e *authtest.Env, session, browser string) *core.Principal {
	t.Helper()
	r := ingressRequest(core.IngressFunnel, session, "")
	if browser != "" {
		r.AddCookie(&http.Cookie{Name: core.BrowserCookieName, Value: browser})
	}
	p, err := e.Auth.Authenticate(r)
	if err != nil || p == nil {
		t.Fatalf("authenticate: %+v %v", p, err)
	}
	return p
}

func countBrowsers(t *testing.T, e *authtest.Env, user string) (n int) {
	t.Helper()
	if err := e.Env.DB.QueryRow(context.Background(), `SELECT COUNT(*) FROM known_browsers k JOIN users u ON u.id = k.user_id
		WHERE u.username = ?`, user).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestOneAddressCannotUseUpTheAllowanceOfAnAccount(t *testing.T) {
	e := authtest.New(t)
	e.Settings.Put("ratelimit.login_per_min", 1000)
	e.AddUser(t, "ada", pw, core.RoleMember)
	enrollTOTP(t, e, "ada")
	for hour := range 48 {
		for range 30 {
			if _, err := funnelLoginFrom(e, 1, "ada", "guess guess guess", ""); !isCode(err, core.ErrUnauthorized) {
				t.Fatal(err)
			}
		}
		if res, err := funnelLoginFrom(e, 2, "ada", pw, ""); err != nil || !res.MFARequired {
			t.Fatalf("hour %d: the owner cannot sign in from another address: %v", hour, err)
		}
		e.Clock.Advance(time.Hour)
	}
	// The address itself is refused, with the right password too.
	for range ratelimit.AuthFunnelClientBurst {
		_, _ = funnelLoginFrom(e, 1, "ada", "guess guess guess", "")
	}
	if _, err := funnelLoginFrom(e, 1, "ada", pw, ""); !isCode(err, core.ErrUnauthorized) {
		t.Fatalf("limited address: %v", err)
	}
	for _, r := range reasons(e, core.ActAuthLogin) {
		if r != "funnel_client_limited" {
			t.Fatalf("reason %v", r)
		}
	}
}

func TestKnownBrowserSignsInDuringAnAttack(t *testing.T) {
	e := authtest.New(t)
	e.Settings.Put("ratelimit.login_per_min", 1000)
	u := e.AddUser(t, "ben", pw, core.RoleMember)
	e.AddUser(t, "eve", pw, core.RoleMember)
	secret, _ := enrollTOTP(t, e, "ben")
	evil, _ := enrollTOTP(t, e, "eve")

	full, _ := funnelFull(t, e, 100, "ben", secret, "")
	mine := full.Browser
	theirs, _ := funnelFull(t, e, 101, "eve", evil, "")
	if mine == "" || theirs.Browser == "" || mine == theirs.Browser {
		t.Fatalf("browsers %q %q", mine, theirs.Browser)
	}

	// Strangers empty the allowance of ben, and somebody who knows the
	// password that of the codes.
	emptyFunnelBucket(t, e, "ben")
	for range ratelimit.AuthFunnelUserBurst {
		if a, ok, _ := e.Limiter.Begin(ratelimit.BucketAuthFunnelCode, u.ID); ok {
			a.Spend()
		}
	}
	madeUp := "x" + mine[1:]
	if madeUp == mine { // one token in 62 starts with an x
		madeUp = "y" + mine[1:]
	}
	for name, browser := range map[string]string{"no cookie": "", "eve's browser": theirs.Browser, "made up": madeUp, "junk": "junk"} {
		if _, err := funnelLoginFrom(e, 200, "ben", pw, browser); !isCode(err, core.ErrUnauthorized) {
			t.Fatalf("%s got past the limit: %v", name, err)
		}
	}
	// ben's own browser signs in, from any address, and stays the same browser.
	again, _ := funnelFull(t, e, 102, "ben", secret, mine)
	if again.Browser != mine || countBrowsers(t, e, "ben") != 1 {
		t.Fatalf("browser %q, %d known", again.Browser, countBrowsers(t, e, "ben"))
	}

	// The cookie alone is worth no more than any browser's guesses ...
	emptyFunnelBucket(t, e, "ben")
	checked := 0
	for i := range 40 {
		before := e.Audit.Count(core.ActAuthLogin, core.OutcomeFailure)
		if _, err := funnelLoginFrom(e, 300+i, "ben", "guess guess guess", mine); !isCode(err, core.ErrUnauthorized) {
			t.Fatal(err)
		}
		checked += e.Audit.Count(core.ActAuthLogin, core.OutcomeFailure) - before
	}
	if checked != ratelimit.AuthFunnelUserBurst {
		t.Fatalf("%d guesses with a stolen cookie, want %d", checked, ratelimit.AuthFunnelUserBurst)
	}
	// ... and it signs nobody in.
	r := ingressRequest(core.IngressFunnel, "", "")
	r.AddCookie(&http.Cookie{Name: core.BrowserCookieName, Value: mine})
	if p, err := e.Auth.Authenticate(r); p != nil || err != nil {
		t.Fatalf("the browser cookie authenticates: %+v %v", p, err)
	}
}

// TestCodesAreCountedApart: whoever gave the password goes on to the second
// factor, however many wrong passwords strangers send meanwhile, and wrong
// codes do not use up the passwords.
func TestCodesAreCountedApart(t *testing.T) {
	e := authtest.New(t)
	e.Settings.Put("ratelimit.login_per_min", 1000)
	u := e.AddUser(t, "fay", pw, core.RoleMember)
	secret, _ := enrollTOTP(t, e, "fay")
	ctx, p := funnelSession(t, e, "fay", netip.MustParseAddr("2001:db8:aaaa::1"))
	emptyFunnelBucket(t, e, "fay")
	good := code(t, secret, e.Clock.Now())
	left := e.Limiter.Tokens(ratelimit.BucketAuthFunnelUser, u.ID)
	if _, err := e.Auth.VerifyTOTP(ctx, p, wrongCode(good, 1)); !isCode(err, core.ErrInvalid) {
		t.Fatalf("wrong code: %v", err)
	}
	if now := e.Limiter.Tokens(ratelimit.BucketAuthFunnelUser, u.ID); now < left {
		t.Fatalf("a wrong code used up a password: %v, was %v", now, left)
	}
	if _, err := e.Auth.VerifyTOTP(ctx, p, good); err != nil {
		t.Fatalf("the second factor while strangers guess passwords: %v", err)
	}
}

func TestBrowsersAreRememberedOnlyOverFunnel(t *testing.T) {
	e := authtest.New(t)
	e.Settings.Put("ratelimit.login_per_min", 1000)
	e.AddUser(t, "cat", pw, core.RoleMember)
	secret, _ := enrollTOTP(t, e, "cat")
	res := login(t, e, "cat", pw)
	p := authenticate(t, e, res.Token)
	e.Clock.Advance(time.Minute)
	lan, err := e.Auth.VerifyTOTP(ctxWith(p), p, code(t, secret, e.Clock.Now()))
	if err != nil || lan.Browser != "" || countBrowsers(t, e, "cat") != 0 {
		t.Fatalf("LAN sign-in: %+v %v", lan, err)
	}
	// The cookie: never sent to another host, not readable by scripts.
	c := e.Auth.BrowserCookie("abc")
	if c.Name != "__Host-fp_browser" || !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/" ||
		c.Domain != "" || c.MaxAge != int(core.KnownBrowserTTL/time.Second) {
		t.Fatalf("cookie %+v", c)
	}
	rec := httptest.NewRecorder()
	http.SetCookie(rec, c)
	if rec.Header().Get("Set-Cookie") == "" {
		t.Fatal("invalid cookie")
	}
	// Only the newest are kept, however often somebody signs in.
	first, _ := funnelFull(t, e, 1, "cat", secret, "")
	for i := range auth.MaxBrowsers {
		funnelFull(t, e, 2+i, "cat", secret, "")
	}
	if n := countBrowsers(t, e, "cat"); n != auth.MaxBrowsers {
		t.Fatalf("%d browsers known", n)
	}
	emptyFunnelBucket(t, e, "cat")
	if _, err := funnelLoginFrom(e, 900, "cat", pw, first.Browser); !isCode(err, core.ErrUnauthorized) {
		t.Fatalf("the oldest browser is still known: %v", err)
	}
}

func TestBrowsersAreForgotten(t *testing.T) {
	ctx := context.Background()
	const next = "another good passphrase 7"
	for _, c := range []struct {
		name string
		do   func(e *authtest.Env, own, boss *core.Principal) error
		keep bool // the browser that asks for it stays known
	}{
		{"password change", func(e *authtest.Env, own, _ *core.Principal) error {
			return e.Auth.ChangePassword(ctxWith(own), own, core.PasswordChangeInput{CurrentPassword: pw, NewPassword: next})
		}, true},
		{"signing out the other sessions", func(e *authtest.Env, own, _ *core.Principal) error {
			return e.Auth.RevokeAllSessions(ctxWith(own), own, own.UserID, own.SessionID)
		}, true},
		{"password reset", func(e *authtest.Env, own, boss *core.Principal) error {
			return e.Auth.AdminSetPassword(ctx, boss, own.UserID, next, false)
		}, false},
		{"second factor reset", func(e *authtest.Env, own, boss *core.Principal) error {
			return e.Auth.ResetMFA(ctx, boss, own.UserID)
		}, false},
		{"six months", func(e *authtest.Env, _, _ *core.Principal) error {
			e.Clock.Advance(core.KnownBrowserTTL + time.Minute)
			return nil
		}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := authtest.New(t)
			e.Settings.Put("ratelimit.login_per_min", 1000)
			u := e.AddUser(t, "dan", pw, core.RoleMember)
			secret, _ := enrollTOTP(t, e, "dan")
			other, _ := funnelFull(t, e, 1, "dan", secret, "")
			mine, own := funnelFull(t, e, 2, "dan", secret, "")
			if err := c.do(e, own, core.SystemPrincipal(core.ViaSocket)); err != nil {
				t.Fatal(err)
			}
			for browser, want := range map[string]bool{mine.Browser: c.keep, other.Browser: false} {
				var known bool
				if id := auth.KnownBrowser(e.Auth, u.ID, browser); id != "" {
					known = true
				}
				if known != want {
					t.Errorf("own browser: %v, known %v, want %v", browser == mine.Browser, known, want)
				}
			}
		})
	}
}

// Changing the password ends the other sessions; the API tokens too when
// asked for, except one that makes the change itself.
func TestChangePasswordRevokesTokens(t *testing.T) {
	const next, third = "another good passphrase 7", "yet another passphrase 8"
	e := authtest.New(t)
	e.AddUser(t, "fay", pw, core.RoleMember)
	p := authenticate(t, e, login(t, e, "fay", pw).Token)
	mint := func(name string) string {
		t.Helper()
		_, secret, err := e.Auth.CreateToken(ctxWith(p), p, core.TokenInput{Name: name, Scopes: []string{core.ScopeFilesRead}})
		if err != nil {
			t.Fatal(err)
		}
		return secret
	}
	works := func(secret string) bool {
		q, err := e.Auth.Authenticate(ingressRequest("", "", secret))
		return err == nil && q != nil
	}
	a, b := mint("a"), mint("b")
	if err := e.Auth.ChangePassword(ctxWith(p), p, core.PasswordChangeInput{CurrentPassword: pw, NewPassword: next}); err != nil {
		t.Fatal(err)
	}
	if !works(a) || !works(b) {
		t.Fatal("tokens ended although nobody asked for it")
	}
	// Wrong current password: nothing is revoked.
	if err := e.Auth.ChangePassword(ctxWith(p), p, core.PasswordChangeInput{CurrentPassword: "wrong", NewPassword: third, RevokeTokens: true}); err == nil || !works(a) {
		t.Fatalf("wrong password: %v", err)
	}
	if err := e.Auth.ChangePassword(ctxWith(p), p, core.PasswordChangeInput{CurrentPassword: next, NewPassword: third, RevokeTokens: true}); err != nil {
		t.Fatal(err)
	}
	if works(a) || works(b) {
		t.Fatal("a token survived")
	}
	ents := e.Audit.Entries(core.ActUserPasswordChange, core.OutcomeSuccess)
	if last := ents[len(ents)-1]; auditDetail(last, "tokens_revoked") != int64(2) {
		t.Fatalf("audit %+v", last)
	}
	// By a token: that one stays.
	c, d := mint("c"), mint("d")
	tp, err := e.Auth.Authenticate(ingressRequest("", "", c))
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Auth.ChangePassword(ctxWith(tp), tp, core.PasswordChangeInput{CurrentPassword: third, NewPassword: pw, RevokeTokens: true}); err != nil {
		t.Fatal(err)
	}
	if !works(c) || works(d) {
		t.Fatalf("own token works: %v, the other: %v", works(c), works(d))
	}
}
