package auth

import (
	"context"
	"net/http"

	"fileparcel/internal/core"
	"fileparcel/internal/db"
	"fileparcel/internal/ratelimit"
)

// Sign-in over Tailscale Funnel (DESIGN §10.6, "app" mode: the whole app on
// the server's public internet address). Everything here applies only to
// requests of the Funnel ingress listener (core.IngressFrom, or
// ReqMeta.Ingress for flows that only carry the request metadata); the LAN,
// the tailnet and Tailscale Serve are unaffected.
//
//   - With funnel.require_2fa (the default) only accounts with a second
//     factor (TOTP or a passkey) can sign in. A correct password of an
//     account without one gets the same 401 as a wrong password (a
//     distinct answer would confirm the password to anybody on the
//     internet); it is audited as auth.login outcome "denied", reason
//     funnel_requires_2fa. That one answer (badCredentials) names the
//     missing second factor and where to set it up, for every failure, so
//     the owner of a new account learns what to do and an attacker learns
//     nothing. Principals of such accounts that reach the Funnel address
//     anyway — a session cookie from FileParcel's own port (cookies ignore
//     ports), an invitation accepted over Funnel, a personal access token —
//     can only enroll a second factor (EnrollRequired; MFAStatus reports
//     FunnelRequired): they proved themselves with more than a password
//     typed on the internet (a single-use invitation counts, a shared
//     multi-use link does not), and the enrollment itself needs step-up.
//   - Wrong passwords and second-factor codes over Funnel never count
//     towards the account lockout (Users.RecordLoginFailure), so nobody on
//     the internet can lock an account out of the LAN. They take tokens of
//     the buckets below instead, set aside before the check so that guesses
//     made at the same time cannot share one. While one is empty, password
//     sign-ins over Funnel get the uniform 401 whatever the password
//     (audited funnel_user_limited or funnel_client_limited), and no code is
//     checked: the pending second-factor session ends with 429. The
//     per-address failure limit (auth_fail) still applies.
//   - Anybody who knows a username can empty the bucket of its passwords, so
//     it must not be all there is, or they could keep its owner out:
//     BucketAuthFunnelBrowser is the allowance of a browser that signed in
//     over Funnel before (browsers.go) and comes first; and
//     BucketAuthFunnelClient lets one client address take only half of an
//     account's allowance, less than what comes back in the meantime.
//   - Codes are counted apart (BucketAuthFunnelCode): only somebody who knows
//     the password gets that far. So are the passwords and codes of a
//     signed-in account confirming its identity (Elevate, ChangePassword:
//     BucketAuthFunnelStepUp). A passkey cannot be guessed and is not counted.

// keyFunnelRequire2FA is the setting of package tsingress (a service
// package this one does not import); unregistered, 2FA is required.
const keyFunnelRequire2FA = "funnel.require_2fa"

// overFunnel reports whether ctx (or meta) belongs to a request of the
// Funnel ingress listener.
func overFunnel(ctx context.Context, meta core.ReqMeta) bool {
	if in := core.IngressFrom(ctx); in != nil {
		return in.Kind == core.IngressFunnel
	}
	return meta.Ingress == core.IngressFunnel
}

// funnelRequires2FA reports funnel.require_2fa.
func (s *Service) funnelRequires2FA() bool { return s.settingBool(keyFunnelRequire2FA, true) }

// hasMFA reports whether userID has a confirmed TOTP secret or a passkey.
func (s *Service) hasMFA(ctx context.Context, userID string) (bool, error) {
	var n int
	err := s.env.DB.QueryRow(ctx, `SELECT
		EXISTS (SELECT 1 FROM totp_secrets WHERE user_id = ? AND confirmed_at IS NOT NULL)
		OR EXISTS (SELECT 1 FROM webauthn_credentials WHERE user_id = ?)`, userID, userID).Scan(&n)
	return n != 0, err
}

// applyIngress applies the Funnel sign-in rule to the principal Authenticate
// found for r (session or token): over Funnel, with funnel.require_2fa, an
// account without a second factor may only enroll one. A failed lookup
// counts as "no second factor" (fail closed).
func (s *Service) applyIngress(r *http.Request, p *core.Principal) {
	if p == nil || p.UserID == "" || p.EnrollRequired || p.AuthLevel < core.AuthLevelFull ||
		!overFunnel(r.Context(), core.ReqMeta{}) || !s.funnelRequires2FA() {
		return
	}
	if ok, err := s.hasMFA(r.Context(), p.UserID); err != nil || !ok {
		if err != nil {
			s.log.Warn("funnel: second-factor lookup failed", "user", p.UserID, "err", err)
		}
		p.EnrollRequired = true
	}
}

// badCredentials is the answer of a failed password sign-in: over Funnel with
// funnel.require_2fa it is errFunnelCredentials, else errInvalidCredentials.
func (s *Service) badCredentials(ctx context.Context, meta core.ReqMeta) error {
	if overFunnel(ctx, meta) && s.funnelRequires2FA() {
		return errFunnelCredentials
	}
	return errInvalidCredentials
}

// funnelRequired reports whether the Funnel rule demands a second factor of
// userID for this request: over Funnel, with funnel.require_2fa, for the
// caller's own account (an administrator's view of somebody else's account
// shows that account's policy, not the address the administrator uses).
func (s *Service) funnelRequired(ctx context.Context, userID string) bool {
	p := core.PrincipalFrom(ctx)
	return p != nil && p.UserID == userID && overFunnel(ctx, core.ReqMeta{}) && s.funnelRequires2FA()
}

// funnelLogin runs right after the password check of a password sign-in
// (ok: whether the password matched). Over Funnel it refuses, with the
// uniform 401, every sign-in that has no guess left (limited: the reason
// funnelAttempt gave, "" = there was one), and a correct password of an account without a second factor while
// funnel.require_2fa is on — except the sign-in right after accepting an
// invitation (afterInvite): the invitation proved the person, and the new
// session can only set up a second factor there (applyIngress). Both count as a failed attempt of the client
// address (auth_fail), exactly as a wrong password would, so the answer
// tells nothing about the password; neither counts towards the account
// lockout. nil lets the sign-in go on.
func (s *Service) funnelLogin(ctx context.Context, u *core.User, limited string, ok, afterInvite bool, meta core.ReqMeta) error {
	if u == nil || !overFunnel(ctx, meta) {
		return nil
	}
	reason := limited
	switch {
	case limited != "":
	case ok && !afterInvite && u.Status == core.UserActive && !u.Locked(s.now()) && s.funnelRequires2FA():
		has, err := s.hasMFA(ctx, u.ID)
		if err != nil {
			return err
		}
		if !has {
			reason = "funnel_requires_2fa"
		}
	}
	if reason == "" {
		return nil
	}
	s.failed(meta.IP)
	e := core.AuditEntry{Action: core.ActAuthLogin, Outcome: core.OutcomeDenied,
		Details: map[string]any{"method": "password", "reason": reason, "ingress": core.IngressFunnel}}
	s.record(ctx, withMeta(asUser(e, u, core.ViaSession), meta))
	return s.badCredentials(ctx, meta)
}

// guessKind is what a check over Funnel asks for.
type guessKind int

const (
	guessPassword guessKind = iota // the password of a sign-in
	guessCode                      // its second factor
	guessStepUp                    // a password or code of a signed-in account
)

// guesses are the tokens set aside for one check: each counts against every
// bucket it came from. nil is valid (nothing is limited).
type guesses []*ratelimit.Attempt

// Spend takes the tokens: the guess was wrong.
func (g guesses) Spend() {
	for _, a := range g {
		a.Spend()
	}
}

// Release gives back those that were not spent.
func (g guesses) Release() {
	for _, a := range g {
		a.Release()
	}
}

// funnelAttempt sets one of u's guesses over Funnel aside before a password
// or code is checked. limited is "" when there was one (elsewhere than over
// Funnel always, with nil guesses), else why there is none, for the audit
// log. The caller releases the guesses; countFailure spends them.
//
// A known browser uses its own allowance first. When that is empty it is
// treated like any other: leaving its cookie out would do the same.
func (s *Service) funnelAttempt(ctx context.Context, kind guessKind, u *core.User, meta core.ReqMeta) (g guesses, limited string) {
	if s.limiter == nil || !overFunnel(ctx, meta) {
		return nil, ""
	}
	begin := func(bucket, key string) bool {
		a, ok, _ := s.limiter.Begin(bucket, key)
		if ok {
			g = append(g, a)
		}
		return ok
	}
	if kind != guessStepUp {
		if id := s.knownBrowser(ctx, u.ID, meta.Browser); id != "" && begin(ratelimit.BucketAuthFunnelBrowser, id) {
			return g, ""
		}
	}
	bucket := ratelimit.BucketAuthFunnelStepUp
	switch kind {
	case guessPassword:
		bucket = ratelimit.BucketAuthFunnelUser
		if !begin(ratelimit.BucketAuthFunnelClient, u.ID+"|"+core.IPLimitKey(meta.IP, true)) {
			return nil, "funnel_client_limited"
		}
	case guessCode:
		bucket = ratelimit.BucketAuthFunnelCode
	}
	if !begin(bucket, u.ID) {
		g.Release()
		return nil, "funnel_user_limited"
	}
	return g, ""
}

// errFunnelGuesses answers a second factor or step-up over Funnel when the
// account has no guess left. Whoever gets it already gave the password or is
// signed in, so it need not hide the reason.
var errFunnelGuesses = core.Errorf(core.ErrRateLimited,
	"too many wrong passwords or codes over the public address; try again in half an hour, or from your own network")

// mfaAttempt is funnelAttempt for the second factor of a sign-in. When no
// guess is left the pending session of p ends and the sign-in has to start
// over.
func (s *Service) mfaAttempt(ctx context.Context, p *core.Principal, u *core.User, method string, meta core.ReqMeta) (guesses, error) {
	g, limited := s.funnelAttempt(ctx, guessCode, u, meta)
	if limited == "" {
		return g, nil
	}
	s.failed(meta.IP)
	s.record(ctx, withMeta(asUser(core.AuditEntry{Action: core.ActAuthMFA, Outcome: core.OutcomeDenied,
		Details: map[string]any{"method": method, "reason": limited, "ingress": core.IngressFunnel}}, u, core.ViaSession), meta))
	s.endPending(ctx, p)
	return nil, errFunnelGuesses
}

// stepUpAttempt is funnelAttempt for a signed-in account that gives its
// password or a code again; action is what gets audited when none is left.
func (s *Service) stepUpAttempt(ctx context.Context, p *core.Principal, u *core.User, action string, meta core.ReqMeta) (guesses, error) {
	g, limited := s.funnelAttempt(ctx, guessStepUp, u, meta)
	if limited == "" {
		return g, nil
	}
	s.failed(meta.IP)
	e := core.AuditEntry{Action: action, Outcome: core.OutcomeDenied, TargetType: "session", TargetID: p.SessionID,
		Details: map[string]any{"reason": limited, "ingress": core.IngressFunnel}}
	if action == core.ActUserPasswordChange {
		e.TargetType, e.TargetID, e.TargetName = "user", u.ID, u.Username
	}
	s.record(ctx, e)
	return nil, errFunnelGuesses
}

// endPending revokes the password-only session of p.
func (s *Service) endPending(ctx context.Context, p *core.Principal) {
	if p == nil || p.Via != core.ViaSession || p.SessionID == "" || p.AuthLevel >= core.AuthLevelFull {
		return
	}
	if _, err := s.env.DB.Exec(ctx, `UPDATE sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL`,
		db.Ms(s.now()), p.SessionID); err != nil {
		s.log.Warn("revoke pending session", "err", err)
	}
	s.dropCSRF(p.SessionID)
}
