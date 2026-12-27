package auth

import (
	"context"
	"database/sql"
	"net/http"
	"time"

	"fileparcel/internal/core"
	"fileparcel/internal/db"
	"fileparcel/internal/ids"
)

// Known browsers (DESIGN §10.6, table known_browsers).
//
// Over Tailscale Funnel an account allows few wrong passwords, and whoever
// knows a username can use them up. So that this keeps nobody out who has
// been there before, a browser that completes a sign-in over Funnel gets the
// cookie core.BrowserCookieName, and its guesses count against an allowance
// of its own (ratelimit.BucketAuthFunnelBrowser). The cookie opens nothing:
// the password and the second factor are asked as ever, and somebody who
// steals it only gets that allowance.
//
// Changing or resetting the credentials of an account and signing out its
// other sessions forget its browsers, except the one that asks for it.

const (
	browserTokenBytes = 32
	// maxBrowsers is how many browsers are remembered per account; the one
	// not used for the longest time goes first. It bounds the guesses of
	// somebody who once had the account and signed in many times.
	maxBrowsers = 20
	// browserTTL is how long a browser is remembered after its last sign-in
	// (jobs deletes the rows after core.KnownBrowserTTL).
	browserTTL = core.KnownBrowserTTL
)

// BrowserCookie implements core.Auth: the cookie of a browser that signed in
// over Funnel (Secure, HttpOnly, SameSite=Strict, Path=/).
func (s *Service) BrowserCookie(token string) *http.Cookie {
	return &http.Cookie{Name: core.BrowserCookieName, Value: token, Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteStrictMode, Expires: s.now().Add(browserTTL).UTC(), MaxAge: int(browserTTL / time.Second)}
}

func validBrowserToken(tok string) bool {
	return len(tok) == ids.TokenLen(browserTokenBytes) && ids.ValidToken(tok)
}

// knownBrowser returns the id of the browser with this cookie when userID
// signed in with it before, else "". A failed lookup counts as unknown.
func (s *Service) knownBrowser(ctx context.Context, userID, token string) string {
	if !validBrowserToken(token) {
		return ""
	}
	var id string
	err := s.env.DB.QueryRow(ctx, `SELECT id FROM known_browsers WHERE user_id = ? AND token_hash = ? AND last_used_at > ?`,
		userID, ids.HashToken(token), db.Ms(s.now().Add(-browserTTL))).Scan(&id)
	if err != nil && !db.IsNoRows(err) {
		s.log.Warn("known browser lookup failed", "user", userID, "err", err)
	}
	return id
}

// rememberBrowser notes inside tx that userID completed a sign-in with the
// browser of meta and returns the value of its cookie, "" elsewhere than
// over Funnel. A browser keeps its value, also for a second account; a value
// this server never gave out is replaced.
func (s *Service) rememberBrowser(ctx context.Context, tx *sql.Tx, userID string, meta core.ReqMeta, now time.Time) (string, error) {
	if !overFunnel(ctx, meta) {
		return "", nil
	}
	token := meta.Browser
	if validBrowserToken(token) {
		var ours bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM known_browsers WHERE token_hash = ?)`,
			ids.HashToken(token)).Scan(&ours); err != nil {
			return "", err
		}
		if !ours {
			token = ""
		}
	} else {
		token = ""
	}
	if token == "" {
		token = ids.Token(browserTokenBytes)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO known_browsers (id, user_id, token_hash, created_at, last_used_at)
		VALUES (?, ?, ?, ?, ?) ON CONFLICT (user_id, token_hash) DO UPDATE SET last_used_at = excluded.last_used_at`,
		ids.New(ids.PrefixBrowser), userID, ids.HashToken(token), db.Ms(now), db.Ms(now)); err != nil {
		return "", err
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM known_browsers WHERE id IN (SELECT id FROM known_browsers
		WHERE user_id = ? ORDER BY last_used_at DESC, id DESC LIMIT -1 OFFSET ?)`, userID, maxBrowsers)
	return token, err
}

// forgetBrowsers makes the browsers of userID unknown again, except the one
// with the cookie keep ("" = none is kept).
func forgetBrowsers(ctx context.Context, tx *sql.Tx, userID, keep string) error {
	_, err := tx.ExecContext(ctx, `DELETE FROM known_browsers WHERE user_id = ? AND token_hash <> ?`, userID, ids.HashToken(keep))
	return err
}

// ownBrowser is the cookie of by's browser when by acts on their own
// account, else "": the browser forgetBrowsers keeps.
func ownBrowser(by *core.Principal, userID string) string {
	if by == nil || by.UserID != userID {
		return ""
	}
	return by.Browser
}
