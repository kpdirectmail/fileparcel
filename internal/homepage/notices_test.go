package homepage

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"fileparcel/internal/core"
	"fileparcel/internal/db"
)

// A change to how an account signs in is listed for that account whoever
// made it, except a reset the person made for themselves; failed attempts and
// other accounts are not.
func TestNoticesAboutTheAccount(t *testing.T) {
	ctx := context.Background()
	d, err := db.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if _, err := d.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 9, 19, 12, 0, 0, 0, time.UTC)
	n := 0
	add := func(action, outcome, actor, targetType, target, name, details string) {
		t.Helper()
		n++
		if _, err := d.Exec(ctx, `INSERT INTO audit_log (id, at, actor_id, action, outcome, target_type, target_id, target_name, details, prev_hash, hash)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, x'', x'')`, fmt.Sprintf("aud_%02d", n), db.Ms(now.Add(-time.Duration(n)*time.Minute)), actor,
			action, outcome, targetType, target, name, details); err != nil {
			t.Fatal(err)
		}
	}
	const ok, me, other = core.OutcomeSuccess, "usr_me", "usr_other"
	for _, a := range []string{core.ActUserPasswordChange, core.ActMFATOTPEnable, core.ActMFATOTPDisable, core.ActMFARecoveryRegenerate, core.ActChatKeysReplace} {
		add(a, ok, me, "user", me, "", "{}")
		add(a, ok, other, "user", other, "", "{}")
	}
	add(core.ActUserPasswordChange, core.OutcomeFailure, me, "user", me, "", "{}") // would count as a second change
	add(core.ActChatKeysCreate, ok, me, "user", me, "", "{}")                      // the first keys
	add(core.ActUserPasswordReset, ok, me, "user", me, "", "{}")
	add(core.ActUserMFAReset, ok, other, "user", me, "", "{}")
	add(core.ActPasskeyAdd, ok, me, "passkey", "pky_1", "YubiKey", `{"user_id":"usr_me"}`)
	add(core.ActPasskeyRemove, ok, me, "passkey", "pky_1", "YubiKey", `{"user_id":"usr_me"}`)
	add(core.ActPasskeyRemove, ok, other, "passkey", "pky_2", "Phone", `{"user_id":"usr_other"}`)

	s := New(&core.Env{DB: d, Clock: core.ClockFunc(func() time.Time { return now })}, nil)
	list, err := s.notices(ctx, &core.Principal{UserID: me})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, x := range list {
		got = append(got, fmt.Sprintf("%s %d %s", x.Kind, x.Count, x.Name))
	}
	want := []string{"password_changed 1 ", "totp_added 1 ", "totp_removed 1 ", "recovery_codes 1 ", "message_keys 1 ",
		"mfa_reset 1 ", "passkey 0 YubiKey", "passkey_removed 0 YubiKey"}
	if !slices.Equal(got, want) {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
}
