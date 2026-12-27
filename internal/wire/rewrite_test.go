package wire

import (
	"context"
	"testing"
	"time"

	"fileparcel/internal/app"
)

// TestRewriteAfterUpgrade: a running server rewrites a database that is due
// for it in the background, and an offline command leaves that to the server.
func TestRewriteAfterUpgrade(t *testing.T) {
	old := rewriteDelay
	rewriteDelay = 50 * time.Millisecond
	t.Cleanup(func() { rewriteDelay = old })
	ctx := context.Background()
	h := newTestHome(t)
	due := func(mode app.Mode, want bool) {
		t.Helper()
		d, cleanup, err := Build(ctx, h, mode)
		if err != nil {
			t.Fatal(err)
		}
		defer cleanup()
		if mode == app.ModeOffline {
			if _, err := d.DB.Exec(ctx, `INSERT INTO meta (key, value) VALUES ('db.vacuum_due', '1')`); err != nil {
				t.Fatal(err)
			}
		}
		n := 1
		for i := 0; i < 100 && n == 1 && (!want || i < 10); i++ { // offline: half a second in which nothing may happen
			time.Sleep(50 * time.Millisecond)
			if err := d.DB.QueryRow(ctx, `SELECT COUNT(*) FROM meta WHERE key = 'db.vacuum_due'`).Scan(&n); err != nil {
				t.Fatal(err)
			}
		}
		if (n == 1) != want {
			t.Errorf("mode %v: still due: %v, want %v", mode, n == 1, want)
		}
	}
	due(app.ModeOffline, true)
	due(app.ModeNetwork, false)
}
