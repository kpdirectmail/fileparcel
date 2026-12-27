package db

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"
)

// onDisk reports whether b is in the database file or its write-ahead log.
func onDisk(t *testing.T, d *DB, b []byte) bool {
	t.Helper()
	for _, suffix := range []string{"", "-wal"} {
		f, err := os.ReadFile(d.Path() + suffix)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		if bytes.Contains(f, b) {
			return true
		}
	}
	return false
}

// TestTruncateWAL: old values leave the disk with the log, a reader in the
// way is reported and not waited for longer than asked, and the connection
// keeps its usual timeout.
func TestTruncateWAL(t *testing.T) {
	ctx := context.Background()
	d := openTest(t)
	secret := []byte("the-old-value-of-a-key-0123456789")
	put := func(v []byte) {
		t.Helper()
		if _, err := d.Exec(ctx, `INSERT INTO meta (key, value) VALUES ('k', ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value`, string(v)); err != nil {
			t.Fatal(err)
		}
	}
	put(secret)
	put([]byte("new"))
	if !onDisk(t, d, secret) {
		t.Fatal("the old value is not in the log: this test looks in the wrong place")
	}
	tx, err := d.Reader().BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	var n int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM meta`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	put([]byte("newer"))
	start := time.Now()
	if done, err := d.TruncateWAL(ctx, 50*time.Millisecond); err != nil || done {
		t.Errorf("with a reader: %v %v", done, err)
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Errorf("waited %v for a reader", took)
	}
	_ = tx.Rollback()
	if done, err := d.TruncateWAL(ctx, 50*time.Millisecond); err != nil || !done {
		t.Errorf("without one: %v %v", done, err)
	}
	if onDisk(t, d, secret) {
		t.Error("the old value is still on the disk")
	}
	var ms int64
	if err := d.Writer().QueryRow(`PRAGMA busy_timeout`).Scan(&ms); err != nil || time.Duration(ms)*time.Millisecond != connBusyTimeout {
		t.Errorf("busy_timeout is %d ms afterwards (%v)", ms, err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := d.TruncateWAL(ctx, 0); !errors.Is(err, ErrClosed) {
		t.Errorf("after Close: %v", err)
	}
}

// TestVacuumAfterUpgrade: keys of a database that was written before
// secure_delete was on are gone once it was rewritten; a new database has
// nothing to rewrite.
func TestVacuumAfterUpgrade(t *testing.T) {
	ctx := context.Background()
	if did, err := openTest(t).VacuumIfDue(ctx); err != nil || did {
		t.Errorf("a new database: %v %v", did, err)
	}
	d := v1DB(t)
	if _, err := d.Writer().Exec(`PRAGMA secure_delete = OFF`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(ctx, `INSERT INTO keyring(id, purpose, mk_id, wrapped, state, created_at) VALUES ('kek_1','blob','mk_1',X'00','active',1)`); err != nil {
		t.Fatal(err)
	}
	var keys [][]byte
	for i := range 400 {
		k := fmt.Appendf(nil, "wrapped-key-of-blob-%04d-%040d", i, i)
		keys = append(keys, k)
		if _, err := d.Exec(ctx, `INSERT INTO blobs(id, state, size, cipher, kek_id, wrapped_dek, created_at) VALUES (?,'ready',5,1,'kek_1',?,1)`,
			fmt.Sprintf("b%04d", i), k); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 390 {
		if _, err := d.Exec(ctx, `UPDATE blobs SET wrapped_dek = X'' WHERE id = ?`, fmt.Sprintf("b%04d", i)); err != nil {
			t.Fatal(err)
		}
	}
	old := func() (n int) {
		for _, k := range keys[:390] {
			if onDisk(t, d, k) {
				n++
			}
		}
		return n
	}
	if _, err := d.TruncateWAL(ctx, time.Second); err != nil {
		t.Fatal(err)
	}
	if old() == 0 {
		t.Fatal("no old key is on the disk: this test looks in the wrong place")
	}
	if _, err := d.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if did, err := d.VacuumIfDue(ctx); err != nil || !did {
		t.Fatalf("vacuum: %v %v", did, err)
	}
	if n := old(); n != 0 {
		t.Errorf("%d old keys are still on the disk", n)
	}
	for _, k := range keys[390:] {
		if !onDisk(t, d, k) {
			t.Error("a key in use is gone")
		}
	}
	checkIntegrity(t, d)
}
