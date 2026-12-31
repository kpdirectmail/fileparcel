package backup

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"fileparcel/internal/core"
	"fileparcel/internal/db"
)

// TestLostFilesAreReported: stored files that vanished from the disk were
// taken for files deleted while the backup ran, so a full backup without them
// was a clean one, and the retention rules replaced the older ones by it.
func TestLostFilesAreReported(t *testing.T) {
	re := newRealEnv(t, newHome(t), true)
	ctx := context.Background()
	if _, _, err := re.svc.GenerateIdentity(ctx, core.SystemPrincipal(core.ViaOffline)); err != nil {
		t.Fatal(err)
	}
	make1 := func() *core.Backup {
		t.Helper()
		b, err := re.svc.CreateSync(ctx, core.SystemPrincipal(core.ViaOffline), core.BackupInput{Scope: core.BackupFull})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	var blobs []string
	for i := range 3 {
		blobs = append(blobs, re.putBlob(t, []byte("file "+strconv.Itoa(i))))
	}
	if b := make1(); b.Error != "" || b.MissingFiles != 0 || !re.svc.reliable(b) {
		t.Fatalf("a complete backup: %+v", b)
	}
	for _, id := range blobs[:2] {
		if err := os.Remove(blobPath(re.h, id)); err != nil {
			t.Fatal(err)
		}
	}
	b := make1()
	if b.State != core.BackupReady || b.MissingFiles != 2 || b.BlobCount != 1 || re.svc.reliable(b) {
		t.Fatalf("a backup without two of the files: %+v", b)
	}
	// A verification adds its own result and leaves this one alone.
	if res, err := re.svc.VerifyNow(ctx, b.ID, true, nil); err != nil || !res.OK {
		t.Fatalf("verify: %+v %v", res, err)
	}
	if b, _ = re.svc.Get(ctx, b.ID); b.MissingFiles != 2 {
		t.Fatalf("after the verification: %+v", b)
	}
	// Deleted for good while the backup ran: nothing is wrong.
	if n := re.svc.lostBlobs(ctx, []string{strings.Repeat("0", 32)}); n != 0 {
		t.Fatalf("a deleted file counts as lost: %d", n)
	}
}

func TestCreationProblems(t *testing.T) {
	const cp = copyErrPrefix + "/mnt/usb failed: no such file or directory"
	for _, tt := range []struct {
		lost int64
		copy string
	}{{0, ""}, {0, cp}, {1, ""}, {12, cp}} {
		for _, verify := range []string{"", "checksum mismatch"} {
			e := withVerifyError(problems(tt.lost, tt.copy), verify)
			if lost, failed := creationProblems(e); lost != tt.lost || failed != (tt.copy != "") {
				t.Errorf("%q: read back %d, %v", e, lost, failed)
			}
		}
	}
}

// TestRetentionCountsReliableBackups: backups that failed verification, lost
// their file or lack stored files took the places of the good ones, which
// were then deleted.
func TestRetentionCountsReliableBackups(t *testing.T) {
	id := func(n int) string { return "bak_" + strings.Repeat("0", 25) + strconv.Itoa(n) }
	for _, tt := range []struct {
		name string
		poor string // what is wrong with the newest two: 0 and 1
		set  map[string]any
		want string // of 0 (newest) … 5, weekly full backups
	}{
		{"failed verification", "verify", map[string]any{SettingKeepLast: 2, SettingKeepFull: 0}, "0123"},
		{"failed verification, limited", "verify", map[string]any{SettingKeepLast: 7, SettingKeepFull: 2}, "023"},
		{"file gone, limited", "file", map[string]any{SettingKeepLast: 7, SettingKeepFull: 2}, "023"},
		{"stored files missing, limited", "lost", map[string]any{SettingKeepLast: 7, SettingKeepFull: 1}, "02"},
		{"made while the clock was ahead", "future", map[string]any{SettingKeepLast: 2, SettingKeepFull: 2}, "0123"},
		{"all good", "", map[string]any{SettingKeepLast: 7, SettingKeepFull: 2}, "01"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			te := newTestEnv(t)
			ctx := context.Background()
			te.set(map[string]any{SettingKeepDaily: 0, SettingKeepWeekly: 0, SettingKeepMonthly: 0})
			te.set(tt.set)
			for i := range 6 {
				name := "fp-test-" + id(i) + ".fpbak"
				var verify, errText any
				at := time.Now().Add(-time.Duration(i) * 7 * 24 * time.Hour)
				poor := ""
				if i < 2 {
					poor = tt.poor
				}
				switch poor {
				case "verify":
					verify, errText = 0, verifyErrPrefix+"checksum mismatch"
				case "lost":
					errText = problems(3, "")
				case "future":
					at = at.AddDate(1, 0, 0)
				}
				if poor != "file" {
					mustWrite(t, filepath.Join(te.h.BackupsDir(), name), []byte("x"))
				}
				if _, err := te.env.DB.Exec(ctx, `INSERT INTO backups (id, scope, state, file_name, encryption, "trigger", created_at, verify_ok, error)
					VALUES (?, 'full', 'ready', ?, 'x25519', 'schedule', ?, ?, ?)`, id(i), name,
					db.Ms(at), verify, errText); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := te.svc.Prune(ctx); err != nil {
				t.Fatal(err)
			}
			got := ""
			for i := range 6 {
				if _, err := te.svc.Get(ctx, id(i)); err == nil {
					got += strconv.Itoa(i)
				}
			}
			if got != tt.want {
				t.Fatalf("kept %q, want %q", got, tt.want)
			}
		})
	}
}

// TestCopyToUnpluggedDrive: the mount point of a drive that is not connected
// is an empty folder on the system disk. The copy went there and counted.
func TestCopyToUnpluggedDrive(t *testing.T) {
	te := newTestEnv(t)
	ctx := context.Background()
	if _, _, err := te.svc.GenerateIdentity(ctx, te.admin()); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "usb")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	te.set(map[string]any{SettingCopyTo: dir})
	te.seedData(3)
	make1 := func() *core.Backup {
		t.Helper()
		b, err := te.svc.CreateSync(ctx, te.sys(), core.BackupInput{Scope: core.BackupFull})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	first := make1()
	if first.CopiedTo == "" || first.CopyFailed {
		t.Fatalf("first copy: %+v", first)
	}
	if b := make1(); b.CopiedTo == "" { // the earlier copy is there: a folder somebody syncs elsewhere
		t.Fatalf("second copy: %+v", b)
	}
	if err := os.Rename(dir, dir+".unplugged"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	b := make1()
	if b.CopiedTo != "" || !b.CopyFailed || !strings.Contains(b.Error, "does not seem to be connected") {
		t.Fatalf("a copy with the drive unplugged: %+v", b)
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Fatalf("something was written below the mount point: %v", left)
	}
	// Saving the folder again says that it is right.
	if _, err := te.env.DB.Exec(ctx, `UPDATE settings SET updated_at = ? WHERE key = 'backup.copy_to'`,
		db.Ms(time.Now().Add(time.Second))); err != nil {
		t.Fatal(err)
	}
	if b := make1(); b.CopiedTo == "" {
		t.Fatalf("after the folder was confirmed: %+v", b)
	}
}

// TestVerifyOnABrokenMachine: a deep verification for which this machine has
// no room, or cannot read or write, says nothing about the backup. It counted
// as damaged, and the retention rules then delete it.
func TestVerifyOnABrokenMachine(t *testing.T) {
	te := newTestEnv(t)
	ctx := context.Background()
	useFakeStores(t, te.seedData(1), core.KeyStateUnlocked)
	b, err := te.svc.CreateSync(ctx, te.sys(), core.BackupInput{})
	if err != nil {
		t.Fatal(err)
	}
	good := openStores
	if _, err := te.env.DB.Exec(ctx, `PRAGMA max_page_count = 1`); err != nil {
		t.Fatal(err)
	}
	_, full := te.env.DB.Exec(ctx, `CREATE TABLE full (x)`)
	if !strings.Contains(fmt.Sprint(full), "disk is full") {
		t.Fatalf("not full: %v", full)
	}
	if _, err := te.env.DB.Exec(ctx, `PRAGMA max_page_count = 1073741823`); err != nil {
		t.Fatal(err)
	}
	for _, cause := range []error{full, &fs.PathError{Op: "open", Path: "master.key", Err: syscall.EMFILE}} {
		openStores = func(*core.Env) (core.Keys, core.BlobStore, func(), error) { return nil, nil, nil, cause }
		res, err := te.svc.VerifyNow(ctx, b.ID, true, nil)
		if res != nil || !errors.Is(err, cause) || isCode(err, core.ErrCorrupt) {
			t.Errorf("%v: result %+v, error %v; want the error alone", cause, res, err)
		}
		if b, err := te.svc.Get(ctx, b.ID); err != nil || b.VerifyOK != nil || b.Error != "" {
			t.Errorf("%v: recorded as verified %v, error %q", cause, b.VerifyOK, b.Error)
		}
	}
	openStores = func(*core.Env) (core.Keys, core.BlobStore, func(), error) {
		return nil, nil, nil, &fs.PathError{Op: "open", Path: "master.key", Err: syscall.ENOENT}
	}
	if res, err := te.svc.VerifyNow(ctx, b.ID, true, nil); err != nil || res.OK { // what the archive lacks is its fault
		t.Errorf("without a key: %+v, %v", res, err)
	}
	openStores = good
}

// TestEndRecordedLate: the end of a backup cannot be written to the database,
// as on a full disk. Its row said "running" until the next restart, and could
// not be deleted.
func TestEndRecordedLate(t *testing.T) {
	te := newTestEnv(t)
	ctx := context.Background()
	te.seedData(1)
	full := func(on bool) {
		t.Helper()
		q := `DROP TRIGGER t_full`
		if on {
			q = `CREATE TRIGGER t_full BEFORE UPDATE ON backups BEGIN SELECT RAISE(ABORT, 'full'); END`
		}
		if _, err := te.env.DB.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	list := func() []core.Backup {
		t.Helper()
		p, err := te.svc.List(ctx, core.PageReq{})
		if err != nil {
			t.Fatal(err)
		}
		return p.Items
	}
	full(true)
	if _, err := te.svc.CreateSync(ctx, te.sys(), core.BackupInput{Note: "good"}); err == nil {
		t.Fatal("no error")
	}
	if err := os.Remove(te.h.Config()); err != nil {
		t.Fatal(err)
	}
	if _, err := te.svc.CreateSync(ctx, te.sys(), core.BackupInput{Note: "bad"}); err == nil {
		t.Fatal("no error")
	}
	for _, b := range list() {
		if b.State != core.BackupRunning {
			t.Fatalf("the test does not keep the end from being written: %+v", b)
		}
	}
	full(false)
	for _, b := range list() {
		if want := map[string]string{"good": core.BackupReady, "bad": core.BackupFailed}[b.Note]; b.State != want {
			t.Errorf("the %s backup is %s, want %s", b.Note, b.State, want)
		}
		if b.Note == "good" && (b.SHA256 == "" || b.Size == 0 || b.Error != "") {
			t.Errorf("the good backup: %+v", b)
		}
		if err := te.svc.Delete(ctx, te.sys(), b.ID); err != nil {
			t.Errorf("delete the %s backup: %v", b.Note, err)
		}
	}
}

// crashAudit stops an import while it is recorded (see crash).
type crashAudit struct{ core.Audit }

func (crashAudit) RecordTx(context.Context, *sql.Tx, core.AuditEntry) error { panic("crash") }

// TestCrashInImport stops an import before it is recorded, and before its file
// has got its name. The first left a file of any size in backups/ that no list
// showed and nothing deleted.
func TestCrashInImport(t *testing.T) {
	te := newTestEnv(t)
	ctx := context.Background()
	b, err := te.svc.CreateSync(ctx, te.sys(), core.BackupInput{Scope: core.BackupMetadata})
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(te.h.BackupsDir(), b.FileName))
	if err != nil {
		t.Fatal(err)
	}
	restart := func() (files []string) {
		t.Helper()
		_ = te.svc.Close()
		if te.svc, err = New(te.env, nil, nil); err != nil {
			t.Fatal(err)
		}
		ents, _ := os.ReadDir(te.h.BackupsDir())
		for _, e := range ents {
			files = append(files, e.Name())
		}
		return files
	}
	audit := te.env.Audit
	te.env.Audit = crashAudit{audit}
	crash(t, func() { _, _ = te.svc.Import(ctx, te.sys(), bytes.NewReader(data)) })
	te.env.Audit = audit
	if files := restart(); len(files) != 1 || files[0] != b.FileName {
		t.Errorf("after a crash before the record: %v, want only %s", files, b.FileName)
	}

	imp, err := te.svc.Import(ctx, te.sys(), bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	final := filepath.Join(te.h.BackupsDir(), imp.FileName)
	if err := os.Rename(final, filepath.Join(te.h.BackupsDir(), importPrefix+imp.ID+partialSuffix)); err != nil {
		t.Fatal(err)
	}
	if files := restart(); len(files) != 2 {
		t.Errorf("after a crash before the rename: %v, want two backups", files)
	}
	if got, err := os.ReadFile(final); err != nil || !bytes.Equal(got, data) {
		t.Errorf("the imported backup has no file (%v)", err)
	}
}
