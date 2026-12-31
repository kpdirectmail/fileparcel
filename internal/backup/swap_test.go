package backup

import (
	"context"
	"encoding/json"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"fileparcel/internal/core"
	"fileparcel/internal/home"
)

// tree lists every file of the home with its content, without run/ and tmp/.
func tree(t *testing.T, h *home.Home) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(h.Dir(), func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(h.Dir(), p)
		if d.IsDir() {
			if rel == "run" || rel == "tmp" {
				return fs.SkipDir
			}
			return nil
		}
		b, err := os.ReadFile(p)
		out[filepath.ToSlash(rel)] = string(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func sameTree(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}

// TestInterruptedRestore stops a swap after each of its renames, as a power
// failure would, and starts again: the home is exactly what it was, also when
// something made empty directories in place of the missing ones, and a
// restore after that works.
func TestInterruptedRestore(t *testing.T) {
	for _, keepBlobs := range []bool{false, true} {
		stage := func(h *home.Home, name string) string {
			staging := filepath.Join(h.TmpDir(home.TmpRestore), name)
			mustWrite(t, filepath.Join(staging, "data", "fp.db"), []byte("the restored database"))
			mustWrite(t, filepath.Join(staging, "keys", "master.key"), []byte("the restored key"))
			mustWrite(t, filepath.Join(staging, home.ConfigName), []byte("# the restored configuration"))
			if !keepBlobs {
				mustWrite(t, filepath.Join(staging, "data", "blobs", "bb", "blob"), []byte("restored file data"))
			}
			return staging
		}
		setup := func() (*home.Home, string) {
			h := newHome(t)
			mustWrite(t, h.DB(), []byte("the old database"))
			mustWrite(t, filepath.Join(h.BlobsDir(), "aa", "blob"), []byte("old file data"))
			return h, stage(h, "restore-1")
		}
		// A whole swap.
		h, staging := setup()
		fin := restoreFinish{KeepBlobs: keepBlobs}
		if _, err := swapIn(h, staging, &fin, time.Now()); err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(filepath.Join(h.RunDir(), finishJournalName)) // see TestInterruptedFinish
		if InterruptedRestore(h) {
			t.Fatal("the journal is left after a complete swap")
		}
		done := tree(t, h)
		if done["data/fp.db"] != "the restored database" || done[home.ConfigName] != "# the restored configuration" ||
			done["data/blobs/aa/blob"] != map[bool]string{true: "old file data"}[keepBlobs] {
			t.Fatalf("after the restore: %v", done)
		}
		if err := UndoInterruptedRestore(h, nil); err != nil { // nothing to do
			t.Fatal(err)
		}
		if !sameTree(done, tree(t, h)) {
			t.Fatal("a complete restore was undone")
		}
		type move struct{ from, to string }
		steps := 4 + 3 + map[bool]int{true: 1}[keepBlobs]

		for stop := 0; stop <= steps; stop++ {
			for _, layout := range []bool{false, true} {
				h, staging := setup()
				old := tree(t, h)
				pre := h.Path("pre-restore-20261227-120000")
				journal := filepath.Join(h.RunDir(), swapJournalName)
				var plan []move
				for _, it := range restoredItems {
					plan = append(plan, move{h.Path(it), filepath.Join(pre, it)})
				}
				for _, it := range []string{"data", "keys", home.ConfigName} {
					plan = append(plan, move{filepath.Join(staging, it), h.Path(it)})
				}
				if keepBlobs { // staging has no data/blobs then
					plan = append(plan, move{filepath.Join(pre, "data", "blobs"), h.BlobsDir()})
				}
				if err := os.Mkdir(pre, 0o700); err != nil {
					t.Fatal(err)
				}
				data, _ := json.Marshal(swapJournal{Pre: filepath.Base(pre), Items: restoredItems, KeepBlobs: keepBlobs})
				mustWrite(t, journal, data)
				mustWrite(t, filepath.Join(h.RunDir(), finishJournalName), []byte(`{"pre":"`+filepath.Base(pre)+`"}`))
				for _, m := range plan[:stop] {
					if err := os.Rename(m.from, m.to); err != nil {
						t.Fatalf("step %v: %v", m, err)
					}
				}
				if layout {
					if err := h.EnsureLayout(); err != nil {
						t.Fatal(err)
					}
				}
				if !InterruptedRestore(h) {
					t.Fatal("not recognised")
				}
				if err := UndoInterruptedRestore(h, nil); err != nil {
					t.Fatalf("keep=%v stop=%d: %v", keepBlobs, stop, err)
				}
				if got := tree(t, h); !sameTree(got, old) {
					t.Fatalf("keep=%v stop=%d layout=%v: the home is\n%v\nwant\n%v", keepBlobs, stop, layout, got, old)
				}
				if InterruptedRestore(h) {
					t.Fatal("the journal is left")
				}
				if ents, _ := os.ReadDir(h.Dir()); slices.ContainsFunc(ents, func(e os.DirEntry) bool { return strings.HasPrefix(e.Name(), "pre-restore") }) {
					t.Error("an empty pre-restore directory is left")
				}
				if _, err := swapIn(h, stage(h, "restore-2"), &restoreFinish{KeepBlobs: keepBlobs}, time.Now()); err != nil {
					t.Fatalf("the restore after that: %v", err)
				}
				if got := tree(t, h); got["data/fp.db"] != "the restored database" {
					t.Fatalf("the restore after that gives %v", got)
				}
			}
		}
	}
}

// TestSwapFailureUndone: a rename that fails half-way leaves the home as it
// was, without a journal.
func TestSwapFailureUndone(t *testing.T) {
	h := newHome(t)
	mustWrite(t, h.DB(), []byte("the old database"))
	mustWrite(t, filepath.Join(h.BlobsDir(), "aa", "blob"), []byte("old file data"))
	staging := filepath.Join(h.TmpDir(home.TmpRestore), "restore-1")
	mustWrite(t, filepath.Join(staging, "data", "fp.db"), []byte("the restored database"))
	mustWrite(t, filepath.Join(staging, "data", "blobs", "bb", "blob"), []byte("in the way of the kept file data"))
	old := tree(t, h)
	if _, err := swapIn(h, staging, &restoreFinish{KeepBlobs: true}, time.Now()); err == nil {
		t.Fatal("no error")
	}
	if got := tree(t, h); !sameTree(got, old) {
		t.Fatalf("the home is %v, want %v", got, old)
	}
	if InterruptedRestore(h) {
		t.Error("the journal is left")
	}
	// A journal that points elsewhere moves nothing.
	mustWrite(t, filepath.Join(h.RunDir(), swapJournalName), []byte(`{"pre":"../elsewhere","items":["data"]}`))
	if err := UndoInterruptedRestore(h, nil); err == nil {
		t.Error("a journal that names another directory was followed")
	}
	if got := tree(t, h); !sameTree(got, old) {
		t.Fatalf("the home is %v, want %v", got, old)
	}
}

// crash runs f, which a panic("crash") inside it stops like a power failure
// would: no error path and no cleanup of what is on the disk by the caller.
func crash(t *testing.T, f func()) {
	t.Helper()
	defer func() {
		if r := recover(); r != "crash" {
			t.Fatalf("not stopped (%v)", r)
		}
	}()
	f()
}

// crashLog panics at the log line msg.
type crashLog struct {
	slog.Handler
	msg string
}

func (c crashLog) Enabled(context.Context, slog.Level) bool { return true }
func (c crashLog) Handle(_ context.Context, r slog.Record) error {
	if strings.Contains(r.Message, c.msg) {
		panic("crash")
	}
	return nil
}

// TestCrashInScheduledRestore stops a scheduled metadata restore before its
// data is put in place, and while the kept file data is linked for an undo.
// The next start says that the first did not happen, and completes the second:
// without the links and RESTORE-INFO.txt nothing keeps the files that the
// restored server deletes.
func TestCrashInScheduledRestore(t *testing.T) {
	ctx := context.Background()
	te := newTestEnv(t)
	blobs := te.seedData(3)
	if _, _, err := te.svc.GenerateIdentity(ctx, te.admin()); err != nil {
		t.Fatal(err)
	}
	b, err := te.svc.CreateSync(ctx, te.sys(), core.BackupInput{Scope: core.BackupMetadata})
	if err != nil {
		t.Fatal(err)
	}
	for id := range blobs { // so that the restore logs a line before the swap
		if err := os.Remove(blobPath(te.h, id)); err != nil {
			t.Fatal(err)
		}
		delete(blobs, id)
		break
	}
	schedule := func() {
		t.Helper()
		if err := te.svc.ScheduleRestore(ctx, te.admin(), b.ID, core.RestoreCreds{}); err != nil {
			t.Fatal(err)
		}
	}
	schedule()
	schedule() // the request is sealed again
	req, _ := os.ReadFile(te.h.RestoreFile())
	key, _ := os.ReadFile(filepath.Join(te.h.RunDir(), restoreKeyName))
	te.close()
	marker := filepath.Join(te.h.RunDir(), restoreFailedName)

	old := tree(t, te.h)
	crash(t, func() {
		_, _ = ApplyPendingRestore(ctx, te.h, slog.New(crashLog{msg: "have no data in this installation"}))
	})
	if applied, err := ApplyPendingRestore(ctx, te.h, nil); applied || err != nil || InterruptedRestore(te.h) {
		t.Fatalf("the next start: applied %v, err %v", applied, err)
	}
	if got := tree(t, te.h); !sameTree(got, old) {
		t.Fatal("the home changed")
	}
	if f, err := os.ReadFile(marker); err != nil || !strings.Contains(string(f), interruptedMsg) || !strings.Contains(string(f), b.FileName) {
		t.Errorf("nothing says that the restore did not happen: %q %v", f, err)
	}

	mustWrite(t, te.h.RestoreFile(), req)
	mustWrite(t, filepath.Join(te.h.RunDir(), restoreKeyName), key)
	defer func(f func(string, string) error) { linkFile = f }(linkFile)
	link, n := linkFile, 0
	linkFile = func(a, b string) error {
		if n++; n == 2 {
			panic("crash")
		}
		return link(a, b)
	}
	crash(t, func() { _, _ = ApplyPendingRestore(ctx, te.h, nil) })
	linkFile = link
	if !InterruptedRestore(te.h) {
		t.Fatal("nothing says that the restore is not complete")
	}
	if err := UndoInterruptedRestore(te.h, nil); err != nil || InterruptedRestore(te.h) {
		t.Fatalf("completing the restore: %v", err)
	}
	pre, _ := filepath.Glob(te.h.Path("pre-restore-*"))
	if len(pre) != 1 {
		t.Fatalf("pre-restore directories: %v", pre)
	}
	for id := range blobs {
		if _, err := os.Stat(filepath.Join(pre[0], "data", "blobs", id[0:2], id[2:4], id)); err != nil {
			t.Errorf("not kept for an undo: %v", err)
		}
		if _, err := os.Stat(blobPath(te.h, id)); err != nil {
			t.Errorf("not in the restored installation: %v", err)
		}
	}
	if info, err := os.ReadFile(filepath.Join(pre[0], "RESTORE-INFO.txt")); err != nil || !strings.Contains(string(info), b.ID) {
		t.Errorf("RESTORE-INFO.txt: %q %v", info, err)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Error("the restore is in place, but still counts as failed")
	}
}
