package backup

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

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
		if _, err := swapIn(h, staging, keepBlobs, time.Now()); err != nil {
			t.Fatal(err)
		}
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
				if _, err := swapIn(h, stage(h, "restore-2"), keepBlobs, time.Now()); err != nil {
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
	if _, err := swapIn(h, staging, true, time.Now()); err == nil {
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
