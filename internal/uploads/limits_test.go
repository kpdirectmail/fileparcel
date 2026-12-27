package uploads

import (
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"

	"fileparcel/internal/core"
	"fileparcel/internal/ids"
)

// allocated is the disk space the blob files take.
func (f *fixture) allocated() (n int64) {
	_ = filepath.WalkDir(f.svc.env.Home.BlobsDir(), func(p string, d fs.DirEntry, err error) error {
		var st syscall.Stat_t
		if err == nil && !d.IsDir() && syscall.Stat(p, &st) == nil {
			n += st.Blocks * 512
		}
		return nil
	})
	return n
}

// A visitor of a file request takes disk space only for the data they send,
// and never below the server's free-space floor: declaring a big file and
// sending one byte of it used to take the whole declared size.
func TestVisitorsReserveNoDisk(t *testing.T) {
	f, _ := setupReal(t)
	a := f.requestActor(f.alice, f.share(f.alice, f.aliceRoot, nil), "ip:198.51.100.9")
	b := f.batch(a, core.BatchInput{FolderID: f.aliceRoot, Files: []core.UploadFileInput{{ClientRef: "f", RelPath: "x.bin", Size: 256 << 20}}})
	one := struct{ io.Reader }{strings.NewReader("x")}
	if err := f.svc.PutPart(f.ctx, a, b.Files[0].ID, 0, one, -1, digest([]byte("x"))); err == nil {
		t.Fatal("a one-byte part was accepted")
	}
	if n := f.allocated(); n > 1<<20 {
		t.Fatalf("one byte of a visitor took %d MiB of disk", n>>20)
	}
	// The parts themselves work, until the floor.
	data := bytes.Repeat([]byte("v"), core.PartSize)
	if err := f.svc.PutPart(f.ctx, a, b.Files[0].ID, 0, bytes.NewReader(data), int64(len(data)), digest(data)); err != nil {
		t.Fatal(err)
	}
	f.svc.diskFree = func(string) (uint64, uint64, error) { return uint64(2*gib) + 5<<20, 100 << 30, nil }
	wantCode(t, f.svc.PutPart(f.ctx, a, b.Files[0].ID, 1, bytes.NewReader(data), int64(len(data)), digest(data)), core.ErrQuota)
}

// Several big uploads that each fit cannot take the free-space floor
// together, however their declarations and first parts interleave.
func TestDiskFloorHoldsForParallelUploads(t *testing.T) {
	f, _ := setupReal(t)
	const total = uint64(100) << 30 // the floor is 2 % = 2 GiB
	floor := int64(total / 100 * minFreePct)
	room := floor + 100<<20
	var mu sync.Mutex
	f.svc.diskFree = func(string) (uint64, uint64, error) {
		mu.Lock()
		defer mu.Unlock()
		return uint64(room - f.allocated()), total, nil
	}
	a := f.actor(f.alice)
	decl := func() (string, error) {
		b, err := f.svc.CreateBatch(f.ctx, a, core.BatchInput{FolderID: f.aliceRoot,
			Files: []core.UploadFileInput{{ClientRef: ids.Token(8), RelPath: "x.bin", Size: 60 << 20}}})
		if err != nil {
			return "", err
		}
		return b.Files[0].ID, nil
	}
	first, err := decl()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decl(); err == nil {
		t.Fatal("a second upload was promised the same space")
	}
	// Even uploads that slipped through together are stopped at the first
	// part (here: declared while there was more room).
	room += 1 << 30
	var ups []string
	for range 4 {
		up, err := decl()
		if err != nil {
			t.Fatal(err)
		}
		ups = append(ups, up)
	}
	mu.Lock()
	room -= 1 << 30
	mu.Unlock()
	var wg sync.WaitGroup
	for _, up := range append(ups, first) {
		wg.Go(func() {
			_ = f.svc.PutPart(f.ctx, a, up, 0, struct{ io.Reader }{strings.NewReader("x")}, -1, digest([]byte("x")))
		})
	}
	wg.Wait()
	if n := f.allocated(); n > 100<<20 || n < 60<<20 {
		t.Fatalf("%d MiB allocated, want one upload of 60 MiB", n>>20)
	}
}

// Empty files and folders cost a file request its entries: they pass every
// size limit.
func TestFileRequestEntryLimit(t *testing.T) {
	f := setup(t)
	sh := f.share(f.alice, f.aliceRoot, map[string]any{"upload_quota_bytes": 1})
	a := f.requestActor(f.alice, sh, "ip:198.51.100.9")
	used := func() (n int) {
		f.t.Helper()
		if err := f.DB.QueryRow(f.ctx, `SELECT upload_entries FROM shares WHERE id = ?`, sh).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	b := f.batch(a, core.BatchInput{FolderID: f.aliceRoot, Files: []core.UploadFileInput{
		{ClientRef: "1", RelPath: "a/b/c.txt"}, {ClientRef: "2", RelPath: "a/b/d.txt"}, {ClientRef: "3", RelPath: "a-b/c.txt"},
		{ClientRef: "4", RelPath: "ab/c.txt"}}})
	if n := used(); n != 1+4+4 { // the upload, 4 files, and a, a/b, a-b, ab
		t.Fatalf("%d entries counted, want 9", n)
	}
	// Re-declaring the same file is free, new ones count.
	add := []core.UploadFileInput{{ClientRef: "4", RelPath: "ab/c.txt"}, {ClientRef: "5", RelPath: "z.txt"}}
	if _, err := f.svc.AddFiles(f.ctx, a, b.ID, add); err != nil {
		t.Fatal(err)
	}
	if n := used(); n != 10 {
		t.Fatalf("%d entries counted, want 10", n)
	}
	f.Exec(`UPDATE shares SET upload_entries = ? WHERE id = ?`, MaxEntriesPerShare-3, sh)
	_, err := f.svc.CreateBatch(f.ctx, a, core.BatchInput{FolderID: f.aliceRoot, Files: []core.UploadFileInput{{ClientRef: "1", RelPath: "q/r/s.txt"}}})
	wantCode(t, err, core.ErrQuota)
	f.batch(a, core.BatchInput{FolderID: f.aliceRoot, Files: []core.UploadFileInput{{ClientRef: "1", RelPath: "q/s.txt"}}})
	_, err = f.svc.CreateBatch(f.ctx, a, core.BatchInput{FolderID: f.aliceRoot}) // an empty upload counts as one
	wantCode(t, err, core.ErrQuota)
	// Signed-in users are limited by batches only.
	var many []core.UploadFileInput
	for i := range 50 {
		many = append(many, core.UploadFileInput{ClientRef: fmt.Sprint(i), RelPath: fmt.Sprintf("m%d/x", i)})
	}
	f.batch(f.actor(f.alice), core.BatchInput{FolderID: f.aliceRoot, Files: many})
}
