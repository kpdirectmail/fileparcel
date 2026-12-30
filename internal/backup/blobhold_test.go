package backup

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"fileparcel/internal/core"
)

// blobHoldingKeys is fakeKeys plus the blob hold of *keys.Service
// (HoldBlobs), which pauses data re-encryption while it is held.
type blobHoldingKeys struct {
	*fakeKeys
	holds atomic.Int32 // holds currently open
	taken atomic.Int32 // holds taken so far
}

func (k *blobHoldingKeys) HoldBlobs() func() {
	k.holds.Add(1)
	k.taken.Add(1)
	var once sync.Once
	return func() { once.Do(func() { k.holds.Add(-1) }) }
}

// TestFullBackupHoldsTheBlobs: data re-encryption (keys.reencrypt) deletes
// the old blob of every file it re-encrypts, so a full backup must hold the
// blobs from before its database snapshot — whose blob list it copies —
// until the last blob is in the archive; otherwise the archive silently
// misses those files and still passes deep verification. A metadata backup
// copies no blobs and takes no hold.
func TestFullBackupHoldsTheBlobs(t *testing.T) {
	te := newTestEnv(t)
	ctx := context.Background()
	te.seedData(2)
	bk := &blobHoldingKeys{fakeKeys: te.env.Keys.(*fakeKeys)}
	te.env.Keys = bk
	plan := testPlan(t, te)
	atSnapshot, atBlobs := int32(-1), int32(-1)
	h := hookHandle{fn: func(note string) {
		switch {
		case note == "snapshotting the database":
			atSnapshot = bk.holds.Load()
		case strings.HasSuffix(note, " files"):
			atBlobs = bk.holds.Load()
		}
	}}
	if _, err := te.svc.writeArchive(ctx, probeHeader(t, te, plan, core.BackupFull), "blobs.fpbak", plan, h); err != nil {
		t.Fatal(err)
	}
	if atSnapshot != 1 || atBlobs != 1 {
		t.Fatalf("blobs not held from the snapshot through the blob phase (at snapshot %d, at blobs %d)", atSnapshot, atBlobs)
	}
	if n := bk.holds.Load(); n != 0 {
		t.Fatalf("%d blob holds still open after the archive was written", n)
	}
	taken := bk.taken.Load()
	if _, err := te.svc.writeArchive(ctx, probeHeader(t, te, plan, core.BackupMetadata), "meta.fpbak", plan, hookHandle{fn: func(string) {}}); err != nil {
		t.Fatal(err)
	}
	if bk.taken.Load() != taken {
		t.Fatal("a metadata backup held the blobs")
	}
}

// TestBackupKeepsReplacedContent: a file that gets new content while a full
// backup runs (a sync every few minutes, a backup of hours) can lose the
// content the database snapshot knows: old versions beyond
// storage.versions_keep are deleted at once. The backup then had the file
// without its content.
func TestBackupKeepsReplacedContent(t *testing.T) {
	ctx := context.Background()
	sys := core.SystemPrincipal(core.ViaOffline)
	src := newRealEnv(t, newHome(t), true)
	old := []byte("what the file held when the backup began")
	id := src.putBlob(t, old)
	_, identity, err := src.svc.GenerateIdentity(ctx, sys)
	if err != nil {
		t.Fatal(err)
	}
	rows := func() (n int) {
		if err := src.env.DB.QueryRow(ctx, `SELECT count(*) FROM blobs`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	var atSnapshot string // stored right before the snapshot, so it is in it
	h := hookHandle{fn: func(note string) {
		if note == "snapshotting the database" {
			atSnapshot = src.putBlob(t, old)
		}
		if !strings.HasSuffix(note, " files") {
			return
		}
		// What came during the backup is not in its snapshot and goes at once.
		if err := src.blobs.Delete(ctx, src.putBlob(t, []byte("temporary"))); err != nil {
			t.Error(err)
		}
		if n := rows(); n != 2 {
			t.Errorf("%d blobs, want 2: a new one was kept for the backup", n)
		}
		for _, id := range []string{id, atSnapshot} {
			if err := src.blobs.Delete(ctx, id); err != nil {
				t.Error(err)
			}
		}
		if _, err := src.blobs.Open(ctx, id); err == nil {
			t.Error("the deleted content can still be opened")
		}
		if _, _, err := src.blobs.GC(ctx, 0); err != nil {
			t.Error(err)
		}
	}}
	b, err := src.svc.create(ctx, createParams{Scope: core.BackupFull, Trigger: core.TriggerManual}, h)
	if err != nil {
		t.Fatal(err)
	}
	if b.BlobCount != 2 || b.MissingFiles != 0 {
		t.Errorf("the backup holds %d files, %d missing", b.BlobCount, b.MissingFiles)
	}
	// The deletion ends with the backup.
	if n := rows(); n != 0 {
		t.Errorf("%d blobs left after the backup", n)
	}
	if _, err := os.Stat(filepath.Join(src.h.BlobsDir(), id[0:2], id[2:4], id)); err == nil {
		t.Error("the file of the deleted blob is still there")
	}

	dst := newRealEnv(t, newHome(t), true)
	if err := dst.svc.RestoreOffline(ctx, filepath.Join(src.h.BackupsDir(), b.FileName),
		core.RestoreCreds{Identity: identity}, core.RestoreOpts{}); err != nil {
		t.Fatal(err)
	}
	dst.close()
	restored := newRealEnv(t, dst.h, false)
	for _, id := range []string{id, atSnapshot} {
		if got := readBlob(t, restored.blobs, id); !bytes.Equal(got, old) {
			t.Errorf("restored %q", got)
		}
	}
}
