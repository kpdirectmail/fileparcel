package wire

import (
	"crypto/sha256"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"fileparcel/internal/core"
)

// TestPurgedUploadTarget: an upload is under way when its folder is deleted
// for good. What had arrived must leave the disk with the folder: nothing
// counts it any more, so that keeping it gave everybody room beyond the
// quota, as often as they liked.
func TestPurgedUploadTarget(t *testing.T) {
	e := newStoreEnv(t)
	ann, root := e.user("ann", 100)
	for _, how := range []string{"purge", "empty trash", "purge the folder above"} {
		top := e.mkdir(ann, root, "top")
		folder := e.mkdir(ann, top, "in")
		a := core.UploadActor{P: ann}
		b, err := e.Uploads.CreateBatch(e.ctx, a, core.BatchInput{FolderID: folder,
			Files: []core.UploadFileInput{{ClientRef: "0", RelPath: "big.bin", Size: 90}}})
		if err != nil {
			t.Fatal(err)
		}
		data := strings.Repeat("x", 90)
		sum := sha256.Sum256([]byte(data))
		if err := e.Uploads.PutPart(e.ctx, a, b.Files[0].ID, 0, strings.NewReader(data), 90, sum[:]); err != nil {
			t.Fatal(err)
		}
		id := folder
		if how == "purge the folder above" {
			id = top
		}
		if err := e.Files.Trash(e.ctx, ann, []string{id}); err != nil {
			t.Fatal(err)
		}
		if how == "empty trash" {
			err = e.Files.EmptyTrash(e.ctx, ann)
		} else {
			err = e.Files.Purge(e.ctx, ann, []string{id})
		}
		if err != nil {
			t.Fatal(err)
		}
		var blobs int
		if err := e.DB.QueryRow(e.ctx, `SELECT COUNT(*) FROM blobs`).Scan(&blobs); err != nil {
			t.Fatal(err)
		}
		if blobs != 0 {
			t.Errorf("%s: %d blobs of the upload stay on the disk", how, blobs)
		}
		if u, err := e.Files.Usage(e.ctx, ann.UserID); err != nil || u.ReservedBytes != 0 || u.UsedBytes != 0 {
			t.Errorf("%s: usage %+v, %v", how, u, err)
		}
		_ = e.Files.Trash(e.ctx, ann, []string{top})
		if err := e.Files.EmptyTrash(e.ctx, ann); err != nil {
			t.Fatal(err)
		}
	}
}

// readHook runs fn when the first bytes are read.
type readHook struct {
	io.Reader
	fn func()
}

func (h *readHook) Read(b []byte) (int, error) {
	if h.fn != nil {
		h.fn()
		h.fn = nil
	}
	return h.Reader.Read(b)
}

// TestPartOfVanishedUpload: the folder is deleted for good while a part is on
// its way. The answer is that the upload is gone, not an internal error.
func TestPartOfVanishedUpload(t *testing.T) {
	e := newStoreEnv(t)
	ann, root := e.user("ann", 0)
	folder := e.mkdir(ann, root, "in")
	a := core.UploadActor{P: ann}
	b, err := e.Uploads.CreateBatch(e.ctx, a, core.BatchInput{FolderID: folder,
		Files: []core.UploadFileInput{{ClientRef: "0", RelPath: "big.bin", Size: 90}}})
	e.must(err)
	data := strings.Repeat("x", 90)
	sum := sha256.Sum256([]byte(data))
	err = e.Uploads.PutPart(e.ctx, a, b.Files[0].ID, 0, &readHook{strings.NewReader(data), func() {
		e.must(e.Files.Trash(e.ctx, ann, []string{folder}))
		e.must(e.Files.Purge(e.ctx, ann, []string{folder}))
	}}, 90, sum[:])
	if !errors.Is(err, core.ErrNotFound) {
		t.Errorf("the part got %v, want not found", err)
	}
	if n := e.list(`SELECT id FROM blobs`); n != "" {
		t.Errorf("blobs left on the disk: %s", n)
	}
}

// TestRevokedLinkKeepsFinishedZip: a visitor has sent everything and the .zip
// is about to be made when the link is deleted. The .zip is made all the same,
// as files sent one by one are kept, and what it was made from is deleted.
func TestRevokedLinkKeepsFinishedZip(t *testing.T) {
	e := newStoreEnv(t)
	ann, root := e.user("ann", 0)
	folder := e.mkdir(ann, root, "in")
	link, _, err := e.Shares.Create(e.ctx, ann, core.ShareInput{Kind: core.ShareRequest, NodeID: folder, NoExpiry: true})
	e.must(err)
	visitor, err := e.Files.SysPrincipalFor(e.ctx, ann.UserID)
	e.must(err)
	visitor.OwnAccessOnly = true
	a := core.UploadActor{P: visitor, ShareID: link.ID}
	b, err := e.Uploads.CreateBatch(e.ctx, a, core.BatchInput{FolderID: folder, Mode: core.UploadModeZip, ZipName: "photos.zip",
		Files: []core.UploadFileInput{{ClientRef: "0", RelPath: "one.jpg", Size: 90}}})
	e.must(err)
	e.sendSmall(a, b.ID, "0", []byte(strings.Repeat("x", 90)))
	b, err = e.Uploads.CompleteBatch(e.ctx, a, b.ID)
	e.must(err)
	if b.State != core.BatchFinalizing {
		t.Fatalf("the upload is %s", b.State)
	}
	e.must(e.Shares.Revoke(e.ctx, ann, link.ID))
	e.must(e.Jobs.Start(e.ctx))
	for range 200 {
		if e.list(`SELECT state FROM jobs WHERE state IN ('queued', 'running')`) == "" {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if got := e.list(`SELECT name FROM nodes WHERE kind = 'file'`); got != "photos.zip" {
		t.Errorf("the folder holds %q, want photos.zip", got)
	}
	if got := e.list(`SELECT id FROM blobs WHERE id NOT IN (SELECT blob_id FROM file_versions)`); got != "" {
		t.Errorf("what the visitor sent stays on the disk: %s", got)
	}
}

// TestPurgeDuringUpload: a file has arrived and is deleted for good while the
// rest of the same upload is still under way. Its data must go at once.
func TestPurgeDuringUpload(t *testing.T) {
	e := newStoreEnv(t)
	ann, root := e.user("ann", 100)
	a := core.UploadActor{P: ann}
	b, err := e.Uploads.CreateBatch(e.ctx, a, core.BatchInput{FolderID: root, Files: []core.UploadFileInput{
		{ClientRef: "big", RelPath: "big.bin", Size: 90}, {ClientRef: "small", RelPath: "small.bin", Size: 1}}})
	e.must(err)
	e.sendSmall(a, b.ID, "big", []byte(strings.Repeat("x", 90)))
	big := e.list(`SELECT id FROM nodes WHERE name = 'big.bin'`)
	e.must(e.Files.Trash(e.ctx, ann, []string{big}))
	e.must(e.Files.Purge(e.ctx, ann, []string{big}))
	if got := e.list(`SELECT size FROM blobs`); got != "" {
		t.Errorf("a deleted file of %s bytes stays on the disk", got)
	}
	e.sendSmall(a, b.ID, "small", []byte("y"))
	b, err = e.Uploads.CompleteBatch(e.ctx, a, b.ID)
	e.must(err)
	if got := e.list(`SELECT size FROM blobs`); b.State != core.BatchDone || got != "1" {
		t.Errorf("the upload is %s, blobs of %s bytes are left", b.State, got)
	}
}
