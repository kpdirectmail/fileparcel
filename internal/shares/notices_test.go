package shares

import (
	"testing"
	"time"

	"fileparcel/internal/core"
)

// However often visitors upload, the owner gets one e-mail at once and then
// at most one per interval, which stands for everything since the last one.
func TestUploadNoticesAreCollected(t *testing.T) {
	f := setup(t)
	f.svc.noticeEvery = time.Hour // the test ends the intervals itself
	alice := f.P(f.alice)
	s, _ := f.create(alice, core.ShareInput{Kind: core.ShareRequest, NodeID: f.aliceRoot, NotifyOwner: true})
	other, _ := f.create(alice, core.ShareInput{Kind: core.ShareRequest, NodeID: f.aliceRoot, NotifyOwner: true})
	up := func(sh *core.Share, who string, files int, bytes int64) {
		f.svc.RecordAccess(f.ctx, sh, core.ShareAccess{Action: core.AccessUpload, Files: files, Bytes: bytes, Uploader: who})
	}
	wait := func(n int) []UploadNotice {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for len(f.Notify.Sent()) < n && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		var out []UploadNotice
		for _, m := range f.Notify.Sent() {
			out = append(out, m.Data.(UploadNotice))
		}
		if len(out) != n {
			t.Fatalf("%d e-mails, want %d: %+v", len(out), n, out)
		}
		return out
	}

	up(s, "Eve", 0, 0) // nothing stored: not worth an e-mail
	up(s, "Eve", 1, 10)
	for range 200 {
		up(s, "Eve", 2, 5)
	}
	first := wait(1)[0]
	if first.Uploads != 1 || first.Files != 1 || first.Bytes != 10 {
		t.Fatalf("first e-mail %+v", first)
	}
	up(s, "Bob", 1, 1)
	wait(1)
	f.svc.noticeDue(s.ID)
	second := wait(2)[1]
	if second.Uploads != 201 || second.Files != 401 || second.Bytes != 1001 || second.Uploader != "" {
		t.Fatalf("collected e-mail %+v", second)
	}
	// Another link has its own interval, and a quiet link starts afresh.
	up(other, "Uma", 1, 1)
	if got := wait(3)[2]; got.ShareID != other.ID {
		t.Fatalf("other link: %+v", got)
	}
	f.svc.noticeDue(s.ID)
	f.svc.noticeDue(other.ID)
	if n := len(f.svc.notices); n != 0 {
		t.Fatalf("%d quiet links still remembered", n)
	}
	// What is still waiting goes out when the server stops.
	up(s, "Eve", 1, 1)
	up(s, "Eve", 3, 1)
	wait(4)
	_ = f.svc.Close()
	if last := wait(5)[4]; last.Files != 3 || last.Uploader != "Eve" {
		t.Fatalf("e-mail at shutdown: %+v", last)
	}
}
