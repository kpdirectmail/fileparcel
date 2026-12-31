package blobstore

import (
	"io/fs"
	"math/rand/v2"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// TestHoldFilesUnderLoad: whatever is stored, deleted and swept meanwhile, a
// blob that is ready in the list made under HoldFiles has its file until the
// release, also when two holds overlap, and nothing is left behind after the
// last one.
func TestHoldFilesUnderLoad(t *testing.T) {
	s := newStore(t)
	s.settings.set(settingFsync, false)
	stop := make(chan struct{})
	var work, holds sync.WaitGroup
	put := func() string {
		w, err := s.Create(ctx)
		if err != nil {
			t.Error(err)
			return ""
		}
		_, _ = w.Write([]byte("content"))
		if rand.IntN(4) == 0 {
			_ = w.Abort()
			return ""
		}
		info, err := w.Commit(ctx)
		if err != nil {
			t.Error(err)
			return ""
		}
		return info.ID
	}
	for range 4 {
		work.Go(func() {
			var have []string
			for {
				select {
				case <-stop:
					for _, id := range have {
						if err := s.Delete(ctx, id); err != nil {
							t.Error(err)
						}
					}
					return
				default:
				}
				if id := put(); id != "" {
					have = append(have, id)
				}
				if len(have) > 5 {
					i := rand.IntN(len(have))
					if err := s.Delete(ctx, have[i]); err != nil {
						t.Error(err)
					}
					have = append(have[:i], have[i+1:]...)
				}
			}
		})
	}
	work.Go(func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(5 * time.Millisecond):
				if _, _, err := s.GC(ctx, 0); err != nil {
					t.Error(err)
				}
			}
		}
	})
	for range 2 {
		holds.Go(func() {
			for range 30 {
				listed, release := s.HoldFiles()
				rows, err := s.db.Query(ctx, `SELECT id FROM blobs WHERE state = 'ready'`)
				if err != nil {
					t.Error(err)
					release()
					return
				}
				var ids []string
				for rows.Next() {
					var id string
					_ = rows.Scan(&id)
					ids = append(ids, id)
				}
				rows.Close()
				listed()
				time.Sleep(time.Duration(rand.IntN(15)) * time.Millisecond)
				for _, id := range ids {
					_, rel, _ := blobPaths(id)
					if _, err := s.root.Stat(rel); err != nil {
						t.Errorf("a blob on the list lost its file: %v", err)
					}
				}
				release()
			}
		})
	}
	holds.Wait()
	close(stop)
	work.Wait()
	var rows, files int
	if err := s.db.QueryRow(ctx, `SELECT count(*) FROM blobs`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	_ = filepath.WalkDir(s.h.BlobsDir(), func(_ string, d fs.DirEntry, _ error) error {
		if d != nil && d.Type().IsRegular() {
			files++
		}
		return nil
	})
	if rows != 0 || files != 0 || s.hold.n != 0 || s.hold.listed != 0 || s.hold.new != nil || s.hold.kept != nil {
		t.Errorf("left behind: %d rows, %d files, %+v", rows, files, &s.hold)
	}
}
