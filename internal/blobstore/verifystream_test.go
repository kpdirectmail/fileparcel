package blobstore

import (
	"bytes"
	"errors"
	"io"
	"os"
	"testing"

	"fileparcel/internal/core"
)

// TestVerifyStream: a blob is checked from a stream of its stored form, with
// no file in the blob directory, and every kind of damage is noticed.
func TestVerifyStream(t *testing.T) {
	e := newStore(t)
	for _, size := range []int64{0, 1, segSize - 1, segSize, segSize + 1, core.PartSize + 17} {
		id := e.putStream(t, randData(size, 3)).ID
		raw := e.readFile(t, id)
		if err := os.Remove(e.blobFile(id)); err != nil {
			t.Fatal(err)
		}
		if err := e.VerifyStream(ctx, id, bytes.NewReader(raw)); err != nil {
			t.Fatalf("size %d: %v", size, err)
		}
		flip := func(i int) []byte {
			b := bytes.Clone(raw)
			b[i] ^= 1
			return b
		}
		for name, bad := range map[string][]byte{
			"header":    flip(9),
			"first":     flip(headerSize),
			"last":      flip(len(raw) - 1),
			"truncated": raw[:len(raw)-1],
			"no data":   raw[:headerSize],
			"empty":     nil,
			"extended":  append(bytes.Clone(raw), 0),
		} {
			if err := e.VerifyStream(ctx, id, bytes.NewReader(bad)); !errors.Is(err, core.ErrCorrupt) {
				t.Errorf("size %d, %s: %v, want ErrCorrupt", size, name, err)
			}
		}
		broken := errors.New("the drive is gone")
		if err := e.VerifyStream(ctx, id, io.MultiReader(bytes.NewReader(raw[:headerSize]), brokenReader{broken})); !errors.Is(err, broken) {
			t.Errorf("size %d: a read error became %v", size, err)
		}
		// Locked with a password: its size and header are checked, no more.
		e.exec(t, `UPDATE blobs SET wrapped_dek = x'' WHERE id = ?`, id)
		if err := e.VerifyStream(ctx, id, bytes.NewReader(raw)); !errors.Is(err, core.ErrNodeLocked) {
			t.Errorf("size %d, locked: %v, want ErrNodeLocked", size, err)
		}
		if err := e.VerifyStream(ctx, id, bytes.NewReader(raw[:len(raw)-1])); !errors.Is(err, core.ErrCorrupt) {
			t.Errorf("size %d, locked and truncated: %v, want ErrCorrupt", size, err)
		}
	}
}

type brokenReader struct{ err error }

func (r brokenReader) Read([]byte) (int, error) { return 0, r.err }
