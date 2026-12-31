package opsapi

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"fileparcel/internal/app"
)

// With data/blobs on a disk that is not mounted, the doctor found nothing wrong
// while every download failed.
func TestDoctorStoredFiles(t *testing.T) {
	te := newTestEnv(t, app.ModeNetwork)
	if c := te.doctor("").find("files"); c != nil {
		t.Fatalf("without stored files: %+v", c)
	}
	ctx := context.Background()
	if _, err := te.d.DB.Exec(ctx, `INSERT INTO keyring (id, purpose, state, wrapped, mk_id, created_at) VALUES ('kek_1', 'blob', 'active', x'00', 'mk', 0)`); err != nil {
		t.Fatal(err)
	}
	var paths []string
	for i := range 3 {
		id := fmt.Sprintf("%032x", 0xabcd+i)
		if _, err := te.d.DB.Exec(ctx, `INSERT INTO blobs (id, state, size, cipher, kek_id, wrapped_dek, created_at) VALUES (?, 'ready', 1, 1, 'kek_1', x'00', ?)`, id, i); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(te.h.BlobsDir(), id[0:2], id[2:4], id)
		paths = append(paths, p)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct{ remove, status, msg string }{
		{"", CheckOK, "on the disk"},
		{paths[0], CheckFail, "1 of the 3 newest"},
		{te.h.BlobsDir(), CheckFail, "None of the newest"},
	} {
		if tc.remove != "" {
			if err := os.RemoveAll(tc.remove); err != nil {
				t.Fatal(err)
			}
		}
		if c := te.doctor("").find("files"); c == nil || c.Status != tc.status || !strings.Contains(c.Message, tc.msg) {
			t.Fatalf("after removing %q: %+v", tc.remove, c)
		}
	}
}
