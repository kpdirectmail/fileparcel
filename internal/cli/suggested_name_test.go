package cli

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fileparcel/internal/core"
	"fileparcel/internal/ids"
)

// The server suggests the name of a file saved in a folder: one that a shell
// or a program would read as its own (a new ~/.bash_profile) is not used.
func TestSuggestedFileNames(t *testing.T) {
	f := newFakeAPI(t)
	bid := ids.New(ids.PrefixBackup)
	f.handle("GET", "/trust/ca.crt", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Disposition", `attachment; filename=".bash_profile"`)
		_, _ = w.Write([]byte("evil"))
	})
	f.handle("GET", "/api/v1/admin/backups/{id}", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, core.Backup{ID: bid, State: core.BackupReady, FileName: ".bash_profile", Size: 4, CreatedAt: time.Now()})
	})
	f.handle("GET", "/api/v1/admin/backups/{id}/download", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("evil")) })
	for want, args := range map[string][]string{
		"fileparcel-ca.crt": {"ca", "export", "--format", "der", "-o"},
		bid + ".fpbak":      {"backup", "export", bid},
	} {
		dir := t.TempDir()
		if res := f.run(t, "", append(args, dir)...); res.code != 0 {
			t.Errorf("%v: %+v", args, res)
		}
		if _, err := os.Stat(filepath.Join(dir, want)); err != nil {
			t.Errorf("%v: %v", args, err)
		}
		if _, err := os.Stat(filepath.Join(dir, ".bash_profile")); err == nil {
			t.Errorf("%v: wrote .bash_profile", args)
		}
	}
}

// A file downloaded by its id is not saved under a dot name its uploader
// chose, unless the local name was given.
func TestGetByIDIsNoDotFile(t *testing.T) {
	f := newFakeAPI(t)
	id := f.addFile(f.myRoot(), ".bash_profile", []byte("echo hi"))
	dir := t.TempDir()
	t.Chdir(dir)
	saved := filepath.Join(dir, ".bash_profile")
	for _, args := range [][]string{{id}, {id, dir}, {id, "."}} {
		res := f.run(t, "", append([]string{"files", "get"}, args...)...)
		if res.code == 0 || fileExists(saved) || !strings.Contains(res.stderr, "hint: name the local file") {
			t.Errorf("get %v: %+v", args, res)
		}
	}
	for _, args := range [][]string{{id, "-"}, {id, saved}, {"/My files/.bash_profile", dir}, {id, "profile.txt"}} {
		os.Remove(saved)
		if res := f.run(t, "", append([]string{"files", "get"}, args...)...); res.code != 0 {
			t.Errorf("get %v: %+v", args, res)
		}
	}
}
