package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"

	"fileparcel/internal/home"
)

// On a system install root runs admin commands on a HOME whose directories
// belong to the service account: a symlink planted there must not make root
// write to, create or change the mode of a file outside HOME. The commands
// run as root of a user namespace of their own.
func TestRootFollowsNoPlantedLinks(t *testing.T) {
	asRoot := func(t *testing.T, args ...string) (string, error) {
		t.Helper()
		cmd := exec.Command(os.Args[0], args...)
		cmd.Env = []string{"FP_TEST_CLI=1", "HOME=" + t.TempDir(), "PATH=" + t.TempDir()}
		cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWUSER,
			UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
			GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}}}
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	if out, err := asRoot(t, "version"); err != nil {
		t.Skipf("no user namespaces: %v %s", err, out)
	}
	offline := []string{"--offline", "config", "get", "server.name"}
	for _, tc := range []struct {
		name string
		link func(h *home.Home) string
		mode os.FileMode // of the link's target; a directory when it has x bits; 0: it does not exist
		args []string
		ok   bool // the command still works
	}{
		{"log file", func(h *home.Home) string { return filepath.Join(h.LogsDir(), "fileparcel.log") }, 0o600, offline, false},
		{"lock file", (*home.Home).LockFile, 0, offline, false},
		{"key file", (*home.Home).KeysFile, 0o644, offline, false},
		{"directory", (*home.Home).LogsDir, 0o755, offline, true},
		{"doctor file", func(h *home.Home) string { return h.DB() + "-shm" }, 0o644, []string{"doctor", "--fix"}, false},
		{"doctor directory", (*home.Home).BackupsDir, 0o755, []string{"doctor", "--fix"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := lcBareHome(t)
			b, err := os.ReadFile(h.Config()) // a warning, for the log
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(h.Config(), append(b, "\n[unknown]\nkey = 1\n"...), 0o640); err != nil {
				t.Fatal(err)
			}
			victim, link := filepath.Join(t.TempDir(), "victim"), tc.link(h)
			switch {
			case tc.mode&0o100 != 0:
				err = os.Mkdir(victim, tc.mode)
			case tc.mode != 0:
				err = os.WriteFile(victim, []byte("precious"), tc.mode)
			}
			if err != nil {
				t.Fatal(err)
			}
			_ = os.Remove(link)
			if err := os.Symlink(victim, link); err != nil {
				t.Fatal(err)
			}
			out, err := asRoot(t, append([]string{"--home", h.Dir()}, tc.args...)...)
			if tc.ok && err != nil {
				t.Errorf("%v: %v\n%s", tc.args, err, out)
			}
			fi, err := os.Stat(victim)
			switch {
			case tc.mode == 0:
				if err == nil {
					t.Errorf("root created a file outside HOME\n%s", out)
				}
			case err != nil:
				t.Fatal(err)
			case fi.Mode().Perm() != tc.mode:
				t.Errorf("root changed the mode of a file outside HOME to %v\n%s", fi.Mode(), out)
			case !fi.IsDir():
				if b, _ := os.ReadFile(victim); string(b) != "precious" {
					t.Errorf("root wrote to a file outside HOME: %q\n%s", b, out)
				}
			}
		})
	}
}
