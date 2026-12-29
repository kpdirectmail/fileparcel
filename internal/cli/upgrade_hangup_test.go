//go:build unix

package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestMain lets the tests run the command line in a process of its own.
func TestMain(m *testing.M) {
	if os.Getenv("FP_TEST_CLI") != "" {
		os.Exit(Execute())
	}
	os.Exit(m.Run())
}

// fakeSystemctl logs its calls. $MODE makes it send a signal to the program
// that runs it, while the service is stopped or starts.
const fakeSystemctl = `#!/bin/sh
PATH=/usr/bin:/bin
case "$*" in *" show "*) ;; *) echo "$*" >> "$FAKE/calls" ;; esac
case "$*" in
"--user show fileparcel.service "*) printf 'LoadState=loaded\nActiveState=%s\n' "$STATE" ;;
"--user link "*) mkdir -p "$HOME/.config/systemd/user" && ln -sf "$3" "$HOME/.config/systemd/user/" ;;
"--user stop "*) if [ "$MODE" = hangup ]; then kill -HUP $PPID; sleep 0.2; fi ;;
"--user restart "*) if [ "$MODE" = pipe ]; then
    touch "$FAKE/restarting"
    while [ ! -e "$FAKE/closed" ]; do sleep 0.02; done
    exit 1
  fi ;;
esac
`

// An upgrade that loses its terminal or the reader of its messages while the
// service is stopped starts the service again instead of leaving it off.
func TestUpgradeSurvivesLostTerminal(t *testing.T) {
	if runtime.GOOS != "linux" || os.Geteuid() == 0 {
		t.Skip("uses a systemd user service")
	}
	for _, mode := range []string{"hangup", "pipe"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			bin, home := filepath.Join(dir, "bin"), filepath.Join(dir, "fp")
			for _, d := range []string{bin, filepath.Join(dir, "user")} {
				if err := os.Mkdir(d, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			newBin := filepath.Join(dir, "new")
			for p, s := range map[string]string{filepath.Join(bin, "systemctl"): fakeSystemctl, filepath.Join(bin, "loginctl"): "#!/bin/sh\n",
				newBin: "#!/bin/sh\necho '{\"version\":\"v999\",\"commit\":\"abc\"}'\n"} {
				if err := os.WriteFile(p, []byte(s), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			command := func(mode, state string, args ...string) *exec.Cmd {
				cmd := exec.Command(os.Args[0], args...)
				cmd.Env = []string{"FP_TEST_CLI=1", "FAKE=" + dir, "MODE=" + mode, "STATE=" + state, "HOME=" + filepath.Join(dir, "user"),
					"PATH=" + bin, "XDG_RUNTIME_DIR=" + filepath.Join(dir, "run")}
				return cmd
			}
			if out, err := command("", "inactive", "install", "-y", "--dir", home, "--no-start", "--no-boot", "--no-symlink",
				"--port", "28443", "--http-port", "0").CombinedOutput(); err != nil {
				t.Fatalf("install: %v\n%s", err, out)
			}
			if err := os.Remove(filepath.Join(dir, "calls")); err != nil {
				t.Fatal(err)
			}

			cmd := command(mode, "active", "upgrade", "-y", "--home", home, "--force", "--skip-backup", newBin)
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			cmd.Stderr = w
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			_ = w.Close()
			ended := make(chan error, 1)
			go func() { ended <- cmd.Wait() }()
			defer func() { _ = cmd.Process.Kill() }()
			wait := func(what string, ok func() bool) {
				t.Helper()
				deadline := time.Now().Add(20 * time.Second)
				for !ok() {
					select {
					case err := <-ended:
						ended <- err
						if !ok() {
							t.Fatalf("the upgrade ended (%v) before %s", err, what)
						}
						return
					case <-time.After(20 * time.Millisecond):
					}
					if time.Now().After(deadline) {
						t.Fatalf("timeout: %s", what)
					}
				}
			}
			if mode == "pipe" {
				wait("the start of the new version", func() bool { _, err := os.Stat(filepath.Join(dir, "restarting")); return err == nil })
				_ = r.Close()
				if err := os.WriteFile(filepath.Join(dir, "closed"), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			wait("the service was started again", func() bool {
				calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
				return strings.HasSuffix(string(calls), "--user stop fileparcel.service\n--user start fileparcel.service\n")
			})
			if b, _ := os.ReadFile(filepath.Join(home, "bin", "fileparcel")); len(b) < 1000 {
				t.Errorf("the previous program is not back: %q", b)
			}
		})
	}
}
