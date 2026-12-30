package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"fileparcel/internal/home"
	"fileparcel/internal/svc"
)

// "service install" registers a home reached through a symlinked folder by the
// path in its record, and must keep that path there: with the physical path
// recorded, the next "service stop", upgrade or uninstall took the home's own
// service for another installation's.
func TestServiceInstallKeepsRegisteredPath(t *testing.T) {
	if fi, err := os.Stat("/run/systemd/system"); err != nil || !fi.IsDir() || os.Geteuid() == 0 {
		t.Skip("needs a systemd host and a normal user")
	}
	root := t.TempDir()
	bin, unitDir := filepath.Join(root, "fakebin"), filepath.Join(root, "user", ".config", "systemd", "user")
	log := filepath.Join(root, "calls")
	for _, d := range []string{bin, unitDir, filepath.Join(root, "disk", "fp")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// PATH has nothing but this systemctl, so the real one is never run.
	fake := "#!/bin/sh\necho \"$*\" >>'" + log + "'\ncase $2 in\nlink) /bin/ln -sf \"$3\" '" + unitDir + "/" + svc.UnitName + "' ;;\nesac\n"
	if err := os.WriteFile(filepath.Join(bin, "systemctl"), []byte(fake), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	t.Setenv("HOME", filepath.Join(root, "user"))
	t.Setenv(home.EnvVar, "")
	if err := os.Symlink("disk", filepath.Join(root, "apps")); err != nil {
		t.Fatal(err)
	}
	logical, physical := filepath.Join(root, "apps", "fp"), filepath.Join(root, "disk", "fp")
	h, err := home.New(physical) // what home.Resolve finds through the command link
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.Config(), []byte("install_id = \"x\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := svc.WriteInstalled(h, &svc.Installed{Kind: svc.KindSystemdUser, Home: logical, Version: "v7"}); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"service", "install", "--no-boot"}, {"service", "stop"}} {
		if r := lcRun(t, "", append(args, "--home", physical)...); r.code != 0 {
			t.Errorf("%v: exit %d\n%s", args, r.code, r.err)
		}
	}
	if b, _ := os.ReadFile(log); !strings.Contains(string(b), "--user stop "+svc.UnitName) {
		t.Errorf("the service was not stopped:\n%s", b)
	}
}
