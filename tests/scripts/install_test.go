package scripts_test

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// sha256sum and shasum mark the line of a file whose name has a backslash
// or a newline with a leading backslash: install.sh took that for part of the
// checksum and called a good download corrupt.
func TestInstallShVerifiesInOddFolder(t *testing.T) {
	needSh(t)
	script, err := os.ReadFile(filepath.Join(repoRoot(t), "install.sh"))
	must(t, err)
	for _, name := range []string{"plain", `back\slash`, "new\nline", "-dash 'quote'"} {
		dir := filepath.Join(t.TempDir(), name)
		rel := "bin/fileparcel-" + runtime.GOOS + "-" + runtime.GOARCH
		bin := "#!/bin/sh\necho \"ran $1\"\n"
		sum := sha256.Sum256([]byte(bin))
		write(t, filepath.Join(dir, "install.sh"), string(script), 0o755)
		write(t, filepath.Join(dir, rel), bin, 0o755)
		write(t, filepath.Join(dir, "SHA256SUMS"), hex.EncodeToString(sum[:])+"  "+rel+"\n", 0o644)
		env := []string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir()}
		out, errOut, code := run(t, dir, env, filepath.Join(dir, "install.sh"), "--dry-run", "-y")
		if code != 0 || !strings.Contains(out, "ran install") {
			t.Errorf("%q: exit %d\n%s%s", name, code, out, errOut)
		}
	}
}
