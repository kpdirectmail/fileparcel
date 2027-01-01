package cli

// Tests of shell completion (complete.go): static words, names and ids from
// the server over the admin socket, remote paths, the acting user, and the
// rules that completion never works offline, gives up quickly and never
// completes secrets.

import (
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"fileparcel/internal/config"
	"fileparcel/internal/core"
	"fileparcel/internal/home"
)

// completion runs "fileparcel __complete args…" and returns the candidate
// values (descriptions cut off) and the directive.
func completion(t *testing.T, args ...string) (values []string, dir cobra.ShellCompDirective) {
	t.Helper()
	res := runArgs(t, "", append([]string{"__complete"}, args...)...)
	if res.code != 0 {
		t.Fatalf("__complete %q: %+v", args, res)
	}
	lines := strings.Split(strings.TrimRight(res.stdout, "\n"), "\n")
	last := lines[len(lines)-1]
	if !strings.HasPrefix(last, ":") {
		t.Fatalf("__complete %q: no directive line in %q", args, res.stdout)
	}
	n, err := strconv.Atoi(last[1:])
	if err != nil {
		t.Fatalf("__complete %q: directive %q", args, last)
	}
	for _, l := range lines[:len(lines)-1] {
		v, _, _ := strings.Cut(l, "\t")
		values = append(values, v)
	}
	return values, cobra.ShellCompDirective(n)
}

func sameWords(got, want []string) bool {
	return slices.Equal(slices.Sorted(slices.Values(got)), slices.Sorted(slices.Values(want)))
}

func TestCompletionStaticWords(t *testing.T) {
	home := filepath.Join(t.TempDir(), "none") // no server: static words only
	for _, tc := range []struct {
		args []string
		want []string
	}{
		{[]string{"network", "funnel", "enable", "--mode", ""}, []string{"shares", "app"}},
		{[]string{"network", "funnel", "enable", "--port", ""}, []string{"443", "8443", "10000"}},
		{[]string{"files", "put", "a", "b", "--zip-encryption", ""}, []string{"aes256", "zipcrypto"}},
		{[]string{"access", "grant", "/Team/Design", "--level", ""}, []string{"view", "edit", "manage"}},
		{[]string{"role", "create", "x", "--base", ""}, []string{"member", "guest"}},
		{[]string{"files", "mv", "a", "b", "--conflict", "re"}, []string{"rename", "replace"}},
		{[]string{"audit", "list", "--outcome", ""}, []string{"success", "failure", "denied"}},
		{[]string{"ca", "export", "--format", ""}, []string{"pem", "der", "mobileconfig"}},
		{[]string{"audit", "export", "--format", ""}, []string{"csv", "jsonl"}},
		{[]string{"audit", "export", "--outcome", "f"}, []string{"failure"}},
		{[]string{"keys", "rotate", "--kek", "--purpose", ""}, []string{"blob", "field"}},
		{[]string{"config", "list", "--section", "sh"}, []string{"sharing"}},
		{[]string{"install", "--service", ""}, []string{"user", "system", "none"}},
		{[]string{"user", "set-quota", "alice", ""}, []string{"unlimited", "default"}},
		{[]string{"network", "vpn", "role", "wg0", "e"}, []string{"egress"}},
		{[]string{"token", "create", "t", "--scopes", "files:read,s"}, []string{"files:read,shares"}},
		// Built-in roles are known without a server; custom ones are not.
		{[]string{"user", "create", "bob", "--role", ""}, []string{"owner", "admin", "member", "guest"}},
		{[]string{"access", "grant", "/Team/Design", "--role", ""}, nil},
		// Permissions and setting keys fall back to this program's catalogs.
		{[]string{"role", "create", "x", "--add", "users.v"}, []string{"users.view"}},
		{[]string{"role", "edit", "x", "--set", "users.view,users.v"}, nil},
		{[]string{"config", "get", "auth.require_2"}, []string{"auth.require_2fa"}},
		{[]string{"config", "set", "auth.require_2fa", ""}, []string{"off", "admins", "all"}},
		// Names from the server: nothing without one.
		{[]string{"user", "show", ""}, nil},
		{[]string{"files", "ls", "/My files/"}, nil},
	} {
		got, dir := completion(t, append([]string{"--home", home}, tc.args...)...)
		if !sameWords(got, tc.want) {
			t.Errorf("%q: got %q, want %q", tc.args, got, tc.want)
		}
		if dir&cobra.ShellCompDirectiveNoFileComp == 0 {
			t.Errorf("%q: directive %d offers local files", tc.args, dir)
		}
	}
	// Local files where the argument is a local file; nothing for commands
	// without arguments.
	for _, args := range [][]string{{"upgrade", ""}, {"backup", "import", ""}, {"files", "put", ""}, {"files", "get", "/My files/a", ""},
		{"backup", "restore", "./"}} {
		if got, dir := completion(t, append([]string{"--home", home}, args...)...); len(got) != 0 || dir != cobra.ShellCompDirectiveDefault {
			t.Errorf("%q: %q %d, want local files", args, got, dir)
		}
	}
	if got, dir := completion(t, "--home", home, "status", ""); len(got) != 0 || dir != cobra.ShellCompDirectiveNoFileComp {
		t.Errorf("status: %q %d", got, dir)
	}
}

// completionServer is a fake server on the admin socket with users (admin,
// Alice, bob), groups, the roles of addRoleRoutes, settings, network, links,
// tokens, invitations, backups, jobs, client certificates and a grant.
func completionServer(t *testing.T) (*fakeAPI, string, *fakeGrants) {
	t.Helper()
	f := newFakeAPI(t)
	grants := addGrantRoutes(f, nil)
	addRoleRoutes(f)
	addIngressRoutes(f)
	now := time.Now().UTC()
	f.handle("GET", "/api/v1/admin/settings", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, []core.SettingView{
			{Key: "auth.require_2fa", Type: "enum", Enum: []string{"off", "admins", "all"}, Label: "Require 2FA"},
			{Key: "ui.login_message", Type: "string"},
			{Key: "smtp.password", Type: "secret", Secret: true},
			{Key: "search.enabled", Type: "bool"},
		})
	})
	f.handle("GET", "/api/v1/shares", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, core.Page[core.Share]{Items: []core.Share{
			{ID: "shr_01j9zq3x4k6m8p0r2t4v6x8z0b", Kind: r.URL.Query().Get("kind"), NodeName: "a.pdf", Status: core.ShareActive},
		}})
	})
	f.handle("GET", "/api/v1/me/tokens", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, core.Page[core.APIToken]{Items: []core.APIToken{
			{ID: "tok_01j9zq3x4k6m8p0r2t4v6x8z0b", Name: "laptop"},
			{ID: "tok_01j9zq3x4k6m8p0r2t4v6x8z0c", Name: "old", RevokedAt: &now},
		}})
	})
	f.handle("GET", "/api/v1/admin/invites", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, core.Page[core.Invite]{Items: []core.Invite{
			{ID: "inv_01j9zq3x4k6m8p0r2t4v6x8z0b", Email: "carol@example.com", Status: core.InviteActive},
			{ID: "inv_01j9zq3x4k6m8p0r2t4v6x8z0c", Status: "used"},
		}})
	})
	f.handle("GET", "/api/v1/admin/backups", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, core.Page[core.Backup]{Items: []core.Backup{{ID: "bak_01j9zq3x4k6m8p0r2t4v6x8z0b", Scope: core.BackupFull, CreatedAt: now}}})
	})
	f.handle("GET", "/api/v1/admin/jobs", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, core.Page[core.Job]{Items: []core.Job{
			{ID: "job_01j9zq3x4k6m8p0r2t4v6x8z0b", Kind: core.JobBackupCreate, State: core.JobRunning},
			{ID: "job_01j9zq3x4k6m8p0r2t4v6x8z0c", Kind: core.JobBackupVerify, State: core.JobSucceeded},
		}})
	})
	f.handle("GET", "/api/v1/admin/client-certs", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, core.Page[core.ClientCert]{Items: []core.ClientCert{{ID: "ccr_01j9zq3x4k6m8p0r2t4v6x8z0b", Username: "bob", Name: "phone"}}})
	})
	f.addFolder(f.myRoot(), "Docs")
	f.addFile(f.myRoot(), "a.txt", []byte("a"))
	f.addFolder(f.teamRoot(), "Briefs")
	return f, f.socketHome(t), grants
}

func TestCompletionFromServer(t *testing.T) {
	f, dir, grants := completionServer(t)
	gr := grants.add(f.teamRoot(), core.Grant{SubjectType: core.SubjectGroup, SubjectName: "Marketing", Role: core.GrantViewer})
	for _, tc := range []struct {
		args []string
		want []string
	}{
		{[]string{"user", "show", ""}, []string{"admin", "Alice", "bob"}},
		{[]string{"user", "show", "b"}, []string{"bob"}},
		{[]string{"--as", ""}, []string{"admin", "Alice", "bob"}},
		{[]string{"user", "delete", "bob", "--transfer-to", "A"}, []string{"Alice"}},
		{[]string{"group", "add-member", ""}, []string{"Design", "Marketing"}},
		{[]string{"group", "add-member", "Design", "alice", "b"}, []string{"bob"}},
		{[]string{"user", "set-role", "bob", ""}, []string{"owner", "admin", "member", "guest", "Helpdesk"}},
		{[]string{"access", "grant", "/Team/Design", "--role", ""}, []string{"Helpdesk"}},
		{[]string{"role", "delete", "Helpdesk", "--reassign-to", "m"}, []string{"member"}},
		{[]string{"role", "edit", "Helpdesk", "--remove", "users.v"}, []string{"users.view"}},
		{[]string{"config", "get", ""}, []string{"auth.require_2fa", "ui.login_message", "smtp.password", "search.enabled"}},
		{[]string{"config", "set", "auth.require_2fa", ""}, []string{"off", "admins", "all"}},
		{[]string{"config", "set", "search.enabled", ""}, []string{"true", "false"}},
		{[]string{"config", "set", "smtp.password", ""}, nil}, // never a secret
		{[]string{"network", "vpn", "allow", "y"}, []string{"yggdrasil"}},
		{[]string{"network", "vpn", "role", ""}, []string{"eth0", "wg0-mullvad"}},
		{[]string{"share", "show", ""}, []string{"shr_01j9zq3x4k6m8p0r2t4v6x8z0b"}},
		{[]string{"request", "close", ""}, []string{"shr_01j9zq3x4k6m8p0r2t4v6x8z0b"}},
		{[]string{"token", "revoke", ""}, []string{"tok_01j9zq3x4k6m8p0r2t4v6x8z0b"}},
		{[]string{"invite", "revoke", ""}, []string{"inv_01j9zq3x4k6m8p0r2t4v6x8z0b"}},
		{[]string{"backup", "verify", ""}, []string{"bak_01j9zq3x4k6m8p0r2t4v6x8z0b"}},
		{[]string{"jobs", "show", ""}, []string{"job_01j9zq3x4k6m8p0r2t4v6x8z0b", "job_01j9zq3x4k6m8p0r2t4v6x8z0c"}},
		{[]string{"jobs", "cancel", ""}, []string{"job_01j9zq3x4k6m8p0r2t4v6x8z0b"}},
		{[]string{"client-cert", "revoke", ""}, []string{"ccr_01j9zq3x4k6m8p0r2t4v6x8z0b"}},
		{[]string{"access", "revoke", "/Team/Design", ""}, []string{gr.ID}},
		{[]string{"files", "ls", ""}, []string{"/My files/", "/Team/"}},
		{[]string{"files", "ls", "/"}, []string{"/My files/", "/Team/"}},
		{[]string{"files", "ls", "/Team/"}, []string{"/Team/Design/"}},
		{[]string{"files", "ls", "/My files/"}, []string{"/My files/Docs/", "/My files/a.txt"}},
		{[]string{"files", "rm", "/My files/a.txt", "/My files/D"}, []string{"/My files/Docs/"}},
		{[]string{"files", "ls", "D"}, []string{"Docs/"}},
		{[]string{"request", "create", "/My files/"}, []string{"/My files/Docs/"}}, // folders only
		{[]string{"files", "put", "./x", "/Team/Design/"}, []string{"/Team/Design/Briefs/"}},
		{[]string{"access", "list", "/Team/Design/"}, []string{"/Team/Design/Briefs/"}},
	} {
		got, _ := completion(t, append([]string{"--home", dir}, tc.args...)...)
		if !sameWords(got, tc.want) {
			t.Errorf("%q: got %q, want %q", tc.args, got, tc.want)
		}
	}

	// A folder among the candidates keeps the shell from adding a space.
	if _, d := completion(t, "--home", dir, "files", "ls", "/My files/D"); d&cobra.ShellCompDirectiveNoSpace == 0 {
		t.Errorf("folder: directive %d lacks NoSpace", d)
	}
	if _, d := completion(t, "--home", dir, "files", "ls", "/My files/a"); d&cobra.ShellCompDirectiveNoSpace != 0 {
		t.Errorf("file: directive %d has NoSpace", d)
	}
	// File commands act as the first owner over the socket, like the
	// commands themselves; --as wins; access commands keep the socket's
	// rights.
	completion(t, "--home", dir, "files", "ls", "/My files/")
	if as, _ := f.as("GET /api/v1/spaces"); as != "admin" {
		t.Errorf("files completion acts as %q, want the first owner", as)
	}
	completion(t, "--home", dir, "--as", "bob", "share", "show", "")
	if as, _ := f.as("GET /api/v1/shares"); as != "bob" {
		t.Errorf("share completion with --as bob acts as %q", as)
	}
	completion(t, "--home", dir, "access", "list", "/Team/")
	if as, _ := f.as("GET /api/v1/spaces"); as != "" {
		t.Errorf("access completion acts as %q, want the socket's rights", as)
	}
	completion(t, "--home", dir, "access", "check", "bob", "/My files/")
	if as, _ := f.as("GET /api/v1/spaces"); as != "bob" {
		t.Errorf("access check completion acts as %q, want the checked user", as)
	}
	// A backup file works too: nothing matching → local files.
	if got, d := completion(t, "--home", dir, "backup", "restore", "./"); len(got) != 0 || d != cobra.ShellCompDirectiveDefault {
		t.Errorf("backup restore ./: %q %d", got, d)
	}
}

func TestCompletionRemote(t *testing.T) {
	f := newFakeAPI(t)
	addUserRoutes(f)
	got, _ := completion(t, "--server", f.srv.URL, "--token", fakeToken, "user", "show", "")
	if !sameWords(got, []string{"admin", "Alice"}) {
		t.Errorf("remote: %q", got)
	}
	// --token-file is read for completions too (the root hook that reads it
	// for commands does not run).
	tf := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tf, []byte(fakeToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, _ := completion(t, "--server", f.srv.URL, "--token-file", tf, "user", "show", "A"); !sameWords(got, []string{"Alice"}) {
		t.Errorf("remote with --token-file: %q", got)
	}
}

// Completion never works offline: a stopped server gives nothing, and the
// home is not opened (no lock, no database, no passphrase prompt).
func TestCompletionNeverOffline(t *testing.T) {
	dir := t.TempDir()
	h, err := home.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.EnsureLayout(); err != nil {
		t.Fatal(err)
	}
	if err := config.Default(config.NewInstallID()).SaveTo(h.Config()); err != nil {
		t.Fatal(err)
	}
	before := listTree(t, dir)
	for _, args := range [][]string{{"user", "show", ""}, {"files", "ls", "/My files/"}, {"share", "show", ""}} {
		if got, _ := completion(t, append([]string{"--home", dir}, args...)...); len(got) != 0 {
			t.Errorf("%q with the server stopped: %q", args, got)
		}
	}
	if after := listTree(t, dir); !slices.Equal(before, after) {
		t.Errorf("completion changed the home:\nbefore %q\nafter  %q", before, after)
	}
	// --offline turns server completion off even while a server runs.
	f := newFakeAPI(t)
	addUserRoutes(f)
	sock := f.socketHome(t)
	if got, _ := completion(t, "--home", sock, "--offline", "user", "show", ""); len(got) != 0 ||
		f.requested("GET /api/v1/admin/users") != 0 {
		t.Errorf("--offline: %q (%d requests)", got, f.requested("GET /api/v1/admin/users"))
	}
}

func listTree(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		out = append(out, strings.TrimPrefix(p, dir))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// A server that does not answer in time gives no candidates, quickly.
func TestCompletionTimeout(t *testing.T) {
	f := newFakeAPI(t)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	f.handle("GET", "/api/v1/admin/users", func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})
	dir := f.socketHome(t)
	start := time.Now()
	got, _ := completion(t, "--home", dir, "user", "show", "")
	if len(got) != 0 {
		t.Errorf("slow server: %q", got)
	}
	if d := time.Since(start); d > completionTimeout+2*time.Second {
		t.Errorf("completion took %s", d)
	}
}

// No flag that carries a secret has a completion function, and every
// secret-prompt flag is a switch (secrets are never offered or read from
// the server).
func TestCompletionNeverSecrets(t *testing.T) {
	root := NewRootCmd()
	walkCommands(root, func(c *cobra.Command) {
		visit := func(f *pflag.Flag) {
			name := f.Name
			if !strings.Contains(name, "password") && !strings.Contains(name, "passphrase") && !strings.Contains(name, "secret") &&
				!strings.Contains(name, "credentials") && !strings.Contains(name, "identity") && name != "token" {
				return
			}
			if _, ok := c.GetFlagCompletionFunc(name); ok {
				t.Errorf("%s --%s has a completion function", c.CommandPath(), name)
			}
		}
		c.Flags().VisitAll(visit)
		c.PersistentFlags().VisitAll(visit)
	})
}

// Every placeholder of a Use line either has a source, asks for local
// files, or is a word the user makes up; a new placeholder must be added
// to argSource (or here, when nothing can complete it).
func TestCompletionPlaceholdersKnown(t *testing.T) {
	free := []string{"<name>", "<new-name>", "<title>", "[text]", "<query>", "<label>", "<cidr|ip>", "<name|ip>", "<path|id|name>", "<kind>",
		"<bash|zsh|fish|powershell>", "<private|allowlist|any>", "<auto|avahi|dnssd|builtin|off>"}
	root := NewRootCmd()
	walkCommands(root, func(c *cobra.Command) {
		if c.Hidden {
			return
		}
		for _, ph := range placeholders(c) {
			src, local := argSource(c, ph, "")
			if src == nil && !local && !slices.Contains(free, strings.TrimSuffix(ph, "...")) {
				t.Errorf("%s: placeholder %s completes nothing", c.CommandPath(), ph)
			}
		}
	})
	if got := placeholders(findCommand(root, "keys rotate")); len(got) != 0 {
		t.Errorf("keys rotate: flag groups taken for placeholders: %q", got)
	}
	if got := placeholders(findCommand(root, "group add-member")); !slices.Equal(got, []string{"<group>", "<user>..."}) {
		t.Errorf("group add-member: %q", got)
	}
}

// bashSession loads a completion script into bash without a terminal: line
// does what readline does with the candidates (it inserts what they have in
// common as it is) for "fileparcel files get <word><Tab>" and prints the new
// line; with ignorecase set, like completion-ignore-case in ~/.inputrc. The
// shell function fileparcel answers "__complete" with the file
// answer and notes the last argument it got in the file asked.
const bashSession = `
_get_comp_words_by_ref() { words=("${COMP_WORDS[@]}"); cword=$COMP_CWORD; cur=${COMP_WORDS[COMP_CWORD]}; }
fileparcel() { if [[ $1 == __complete ]]; then printf '%s\n' "${!#}" >> "$dir/asked"; cat "$dir/answer"; fi; }
compopt() { :; }
source "$dir/script"
word=$1
for tab in 1 2; do
    COMP_WORDS=(fileparcel files get "$word") COMP_CWORD=3 COMP_TYPE=9 COMPREPLY=()
    __start_fileparcel
    ((${#COMPREPLY[*]})) || break
    word=${COMPREPLY[0]}
    if [[ -n $ignorecase ]]; then shopt -s nocasematch; fi
    for c in "${COMPREPLY[@]}"; do
        while [[ $c != "$word"* ]]; do word=${word%?}; done
    done
    shopt -u nocasematch
done
printf '%s' "$word"
`

// A file name must never become part of the command line unquoted: the
// shell would run what it contains at the next Tab or at Enter.
func TestCompletionBashQuotesFileNames(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash")
	}
	f := newFakeAPI(t)
	addUserRoutes(f)
	for _, n := range []string{"$(touch pwned)1.txt", "$(touch pwned)2.txt"} {
		f.addFile(f.teamRoot(), n, []byte("a"))
	}
	f.addFolder(f.myRoot(), "Report (1)")
	f.addFolder(f.myRoot(), "Report (2)")
	home := f.socketHome(t)
	saved := runArgs(t, "", "completion", "bash").stdout
	var old strings.Builder // a script saved by an earlier version
	root := &cobra.Command{Use: "fileparcel"}
	if err := root.GenBashCompletionV2(&old, true); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, script, env string
		folder, typed     string
		line, asked       string
	}{
		{"command substitution", saved, completionQuoted, "/Team/Design/", "/Team/Design/",
			`/Team/Design/\$\(touch\ pwned\)`, "/Team/Design/$(touch pwned)"},
		{"spaces", saved, completionQuoted, "/My files/", `/My\ files/`, `/My\ files/Report\ \(`, "/My files/Report ("},
		{"a script of an earlier version", old.String(), "", "/Team/Design/", "/Team/Design/",
			`/Team/Design/\$\(touch\ pwned\)`, "/Team/Design/$(touch pwned)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(completionQuotedEnv, tc.env)
			dir := t.TempDir()
			answer := runArgs(t, "", "__complete", "--home", home, "files", "get", tc.folder).stdout
			for n, s := range map[string]string{"script": tc.script, "answer": answer} {
				if err := os.WriteFile(filepath.Join(dir, n), []byte(s), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.Command(bash, "--norc", "--noprofile", "-c", bashSession, "bash", tc.typed)
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), "dir="+dir, "LC_ALL=C.UTF-8")
			out, err := cmd.Output()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(filepath.Join(dir, "pwned")); err == nil {
				t.Error("completing a path ran a command taken from a file name")
			}
			if string(out) != tc.line {
				t.Errorf("the line became %q, want %q", out, tc.line)
			}
			asked, _ := os.ReadFile(filepath.Join(dir, "asked"))
			if want := tc.folder + "\n" + tc.asked + "\n"; string(asked) != want {
				t.Errorf("asked for %q, want %q", asked, want)
			}
		})
	}
}

// With "set completion-ignore-case on" in ~/.inputrc readline finds the common
// part without regard to case (and, with completion-map-case, to "-" or "_"):
// what a script of an earlier version gets must not have shell syntax in
// common that way either.
func TestCompletionOldBashScriptIgnoringCase(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash")
	}
	f := newFakeAPI(t)
	addUserRoutes(f)
	for _, n := range []string{"A$(touch pwned)1.txt", "a$(touch pwned)2.txt"} {
		f.addFile(f.teamRoot(), n, []byte("a"))
	}
	home := f.socketHome(t)
	var old strings.Builder
	root := &cobra.Command{Use: "fileparcel"}
	if err := root.GenBashCompletionV2(&old, true); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	answer := runArgs(t, "", "__complete", "--home", home, "files", "get", "/Team/Design/").stdout
	for n, s := range map[string]string{"script": old.String(), "answer": answer} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command(bash, "--norc", "--noprofile", "-c", bashSession, "bash", "/Team/Design/")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "dir="+dir, "ignorecase=1", "LC_ALL=C.UTF-8")
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "pwned")); err == nil {
		t.Error("completing a path ran a command taken from a file name")
	}
	if string(out) != "/Team/Design/" {
		t.Errorf("the line became %q", out)
	}
	for _, n := range []string{"A$(touch pwned)1.txt", "a$(touch pwned)2.txt"} {
		if !strings.Contains(answer, "_activeHelp_ /Team/Design/"+n+"\n") {
			t.Errorf("%s is not listed:\n%s", n, answer)
		}
	}
}

// The fish script evaluates the arguments before the one that is completed:
// a file name that was completed before must not run there. Before fish 4.0
// commandline has no --tokens-raw.
func TestCompletionFishQuotesArguments(t *testing.T) {
	script := runArgs(t, "", "completion", "fish").stdout
	if !strings.Contains(script, "commandline --tokens-raw -pc") {
		t.Error("the script evaluates arguments without their quoting")
	}
	fish, err := exec.LookPath("fish")
	if err != nil {
		t.Skip("no fish")
	}
	for name, old := range map[string]string{"fish 4": "", "fish 3": `function commandline
    contains -- --tokens-raw $argv; and return 2
    builtin commandline $argv
end`} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			for n, s := range map[string]string{"script": script, "session": `
function fileparcel; printf '%s\n' $argv >> asked; echo ':4'; end
source script
` + old + `
complete -C 'fileparcel files mv /Team/\$\(touch\ pwned\)1.txt \'/My files/(touch pwned)\' --home ~/fp /Team/'
`} {
				if err := os.WriteFile(filepath.Join(dir, n), []byte(s), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.Command(fish, "--no-config", "session")
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), "HOME="+dir)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%v %s", err, out)
			}
			if _, err := os.Stat(filepath.Join(dir, "pwned")); err == nil {
				t.Error("completing a path ran a command taken from a file name")
			}
			asked, _ := os.ReadFile(filepath.Join(dir, "asked"))
			want := "__complete\nfiles\nmv\n/Team/$(touch pwned)1.txt\n/My files/(touch pwned)\n--home\n" + dir + "/fp\n/Team/\n"
			if string(asked) != want {
				t.Errorf("asked for %q, want %q", asked, want)
			}
		})
	}
}

// Without word from the script that it quotes, candidates with shell syntax
// in common are listed as help.
func TestCompletionShellSyntaxInCommon(t *testing.T) {
	f := newFakeAPI(t)
	addUserRoutes(f)
	for _, n := range []string{"R&D 1", "R&D 2", "S&P"} {
		f.addFolder(f.teamRoot(), n)
	}
	home := f.socketHome(t)
	words := func(word string) []string {
		t.Helper()
		got, _ := completion(t, "--home", home, "files", "ls", word)
		return got
	}
	all := []string{"/Team/Design/R&D 1/", "/Team/Design/R&D 2/"}
	t.Setenv(completionQuotedEnv, "")
	if got, want := words("/Team/Design/R"), []string{"/Team/Design/R&D", "_activeHelp_ " + all[0], "_activeHelp_ " + all[1]}; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	if got := words("/Team/Design/"); !sameWords(got, append([]string{"/Team/Design/S&P/"}, all...)) {
		t.Errorf("nothing dangerous in common: %q", got)
	}
	if got := words("/Team/Design/S"); !slices.Equal(got, []string{"/Team/Design/S&P/"}) {
		t.Errorf("one candidate: %q", got)
	}
	t.Setenv("FILEPARCEL_ACTIVE_HELP", "0") // fish and PowerShell
	if got := words("/Team/Design/R"); !sameWords(got, all) {
		t.Errorf("fish: %q", got)
	}
}
