package files

import (
	"context"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"fileparcel/internal/core"
	"fileparcel/internal/db"
	"fileparcel/internal/events"
	"fileparcel/internal/names"
)

// FuzzSearch: a search never fails for a term that is accepted, and finds a
// file whenever its name contains the term (as names are compared).
func FuzzSearch(f *testing.F) {
	for _, s := range []string{"a", "ab", "abc", `"`, `a"b"c`, "%_%", `\\`, "*", "a OR b", "NEAR(", "ß", "ﬁx", "e\u0301", "\u0345", "日本語", "a\x00b", "  x "} {
		f.Add("Report "+s+".txt", s)
		f.Add(s, s)
	}
	d, err := db.Open(filepath.Join(f.TempDir(), "fp.db"))
	if err != nil {
		f.Fatal(err)
	}
	defer d.Close()
	ctx := context.Background()
	if _, err := d.Migrate(ctx); err != nil {
		f.Fatal(err)
	}
	svc, err := New(&core.Env{DB: d, Clock: &testClock{t: time.Now()}, Bus: events.New(), Settings: &fakeSettings{m: map[string]any{}},
		Audit: &fakeAudit{}}, nil, nil)
	if err != nil {
		f.Fatal(err)
	}
	var once sync.Once
	var ann *user
	f.Fuzz(func(t *testing.T, name, term string) {
		nfc, key, err := names.Clean(name)
		if err != nil || !utf8.ValidString(term) || strings.ContainsRune(term, 0) {
			return
		}
		e := &testEnv{t: t, ctx: ctx, db: d, clock: &testClock{t: time.Now()}, svc: svc}
		once.Do(func() { ann = e.user("ann", core.RoleMember) })
		n, err := e.svc.Mkdir(e.ctx, ann.Principal, ann.rootID, nfc)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if _, err := e.db.Exec(e.ctx, `DELETE FROM nodes WHERE id = ?`, n.ID); err != nil {
				t.Fatal(err)
			}
		}()
		page, err := e.svc.Search(e.ctx, ann.Principal, core.SearchQuery{Q: term})
		if err != nil {
			if code(err) != "invalid" {
				t.Fatalf("search %q: %v", term, err)
			}
			return
		}
		found := len(page.Items) == 1 && page.Items[0].ID == n.ID
		want := strings.Contains(key, names.Key(strings.TrimSpace(term)))
		if found != want {
			t.Fatalf("search %q for %q (%q in %q): found %v, want %v", term, nfc, names.Key(strings.TrimSpace(term)), key, found, want)
		}
	})
}
