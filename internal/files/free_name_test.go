package files

import (
	"context"
	"database/sql"
	"fmt"
	"testing"

	"fileparcel/internal/core"
	"fileparcel/internal/names"
)

// countingQ counts the single-row lookups of an op.
type countingQ struct {
	querier
	n int
}

func (q *countingQ) QueryRowContext(ctx context.Context, s string, args ...any) *sql.Row {
	q.n++
	return q.querier.QueryRowContext(ctx, s, args...)
}

// TestManyFilesOfOneName: storing one more file of a name looked up every
// "name (n)" there was, inside the write transaction. Whoever may upload — a
// visitor of a file request, too — could make each small file hold up every
// other change on the server for a tenth of a second.
func TestManyFilesOfOneName(t *testing.T) {
	e := newEnv(t)
	u := e.user("ann", core.RoleMember)
	folder := e.mkdir(u, u.rootID, "in")
	add := func(from, to int) {
		t.Helper()
		for n := from; n <= to; n++ {
			name := names.Numbered("a.txt", n, false)
			if _, err := e.db.Exec(e.ctx, `INSERT INTO nodes (id, space_id, parent_id, kind, name, name_key, size, created_at, updated_at)
				VALUES (?, ?, ?, 'file', ?, ?, 0, 0, 0)`, fmt.Sprintf("nod_x%d", n), folder.SpaceID, folder.ID, name, names.Key(name)); err != nil {
				t.Fatal(err)
			}
		}
	}
	next := func() (name string, lookups int) {
		t.Helper()
		if err := e.svc.write(e.ctx, u.Principal, func(o *op) (err error) {
			q := &countingQ{querier: o.q}
			o.q = q
			name, _, err = o.freeName(folder.ID, "a.txt", false)
			lookups = q.n
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return name, lookups
	}
	have := 0
	add(0, 0)
	for _, n := range []int{1, 2, 19, 20, 21, 22, 23, 24, 40, 1500} {
		add(have+1, n-1)
		have = n - 1
		name, lookups := next()
		if want := names.Numbered("a.txt", n, false); name != want {
			t.Errorf("with %d files the next one is %q, want %q", n, name, want)
		}
		if lookups > 70 {
			t.Errorf("with %d files the next one took %d lookups", n, lookups)
		}
	}
	// A gap among many: any free name will do, but it has to be free.
	if _, err := e.db.Exec(e.ctx, `DELETE FROM nodes WHERE id IN ('nod_x5', 'nod_x700')`); err != nil {
		t.Fatal(err)
	}
	if name, _ := next(); name != "a (5).txt" {
		t.Errorf("a gap at 5: %q", name)
	}
	// The numbers the search tries can be taken on purpose.
	add(5, 5)
	add(1500, maxNumbered)
	if _, err := e.db.Exec(e.ctx, `DELETE FROM nodes WHERE id IN ('nod_x35', 'nod_x9999')`); err != nil {
		t.Fatal(err)
	}
	name, lookups := next()
	if n := e.count(`SELECT COUNT(*) FROM nodes WHERE parent_id = ? AND name_key = ?`, folder.ID, names.Key(name)); n != 0 || lookups > 70 {
		t.Errorf("all steps taken: %q (taken: %d) after %d lookups", name, n, lookups)
	}
}
