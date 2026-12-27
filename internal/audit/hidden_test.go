package audit

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"fileparcel/internal/core"
	"fileparcel/internal/db"
	"fileparcel/internal/ids"
)

// TestNamesInLockedFoldersAreHidden: what a locked folder contains is not
// named by the audit log, its search or its exports, also after the folder
// was deleted for good; the locked item itself and everything outside is.
func TestNamesInLockedFoldersAreHidden(t *testing.T) {
	te := newTestEnv(t, true)
	ctx := context.Background()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := te.env.DB.Exec(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	usr, spc, lck, shr, ver := ids.New("usr"), ids.New("spc"), ids.New("lck"), ids.New("shr"), ids.New("ver")
	root, dir, in, out := ids.New("nod"), ids.New("nod"), ids.New("nod"), ids.New("nod")
	exec(`INSERT INTO users(id, username, role, webauthn_handle, created_at, updated_at) VALUES (?, 'olga', 'owner', X'01', 1, 1)`, usr)
	exec(`INSERT INTO spaces(id, kind, owner_user_id, name, created_at) VALUES (?, 'user', ?, 'My files', 1)`, spc, usr)
	for _, n := range [][4]any{{root, nil, "", nil}, {dir, root, "Folder", lck}, {in, dir, "zebra.txt", lck}, {out, root, "open.txt", nil}} {
		exec(`INSERT INTO nodes(id, space_id, parent_id, kind, name, name_key, lock_id, created_at, updated_at) VALUES (?, ?, ?, 'folder', ?, ?, ?, 1, 1)`,
			n[0], spc, n[1], n[2], n[2], n[3])
	}
	lock := func() {
		exec(`INSERT INTO node_locks(id, node_id, public_key, kdf, private_key_enc, created_at, updated_at) VALUES (?, ?, X'00', '{}', 'x', 1, 1)`, lck, dir)
	}
	lock()
	exec(`INSERT INTO shares(id, kind, node_id, created_by, token_hash, token_enc, created_at, updated_at) VALUES (?, 'link', ?, ?, X'e1', 'v1:x', 1, 1)`, shr, in, usr)

	as := ctxAs(usr, "olga")
	rec := func(action, typ, id, name string, details map[string]any) {
		te.svc.Record(as, core.AuditEntry{Action: action, TargetType: typ, TargetID: id, TargetName: name, Details: details})
		te.clock.Advance(time.Second)
	}
	big := int64(9007199254740993) // not exact as a float
	rec(core.ActFileUpload, "node", in, "zebra.txt", map[string]any{"size": big, "version_id": ver, "from": "zebra-old.txt", "list": []string{"zebra"}})
	rec(core.ActShareCreate, "share", shr, "zebra.txt", map[string]any{"node": in, "kind": "link", "title": "zebra link"})
	rec(core.ActArchiveDownload, "archive", "", "zebra and 1 more.zip", map[string]any{"node_ids": []string{out, in}, "format": "zip"})
	rec(core.ActFileUpload, "node", dir, "Folder", map[string]any{"from": "Old folder"})
	rec(core.ActFileUpload, "node", out, "open.txt", map[string]any{"from": "older.txt"})
	// A failed upload is recorded for the folder it was meant for.
	te.svc.Record(as, core.AuditEntry{Action: core.ActFileUpload, Outcome: core.OutcomeFailure, TargetType: "node", TargetID: dir,
		Details: map[string]any{"error": "the zip file could not be created: “zebra.zip” already exists"}})
	te.clock.Advance(time.Second)
	hidden, shown, named := 4, 2, 3 // the failed upload is found by no name

	export := func(format string) string {
		t.Helper()
		var b bytes.Buffer
		if err := te.svc.Export(ctx, core.AuditQuery{}, format, &b); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	check := func(what string, wantHidden bool) {
		t.Helper()
		page, err := te.svc.Query(ctx, core.AuditQuery{PageReq: core.PageReq{Limit: 50}})
		if err != nil || len(page.Items) != hidden+shown {
			t.Fatalf("%s: %d rows %v", what, len(page.Items), err)
		}
		n := 0
		for _, r := range page.Items {
			b, _ := json.Marshal(r)
			if r.NameHidden {
				n++
				if r.TargetName != "" || strings.Contains(string(b), "zebra") {
					t.Errorf("%s: a hidden row tells a name: %s", what, b)
				}
			}
			if r.TargetID == in && wantHidden && (!strings.Contains(string(r.Details), fmt.Sprint(big)) || !strings.Contains(string(r.Details), ver)) {
				t.Errorf("%s: numbers and ids are gone: %s", what, r.Details)
			}
		}
		found, err := te.svc.Query(ctx, core.AuditQuery{Q: "zebra", PageReq: core.PageReq{Limit: 50}})
		if err != nil {
			t.Fatal(err)
		}
		all := export(FormatCSV) + export(FormatJSONL)
		if wantHidden {
			if n != hidden || len(found.Items) != 0 || strings.Contains(all, "zebra") || strings.Count(all, hiddenText) != hidden {
				t.Errorf("%s: %d hidden, %d found, exports:\n%s", what, n, len(found.Items), all)
			}
		} else if n != 0 || len(found.Items) != named || !strings.Contains(all, "zebra.txt") {
			t.Errorf("%s: %d hidden, %d found", what, n, len(found.Items))
		}
		for _, name := range []string{"Folder", "Old folder", "open.txt", "older.txt"} {
			if !strings.Contains(all, name) {
				t.Errorf("%s: %q is hidden too", what, name)
			}
		}
		if rows, err := csv.NewReader(strings.NewReader(export(FormatCSV))).ReadAll(); err != nil || len(rows) != hidden+shown+1 {
			t.Errorf("%s: csv %d %v", what, len(rows), err)
		}
		if rep, err := te.svc.Verify(ctx); err != nil || !rep.OK {
			t.Errorf("%s: the chain does not verify: %+v %v", what, rep, err)
		}
	}
	check("locked", true)

	// Without the password lock the names are back …
	exec(`DELETE FROM node_locks`)
	exec(`UPDATE nodes SET lock_id = NULL`)
	check("lock removed", false)

	// … and stay hidden when the folder is deleted for good while locked.
	lock()
	exec(`UPDATE nodes SET lock_id = ? WHERE id IN (?, ?)`, lck, dir, in)
	exec(`UPDATE nodes SET trashed_at = 5, trash_root = 1 WHERE id = ?`, dir)
	check("trashed", true)
	exec(`DELETE FROM nodes WHERE id = ?`, dir)
	check("purged", true)
	var n int
	count := func() int {
		if err := te.env.DB.QueryRow(ctx, `SELECT COUNT(*) FROM hidden_names`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if count() != 2 { // the file and its link, not the folder that had the password
		t.Fatalf("%d hidden names", n)
	}

	// Their ids are kept exactly as long as the log has entries about them.
	exec(`UPDATE hidden_names SET deleted_at = ?`, db.Ms(te.clock.Now()))
	if _, err := te.svc.Prune(ctx, te.clock.Now().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if count() != 2 {
		t.Fatalf("%d hidden names while the log has the entries", n)
	}
	te.clock.Advance(2 * time.Hour) // the entry of a deletion comes after it, so its id stays for an hour more
	te.record(t, 1, core.ActAuthLogin)
	if _, err := te.svc.Prune(ctx, te.clock.Now().Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	if count() != 0 {
		t.Fatalf("%d hidden names left after pruning", n)
	}
}

// TestOldLinkEntriesStayNameless: before v3 a changed link was recorded
// without what it led to. Once such a link is deleted nothing ties the entry
// to the locked folder, and its name showed again.
func TestOldLinkEntriesStayNameless(t *testing.T) {
	te := newTestEnv(t, true)
	ctx := context.Background()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := te.env.DB.Exec(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec(`INSERT INTO users(id, username, role, webauthn_handle, created_at, updated_at) VALUES ('usr_1', 'olga', 'owner', X'01', 1, 1)`)
	exec(`INSERT INTO spaces(id, kind, owner_user_id, name, created_at) VALUES ('spc_1', 'user', 'usr_1', 'My files', 1)`)
	exec(`INSERT INTO nodes(id, space_id, kind, name, name_key, created_at, updated_at) VALUES ('nod_1', 'spc_1', 'folder', '', '', 1, 1)`)
	for _, id := range []string{"shr_1", "shr_2"} {
		exec(`INSERT INTO shares(id, kind, node_id, created_by, token_hash, token_enc, created_at, updated_at) VALUES (?, 'link', 'nod_1', 'usr_1', ?, 'v1:x', 1, 1)`, id, []byte(id))
	}
	rec := func(id string, details map[string]any) {
		te.svc.Record(ctxAs("usr_1", "olga"), core.AuditEntry{Action: core.ActShareUpdate, TargetType: "share", TargetID: id, TargetName: "zebra.txt", Details: details})
	}
	rec("shr_1", map[string]any{"fields": []string{"expires_at"}, "kind": "link"})
	rec("shr_2", map[string]any{"fields": []string{"expires_at"}, "kind": "link", "node": "nod_1"})
	hidden := func() (out []string) {
		page, err := te.svc.Query(ctx, core.AuditQuery{PageReq: core.PageReq{Limit: 50}})
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range page.Items {
			if r.NameHidden {
				out = append(out, r.TargetID)
			}
		}
		return out
	}
	if got := hidden(); len(got) != 0 {
		t.Fatalf("hidden while the links exist: %v", got)
	}
	exec(`DELETE FROM shares`)
	if got := hidden(); len(got) != 1 || got[0] != "shr_1" {
		t.Fatalf("hidden after the links are gone: %v, want the entry that does not say what it was for", got)
	}
}
