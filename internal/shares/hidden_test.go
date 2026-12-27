package shares

import (
	"testing"

	"fileparcel/internal/core"
)

// TestLinksIntoALockedFolderHideTheName: the lists of links do not name what
// is inside a folder with a password; a link to the locked item itself does.
func TestLinksIntoALockedFolderHideTheName(t *testing.T) {
	f := setup(t)
	alice := f.P(f.alice)
	file := f.PutFile(f.aliceRoot, "zebra.txt", []byte("z"))
	s, _ := f.create(alice, core.ShareInput{NodeID: file.ID})
	check := func(what, name string, hidden bool) {
		t.Helper()
		got, err := f.svc.Get(f.ctx, alice, s.ID)
		if err != nil {
			t.Fatal(err)
		}
		pg, err := f.svc.List(f.ctx, alice, core.ShareQuery{})
		if err != nil || len(pg.Items) != 1 {
			t.Fatalf("%s: %+v %v", what, pg.Items, err)
		}
		for _, x := range []*core.Share{got, &pg.Items[0]} {
			if x.NodeName != name || x.NameHidden != hidden || x.NodeID != file.ID {
				t.Errorf("%s: %q hidden=%v", what, x.NodeName, x.NameHidden)
			}
		}
	}
	check("no lock", "zebra.txt", false)
	f.Exec(`UPDATE nodes SET lock_id = 'lck_1' WHERE id IN (?, ?)`, file.ID, f.aliceRoot)
	f.Exec(`INSERT INTO node_locks(id, node_id, public_key, kdf, private_key_enc, created_at, updated_at) VALUES ('lck_1', ?, X'00', '{}', 'x', 1, 1)`, f.aliceRoot)
	check("inside a locked folder", "", true)
	f.Exec(`UPDATE node_locks SET node_id = ?`, file.ID)
	check("the locked item itself", "zebra.txt", false)
}
