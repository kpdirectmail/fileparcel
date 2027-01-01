package db

import (
	"context"
	"slices"
	"testing"
)

// TestMigrateMessagesFrom0007: every group gets its conversation (also those
// made later), and deleting accounts and groups takes along what it should.
func TestMigrateMessagesFrom0007(t *testing.T) {
	ctx := context.Background()
	d := v1DB(t)
	ms, err := Migrations()
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range ms[1:7] { // up to 0007, as version 9 leaves it
		if _, err := d.Exec(ctx, m.SQL); err != nil {
			t.Fatalf("%04d: %v", m.Version, err)
		}
		if _, err := d.Exec(ctx, `INSERT INTO schema_migrations(version, name, applied_at) VALUES (?, ?, 0)`, m.Version, m.Name); err != nil {
			t.Fatal(err)
		}
	}
	exec := func(qs ...string) {
		t.Helper()
		for _, q := range qs {
			if _, err := d.Exec(ctx, q); err != nil {
				t.Fatalf("%s: %v", q, err)
			}
		}
	}
	refuse := func(why, q string) {
		t.Helper()
		if _, err := d.Exec(ctx, q); !IsConstraint(err) {
			t.Errorf("%s: %v, want a constraint error", why, err)
		}
	}
	exec(`INSERT INTO users(id, username, role, webauthn_handle, created_at, updated_at) VALUES
			('usr_a','ann','member',X'01',1,1), ('usr_b','bob','member',X'02',1,1), ('usr_c','cas','member',X'03',1,1)`,
		`INSERT INTO groups(id, name, created_at, everyone) VALUES ('grp_pub','Public workspace',5,1), ('grp_one','One',6,0)`)
	if applied, err := d.Migrate(ctx); err != nil || !slices.Equal(applied, []int{8}) {
		t.Fatalf("migrate: %v %v", applied, err)
	}
	exec(`INSERT INTO groups(id, name, created_at) VALUES ('grp_two','Two',7)`)
	if got := dump(t, d, `SELECT id, kind, group_id, created_at FROM chat_conversations ORDER BY created_at`); got !=
		"cnv_pub|public|grp_pub|5\ncnv_one|group|grp_one|6\ncnv_two|group|grp_two|7" {
		t.Errorf("conversations of the groups:\n%s", got)
	}

	key := `zeroblob(65), zeroblob(65)`
	exec(`INSERT INTO chat_identities(id, user_id, dh_public, sig_public, bundle_enc, created_at) VALUES
			('mky_a','usr_a',`+key+`,'v1:x',1), ('mky_b','usr_b',`+key+`,'v1:x',1)`,
		`INSERT INTO chat_conversations(id, kind, user_a, user_b, created_at) VALUES ('cnv_ab','direct','usr_a','usr_b',8), ('cnv_ac','direct','usr_a','usr_c',9)`,
		`INSERT INTO chat_epochs(conversation_id, n, creator, commitment, signature, created_at) VALUES ('cnv_ab',1,'mky_a',X'00',X'00',1), ('cnv_one',1,'mky_a',X'00',X'00',1)`,
		`INSERT INTO chat_epoch_keys(conversation_id, n, identity_id, sealed) VALUES ('cnv_ab',1,'mky_a',X'00'), ('cnv_ab',1,'mky_b',X'00'), ('cnv_one',1,'mky_a',X'00')`,
		`INSERT INTO chat_messages(id, conversation_id, seq, sender_id, client_id, epoch, identity_id, ciphertext, signature, created_at) VALUES
			('msg_1','cnv_ab',1,'usr_a','c1',1,'mky_a',X'00',X'00',1), ('msg_2','cnv_one',1,'usr_a','c1',1,'mky_a',X'00',X'00',1)`,
		`INSERT INTO announcements(id, group_id, author_id, content_enc, created_at) VALUES ('ann_all',NULL,'usr_a','v1:x',1), ('ann_one','grp_one','usr_a','v1:x',1)`,
		`INSERT INTO chat_reads(conversation_id, user_id, seq) VALUES ('cnv_ab','usr_a',1)`,
		`INSERT INTO announcement_reads(announcement_id, user_id, read_at) VALUES ('ann_all','usr_a',1)`)
	refuse("a second pair of keys in use", `INSERT INTO chat_identities(id, user_id, dh_public, sig_public, bundle_enc, created_at) VALUES ('mky_a2','usr_a',`+key+`,'v1:x',1)`)
	refuse("the same two people twice", `INSERT INTO chat_conversations(id, kind, user_a, user_b, created_at) VALUES ('cnv_x','direct','usr_a','usr_b',8)`)
	refuse("the two people in the other order", `INSERT INTO chat_conversations(id, kind, user_a, user_b, created_at) VALUES ('cnv_x','direct','usr_b','usr_a',8)`)
	refuse("a deleted message with its content", `UPDATE chat_messages SET deleted_at = 1 WHERE id = 'msg_1'`)
	refuse("a second key with the same number", `INSERT INTO chat_epochs(conversation_id, n, creator, commitment, signature, created_at) VALUES ('cnv_ab',1,'mky_b',X'00',X'00',1)`)

	exec(`DELETE FROM users WHERE id = 'usr_a'`)
	if got := dump(t, d, `SELECT id, coalesce(bundle_enc, '-'), retired_at IS NOT NULL FROM chat_identities ORDER BY id`); got != "mky_a|-|1\nmky_b|v1:x|0" {
		t.Errorf("keys after deleting ann:\n%s", got)
	}
	if got := dump(t, d, `SELECT id, coalesce(sender_id, '-') FROM chat_messages ORDER BY id`); got != "msg_1|-\nmsg_2|-" {
		t.Errorf("messages after deleting ann:\n%s", got)
	}
	if got := dump(t, d, `SELECT (SELECT count(*) FROM chat_reads), (SELECT count(*) FROM announcement_reads), (SELECT count(*) FROM announcements)`); got != "0|0|2" {
		t.Errorf("reads and announcements after deleting ann: %s", got)
	}
	exec(`DELETE FROM users WHERE id = 'usr_b'`, `DELETE FROM groups WHERE id = 'grp_one'`)
	if got := dump(t, d, `SELECT id FROM chat_conversations ORDER BY id`); got != "cnv_ac\ncnv_pub\ncnv_two" {
		t.Errorf("conversations at the end:\n%s", got)
	}
	if got := dump(t, d, `SELECT (SELECT count(*) FROM chat_messages), (SELECT count(*) FROM chat_epochs), (SELECT count(*) FROM chat_epoch_keys), (SELECT count(*) FROM announcements)`); got != "0|0|0|1" {
		t.Errorf("left over at the end: %s", got)
	}
}
