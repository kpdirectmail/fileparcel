package files

import (
	"testing"

	"fileparcel/internal/core"
)

func (e *testEnv) quota(u *user, n int64) {
	e.t.Helper()
	if _, err := e.db.Exec(e.ctx, `UPDATE users SET quota_bytes = ? WHERE id = ?`, n, u.UserID); err != nil {
		e.t.Fatal(err)
	}
}

func (e *testEnv) usage(u *user) *core.Usage {
	e.t.Helper()
	us, err := e.svc.Usage(e.ctx, u.UserID)
	if err != nil {
		e.t.Fatal(err)
	}
	return us
}

// wantUsage checks what an account's storage limit counts, and that the
// maintained totals equal what the versions add up to.
func (e *testEnv) wantUsage(what string, u *user, used, shared int64) {
	e.t.Helper()
	if us := e.usage(u); us.UsedBytes != used || us.SharedBytes != shared {
		e.t.Fatalf("%s: %s uses %d (%d of it shared), want %d (%d)", what, u.Username, us.UsedBytes, us.SharedBytes, used, shared)
	}
	if n := e.count(`SELECT COUNT(*) FROM users u WHERE shared_used_bytes <>
		COALESCE((SELECT SUM(v.size) FROM file_versions v WHERE v.charged_to = u.id), 0)`); n != 0 {
		e.t.Fatalf("%s: shared_used_bytes of %d accounts drifted", what, n)
	}
	if n := e.count(`SELECT COUNT(*) FROM file_versions v JOIN nodes n ON n.id = v.node_id JOIN spaces s ON s.id = n.space_id
		WHERE s.kind = 'user' AND v.charged_to IS NOT NULL`); n != 0 {
		e.t.Fatalf("%s: %d versions in personal spaces are charged to an uploader too", what, n)
	}
}

// TestQuotaCountsGroups: what a person adds to group folders counts toward
// their storage limit, wherever it goes from there.
func TestQuotaCountsGroups(t *testing.T) {
	e := newEnv(t)
	ann, bob := e.user("ann", core.RoleMember), e.user("bob", core.RoleMember)
	gid, _, root := e.group("Design")
	e.member(gid, ann, core.GroupRoleMember)
	e.member(gid, bob, core.GroupRoleManager)
	e.quota(ann, 100)
	put := func(u *user, parent, rel string, n int, c core.ConflictPolicy) error {
		_, err := e.svc.CommitFile(e.ctx, u.Principal, parent, rel, e.blobs.put(t, make([]byte, n)), core.FileMeta{}, c)
		return err
	}

	own := e.file(ann, ann.rootID, "own.bin", string(make([]byte, 40)))
	team := e.file(ann, root, "team.bin", string(make([]byte, 50)))
	e.wantUsage("after uploading to both", ann, 90, 50)
	// The rest of the limit is one number, in the group and at home.
	for _, parent := range []string{root, ann.rootID} {
		if err := put(ann, parent, "more.bin", 11, core.ConflictFail); code(err) != "quota_exceeded" {
			t.Fatalf("11 bytes with 10 left: %v", err)
		}
	}
	if err := put(ann, root, "team.bin", 11, core.ConflictReplace); code(err) != "quota_exceeded" {
		t.Fatalf("new version over the limit: %v", err)
	}
	if _, err := e.svc.Copy(e.ctx, ann.Principal, []string{own.ID}, root, ""); code(err) != "quota_exceeded" {
		t.Fatalf("copy over the limit: %v", err)
	}
	e.wantUsage("after the refusals", ann, 90, 50)

	// Someone else's version of the same file is theirs, and so is a copy.
	if err := put(bob, root, "team.bin", 7, core.ConflictReplace); err != nil {
		t.Fatal(err)
	}
	e.wantUsage("ann after bob's version", ann, 90, 50)
	e.wantUsage("bob after his version", bob, 7, 7)
	if _, err := e.svc.Copy(e.ctx, bob.Principal, []string{team.ID}, root, ""); err != nil {
		t.Fatal(err)
	}
	e.wantUsage("bob after copying the current version", bob, 14, 14)

	// Moving a file of one's own into the group changes nothing for its owner
	// (it already counted), even at the limit.
	e.quota(ann, 90)
	if _, err := e.svc.Move(e.ctx, ann.Principal, []string{own.ID}, root, ""); err != nil {
		t.Fatal(err)
	}
	e.wantUsage("after moving in", ann, 90, 90)
	// Taking it home again as well.
	if _, err := e.svc.Move(e.ctx, bob.Principal, []string{own.ID}, bob.rootID, ""); err != nil {
		t.Fatal(err)
	}
	e.wantUsage("ann after bob took the file", ann, 50, 50)
	e.wantUsage("bob after taking it", bob, 54, 14)

	// The trash still counts; purging gives the space back.
	if err := e.svc.Trash(e.ctx, bob.Principal, []string{team.ID}); err != nil {
		t.Fatal(err)
	}
	e.wantUsage("in the trash", ann, 50, 50)
	if err := e.svc.Purge(e.ctx, bob.Principal, []string{team.ID}); err != nil {
		t.Fatal(err)
	}
	e.wantUsage("purged", ann, 0, 0)
	e.wantUsage("bob after the purge", bob, 47, 7)

	// Deleting the group gives everything back as well.
	if _, err := e.db.Exec(e.ctx, `DELETE FROM groups WHERE id = ?`, gid); err != nil {
		t.Fatal(err)
	}
	e.wantUsage("after deleting the group", bob, 40, 0)
}

// TestQuotaOverLimit: an account that is over its limit (an upgrade starts
// counting old group uploads) can still remove, move and restore, not add.
func TestQuotaOverLimit(t *testing.T) {
	e := newEnv(t)
	ann := e.user("ann", core.RoleMember)
	gid, _, root := e.group("Design")
	e.member(gid, ann, core.GroupRoleManager)
	f := e.file(ann, root, "a.bin", string(make([]byte, 60)))
	if _, err := e.svc.CommitFile(e.ctx, ann.Principal, root, "a.bin", e.blobs.put(t, make([]byte, 20)), core.FileMeta{}, core.ConflictReplace); err != nil {
		t.Fatal(err)
	}
	e.quota(ann, 50)
	if _, err := e.svc.CommitFile(e.ctx, ann.Principal, ann.rootID, "b", e.blobs.put(t, []byte("x")), core.FileMeta{}, ""); code(err) != "quota_exceeded" {
		t.Fatalf("upload while over the limit: %v", err)
	}
	vs, err := e.svc.Versions(e.ctx, ann.Principal, f.ID)
	if err != nil || len(vs) != 2 {
		t.Fatal(vs, err)
	}
	if _, err := e.svc.RestoreVersion(e.ctx, ann.Principal, f.ID, vs[1].ID); err != nil {
		t.Fatalf("restoring an own version: %v", err)
	}
	if _, err := e.svc.Rename(e.ctx, ann.Principal, f.ID, "c.bin"); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Trash(e.ctx, ann.Principal, []string{f.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Restore(e.ctx, ann.Principal, []string{f.ID}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Trash(e.ctx, ann.Principal, []string{f.ID}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Purge(e.ctx, ann.Principal, []string{f.ID}); err != nil {
		t.Fatal(err)
	}
	e.wantUsage("after the purge", ann, 0, 0)
	e.file(ann, ann.rootID, "b", "x")
}
