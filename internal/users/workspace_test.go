package users

import (
	"context"
	"errors"
	"testing"

	"fileparcel/internal/core"
)

// TestWorkspace: the public workspace is created once, everyone is in it
// without being added, and what they may do follows from their role.
func TestWorkspace(t *testing.T) {
	te := newTestEnv(t)
	ctx := context.Background()
	owner := te.mkUser(t, "olive", core.RoleOwner)
	mem, guest := te.mkUser(t, "mel", core.RoleMember), te.mkUser(t, "gus", core.RoleGuest)
	by := as(owner)

	// A group of that name exists already: the workspace takes the next name.
	if _, err := te.svc.CreateGroup(ctx, by, core.GroupInput{Name: WorkspaceName}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := te.svc.EnsureWorkspace(ctx); err != nil {
			t.Fatal(err)
		}
	}
	ws, err := te.svc.Workspace(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if ws.Group.Name != WorkspaceName+" (1)" || !ws.Group.Everyone || ws.Group.SpaceID == "" {
		t.Fatalf("workspace %+v", ws.Group)
	}
	id := ws.Group.ID
	role := func(uid string) string {
		t.Helper()
		var r string
		if err := te.env.DB.QueryRow(ctx, `SELECT COALESCE(MAX(role), '-') FROM effective_group_members WHERE group_id = ? AND user_id = ?`, id, uid).Scan(&r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	if a, b, c := role(owner.ID), role(mem.ID), role(guest.ID); a != "manager" || b != "member" || c != "viewer" {
		t.Fatalf("roles %s %s %s", a, b, c)
	}

	// A custom role follows its base until it gets a level of its own.
	fin, err := te.svc.CreateRole(ctx, by, core.RoleDefInput{Name: "Finance"})
	if err != nil {
		t.Fatal(err)
	}
	pam := te.mkUser(t, "pam", core.RoleMember)
	if _, err := te.env.DB.Exec(ctx, `UPDATE users SET role_id = ? WHERE id = ?`, fin.ID, pam.ID); err != nil {
		t.Fatal(err)
	}
	level := func(ws *core.Workspace, r string) core.WorkspaceAccess {
		t.Helper()
		for _, a := range ws.Access {
			if a.Role == r {
				return a
			}
		}
		t.Fatalf("no access row for %s in %+v", r, ws.Access)
		return core.WorkspaceAccess{}
	}
	set := func(m map[string]string) *core.Workspace {
		t.Helper()
		ws, err := te.svc.SetWorkspace(ctx, by, core.WorkspaceInput{Access: m})
		if err != nil {
			t.Fatalf("set %v: %v", m, err)
		}
		return ws
	}
	ws = set(map[string]string{"member": core.WorkspaceView})
	if a := level(ws, fin.ID); !a.Inherited || a.Access != core.WorkspaceView || role(pam.ID) != "viewer" {
		t.Fatalf("custom role %+v, %s", a, role(pam.ID))
	}
	ws = set(map[string]string{fin.ID: core.WorkspaceManage, "guest": core.WorkspaceNone})
	if a := level(ws, fin.ID); a.Inherited || role(pam.ID) != "manager" || role(mem.ID) != "viewer" || role(guest.ID) != "-" {
		t.Fatalf("after the change %+v %s %s %s", a, role(pam.ID), role(mem.ID), role(guest.ID))
	}
	// Someone added by hand keeps the better of the two.
	if err := te.svc.SetMember(ctx, by, id, guest.ID, core.GroupRoleMember); err != nil {
		t.Fatal(err)
	}
	if role(guest.ID) != "member" {
		t.Fatalf("added guest: %s", role(guest.ID))
	}
	set(map[string]string{fin.ID: ""})
	if role(pam.ID) != "viewer" {
		t.Fatalf("back to the base role: %s", role(pam.ID))
	}

	// Refusals: unknown roles and levels, owner/admin, and callers without
	// groups.manage. The workspace itself cannot be deleted.
	for _, m := range []map[string]string{{}, {"member": "write"}, {"nobody": "view"}, {"admin": "none"}, {"member": ""}} {
		if _, err := te.svc.SetWorkspace(ctx, by, core.WorkspaceInput{Access: m}); !errors.Is(err, core.ErrInvalid) {
			t.Errorf("%v: %v", m, err)
		}
	}
	if _, err := te.svc.SetWorkspace(ctx, as(mem), core.WorkspaceInput{Access: map[string]string{"member": "manage"}}); !errors.Is(err, core.ErrForbidden) {
		t.Fatalf("a member changed the access: %v", err)
	}
	if err := te.svc.DeleteGroup(ctx, by, id); !errors.Is(err, core.ErrConflict) {
		t.Fatalf("delete: %v", err)
	}
	if _, err := te.svc.SetRoleGroup(ctx, by, fin.ID, id, core.GroupRoleManager); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("a role as a member of the group everyone is in: %v", err)
	}
	if err := te.svc.RemoveMember(ctx, by, id, mem.ID); !errors.Is(err, core.ErrConflict) {
		t.Fatalf("remove someone who is in it by role: %v", err)
	}
	// Deleting the custom role takes its row along.
	set(map[string]string{fin.ID: core.WorkspaceEdit})
	if _, err := te.env.DB.Exec(ctx, `UPDATE users SET role_id = NULL`); err != nil {
		t.Fatal(err)
	}
	if err := te.svc.DeleteRole(ctx, by, fin.ID, ""); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := te.env.DB.QueryRow(ctx, `SELECT COUNT(*) FROM workspace_access WHERE role = ?`, fin.ID).Scan(&n); err != nil || n != 0 {
		t.Fatalf("%d rows left, %v", n, err)
	}
}
