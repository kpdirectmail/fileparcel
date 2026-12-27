package users

import (
	"context"
	"database/sql"
	"fmt"
	"slices"

	"fileparcel/internal/core"
	"fileparcel/internal/db"
	"fileparcel/internal/ids"
	"fileparcel/internal/names"
)

// The public workspace (DESIGN §6c): one group (groups.everyone = 1) that
// every account belongs to without being added. What an account may do in
// its folder follows from its role: workspace_access holds none, view, edit
// or manage per built-in role and, optionally, per custom role (which
// otherwise gets what its base role gets). Owners and admins always manage
// it. The view effective_group_members turns that into memberships, so
// permissions, listings and sharing with the group need no special case.

// WorkspaceName is the name the public workspace is created with.
const WorkspaceName = "Public workspace"

const workspaceDescription = "Shared by everyone on this server. What each role may do here is set on this page."

// EnsureWorkspace creates the public workspace when the database has none
// (first start, or the first start after an upgrade). It is idempotent.
func (s *Service) EnsureWorkspace(ctx context.Context) error {
	var id string
	if err := s.env.DB.QueryRow(ctx, `SELECT id FROM groups WHERE everyone = 1`).Scan(&id); err == nil || !db.IsNoRows(err) {
		return err
	}
	return s.env.DB.Tx(ctx, func(tx *sql.Tx) error {
		var exists bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM groups WHERE everyone = 1)`).Scan(&exists); err != nil || exists {
			return err
		}
		name := ""
		for n := 0; name == "" && n < 1000; n++ { // a group of that name may exist already
			cand := names.Numbered(WorkspaceName, n, true)
			if err := groupNameFree(ctx, tx, cand, ""); err == nil {
				name = cand
			} else if core.AsError(err) == nil || core.AsError(err).Code != core.ErrConflict.Code {
				return err
			}
		}
		if name == "" {
			return core.Errorf(core.ErrConflict, "no free name for the public workspace")
		}
		id, now := ids.New(ids.PrefixGroup), db.Ms(s.now())
		if _, err := tx.ExecContext(ctx, `INSERT INTO groups (id, name, description, created_at, everyone) VALUES (?, ?, ?, ?, 1)`,
			id, name, workspaceDescription, now); err != nil {
			return fmt.Errorf("users: create the public workspace: %w", err)
		}
		spaceID, err := insertSpace(ctx, tx, core.SpaceGroup, "", id, name, nil, "", now)
		if err != nil {
			return err
		}
		return s.auditTx(ctx, tx, core.AuditEntry{Action: core.ActGroupCreate, ActorVia: "system", TargetType: "group",
			TargetID: id, TargetName: name, Details: map[string]any{"space_id": spaceID, "public_workspace": true}})
	})
}

// workspaceAccess lists the access of every role: the built-in ones, then
// the custom roles by name.
func workspaceAccess(ctx context.Context, q querier) ([]core.WorkspaceAccess, error) {
	rows, err := q.QueryContext(ctx, `SELECT w.role, w.access FROM workspace_access w`)
	if err != nil {
		return nil, err
	}
	set := map[string]string{}
	for rows.Next() {
		var r, a string
		if err := rows.Scan(&r, &a); err != nil {
			rows.Close()
			return nil, err
		}
		set[r] = a
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := []core.WorkspaceAccess{}
	for _, r := range []core.Role{core.RoleOwner, core.RoleAdmin, core.RoleMember, core.RoleGuest} {
		a := core.WorkspaceAccess{Role: string(r), Name: core.BuiltinRoleName(r), Access: set[string(r)]}
		if a.Access == "" {
			a.Access = core.WorkspaceNone
		}
		a.Fixed = r.IsAdmin()
		out = append(out, a)
	}
	custom, err := q.QueryContext(ctx, `SELECT id, name, base FROM roles ORDER BY name COLLATE NOCASE, id`)
	if err != nil {
		return nil, err
	}
	defer custom.Close()
	for custom.Next() {
		var a core.WorkspaceAccess
		if err := custom.Scan(&a.Role, &a.Name, &a.Base); err != nil {
			return nil, err
		}
		a.Access = set[a.Role]
		if a.Access == "" {
			a.Access, a.Inherited = set[a.Base], true
		}
		out = append(out, a)
	}
	return out, custom.Err()
}

func workspaceGroup(ctx context.Context, q queryer) (*core.Group, error) {
	g, err := scanGroup(q.QueryRowContext(ctx, `SELECT `+groupCols+` FROM groups g WHERE g.everyone = 1`))
	if db.IsNoRows(err) {
		return nil, core.NotFoundf("this server has no public workspace")
	}
	return g, err
}

// Workspace returns the public workspace and what each role may do in it.
func (s *Service) Workspace(ctx context.Context) (*core.Workspace, error) {
	var ws core.Workspace
	err := s.env.DB.Read(ctx, func(tx *sql.Tx) error {
		g, err := workspaceGroup(ctx, tx)
		if err != nil {
			return err
		}
		ws.Group = *g
		ws.Access, err = workspaceAccess(ctx, tx)
		return err
	})
	if err != nil {
		return nil, err
	}
	return &ws, nil
}

// SetWorkspace changes the access of the roles in in.Access (groups.manage):
// none, view, edit or manage; "" makes a custom role follow its base role
// again. The change applies to the next request of every holder; it is
// audited as group.workspace_access and announced with authz.changed.
func (s *Service) SetWorkspace(ctx context.Context, by *core.Principal, in core.WorkspaceInput) (*core.Workspace, error) {
	if err := requireCap(by, core.CapGroupsManage); err != nil {
		return nil, err
	}
	if len(in.Access) == 0 {
		return nil, core.Invalid("access", "name at least one role")
	}
	roles := make([]string, 0, len(in.Access))
	for r := range in.Access {
		roles = append(roles, r)
	}
	slices.Sort(roles)
	var affected []string
	err := s.env.DB.Tx(ctx, func(tx *sql.Tx) error {
		affected = affected[:0]
		g, err := workspaceGroup(ctx, tx)
		if err != nil {
			return err
		}
		before, err := workspaceAccess(ctx, tx)
		if err != nil {
			return err
		}
		known := map[string]core.WorkspaceAccess{}
		for _, a := range before {
			known[a.Role] = a
		}
		for _, r := range roles {
			access := in.Access[r]
			cur, ok := known[r]
			switch {
			case !ok:
				return core.Invalid("access", fmt.Sprintf("unknown role %q", truncate(r, 40)))
			case cur.Fixed:
				if access != core.WorkspaceManage {
					return core.Invalid("access", "owners and admins always manage the public workspace")
				}
				continue
			case access == "" && cur.Base != "":
				if _, err := tx.ExecContext(ctx, `DELETE FROM workspace_access WHERE role = ?`, r); err != nil {
					return err
				}
				continue
			}
			switch access {
			case core.WorkspaceNone, core.WorkspaceView, core.WorkspaceEdit, core.WorkspaceManage:
			default:
				return core.Invalid("access", "access must be none, view, edit or manage")
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO workspace_access (role, access, updated_at) VALUES (?, ?, ?)
				ON CONFLICT (role) DO UPDATE SET access = excluded.access, updated_at = excluded.updated_at`,
				r, access, db.Ms(s.now())); err != nil {
				return err
			}
		}
		after, err := workspaceAccess(ctx, tx)
		if err != nil {
			return err
		}
		changes := map[string]any{}
		for _, a := range after {
			if b := known[a.Role]; b.Access != a.Access || b.Inherited != a.Inherited {
				changes[a.Role] = map[string]string{"from": b.Access, "to": a.Access}
				if b.Access != a.Access {
					affected = append(affected, a.Role)
				}
			}
		}
		if len(changes) == 0 {
			return nil
		}
		return s.auditByTx(ctx, tx, by, core.AuditEntry{Action: core.ActGroupWorkspaceAccess, TargetType: "group",
			TargetID: g.ID, TargetName: g.Name, Details: map[string]any{"access": changes}})
	})
	if err != nil {
		return nil, err
	}
	for _, r := range affected {
		s.publishAuthz(core.AuthzChangedEvent{RoleID: r, Reason: core.AuthzRoleGroups})
	}
	return s.Workspace(ctx)
}
