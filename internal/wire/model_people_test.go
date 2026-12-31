package wire

import (
	"fmt"
	"slices"
	"time"

	"fileparcel/internal/core"
)

var levels = map[core.Perm]string{core.PermView: core.GrantViewer, core.PermEdit: core.GrantEditor, core.PermManage: core.GrantManager}

// until picks an expiry: mostly none.
func (r *runner) until() (int64, *time.Time) {
	if r.n(3) > 0 {
		return 0, nil
	}
	s := r.m.step + 1 + int64(r.n(40))
	t := at(s)
	return s, &t
}

// manage runs the operations about people, access and links.
func (r *runner) manage(k int, uid, s string, p *core.Principal, alive, dirs []string, do func(string, func(*model), func() error)) {
	ctx := r.ctx
	other := r.people[r.n(len(r.people))]
	group := r.groups[r.n(len(r.groups))]
	member := []string{"member", "manager"}[r.n(2)]
	boss := func(desc string, model func(*model), real func() error) { do("(admin) "+desc, model, real) }
	switch {
	case k < 74: // share with a person, a group or a role
		id := r.pick(alive)
		if r.n(8) == 0 {
			id = r.pick(dirs)
		}
		who, in := "user:"+other, core.GrantInput{SubjectType: core.SubjectUser, SubjectID: other}
		switch r.n(5) {
		case 0:
			who, in.SubjectType, in.SubjectID = "group:"+group, core.SubjectGroup, group
		case 1:
			who, in.SubjectType, in.SubjectID = "role:"+r.role, core.SubjectRole, r.role
		}
		if r.n(4) == 0 {
			do(fmt.Sprintf("stop sharing %s with %s", r.show(id), r.ids[in.SubjectID]), func(m *model) { m.ungrant(uid, s, id, who) }, func() error {
				gid := "grt_none"
				l, err := r.Files.Grants(ctx, p, id)
				if err != nil {
					return err
				}
				for _, g := range l {
					if g.NodeID == id && g.SubjectType == in.SubjectType && g.SubjectID == in.SubjectID {
						gid = g.ID
					}
				}
				return r.Files.RemoveGrant(ctx, p, id, gid)
			})
			return
		}
		level := core.Perm(1 + r.n(3))
		in.Role = levels[level]
		var step int64
		step, in.ExpiresAt = r.until()
		do(fmt.Sprintf("share %s with %s %s until %d", r.show(id), in.SubjectType, r.ids[in.SubjectID]+" as "+in.Role, step),
			func(m *model) { m.grant(uid, s, id, who, level, step) },
			func() error { _, err := r.Files.SetGrant(ctx, p, id, in); return err })
	case k < 80: // a link
		id := r.pick(alive)
		sh := &mShare{node: id, by: uid, request: r.n(3) == 0, upload: r.n(3) == 0}
		sh.max = []int{0, 0, 1, 2}[r.n(4)]
		in := core.ShareInput{Kind: core.ShareLink, NodeID: id, AllowUpload: sh.upload, NoExpiry: true}
		if sh.request {
			in.Kind, sh.upload, sh.max = core.ShareRequest, true, 0
		}
		if sh.max > 0 {
			n := int64(sh.max)
			in.MaxDownloads = &n
		}
		if sh.until, in.ExpiresAt = r.until(); in.ExpiresAt != nil {
			in.NoExpiry = false
		}
		do(fmt.Sprintf("link to %s: %+v", r.show(id), *sh), func(m *model) {
			if m.users[uid].base == core.RoleGuest {
				refuse(core.ErrForbidden)
			}
			n := m.may(uid, s, id, core.PermManage, false, itemOnly)
			if n.locked() != nil {
				refuse(core.ErrNodeLocked)
			}
			if sh.upload && !n.dir {
				refuse(core.ErrInvalid)
			}
			need := core.PermView
			if sh.request {
				need = core.PermEdit
			}
			sh.viaAdmin = m.ownPerm(uid, n) < need
			sh.id = "?"
			m.shares["?"] = sh
		}, func() error {
			made, token, err := r.Shares.Create(ctx, p, in)
			if err == nil {
				sh.id, sh.token = made.ID, token
			}
			return err
		})
	case k < 84: // change a link
		var l []*mShare
		for _, x := range r.m.shares {
			l = append(l, x)
		}
		if len(l) == 0 {
			return
		}
		slices.SortFunc(l, func(a, b *mShare) int { return a.seq - b.seq })
		sh := l[r.n(len(l))]
		creator := r.m.users[sh.by]
		if creator.disabled {
			return
		}
		by := r.who(sh.by, 0)
		switch r.n(4) {
		case 0:
			do("delete the link to "+r.show(sh.node), func(m *model) { delete(m.shares, sh.id) }, func() error { return r.Shares.Revoke(ctx, by, sh.id) })
		case 1:
			yes := true
			do("switch off the link to "+r.show(sh.node), func(m *model) { m.shares[sh.id].disabled = true },
				func() error { _, err := r.Shares.Update(ctx, by, sh.id, core.ShareUpdate{Disabled: &yes}); return err })
		default:
			if !r.m.works(sh) {
				return
			}
			do("download through the link to "+r.show(sh.node), func(m *model) { m.shares[sh.id].used++ }, func() error {
				x, _, err := r.Shares.Resolve(ctx, sh.token)
				if err != nil {
					return err
				}
				return r.Shares.CountDownload(ctx, x)
			})
		}
	case k < 87: // upload through a link
		var l []*mShare
		for _, x := range r.m.shares {
			if x.upload && r.m.works(x) {
				l = append(l, x)
			}
		}
		if len(l) == 0 {
			return
		}
		slices.SortFunc(l, func(a, b *mShare) int { return a.seq - b.seq })
		sh := l[r.n(len(l))]
		files, parts := r.files(), r.n(32)
		do(fmt.Sprintf("upload through the link of %s to %s: %+v", r.ids[sh.by], r.show(sh.node), files), func(m *model) {
			m.ownOnly = !sh.viaAdmin
			m.upload(sh.by, "", sh.node, files, core.ConflictRename, true)
			m.ownOnly = false
		}, func() error {
			v, err := r.Files.SysPrincipalFor(ctx, sh.by)
			if err != nil {
				return err
			}
			v.OwnAccessOnly = !sh.viaAdmin
			_, err = r.sendUpload(core.UploadActor{P: v, ShareID: sh.id}, sh.node, files, core.ConflictRename, parts)
			return err
		})
	case k < 90:
		if group == r.m.everyone && r.n(2) == 0 {
			group = r.groups[len(r.groups)-1]
		}
		if r.n(3) == 0 {
			boss("remove "+r.ids[other]+" from "+r.ids[group], func(m *model) {
				switch {
				case m.groups[group][other] != "":
				case group == m.everyone || m.roleGroups[m.users[other].role][group] != "":
					refuse(core.ErrConflict)
				default:
					refuse(core.ErrNotFound)
				}
				delete(m.groups[group], other)
			}, func() error { return r.Users.RemoveMember(ctx, r.boss, group, other) })
			return
		}
		boss(fmt.Sprintf("make %s %s of %s", r.ids[other], member, r.ids[group]), func(m *model) { m.groups[group][other] = member },
			func() error { return r.Users.SetMember(ctx, r.boss, group, other, member) })
	case k < 91:
		if group == r.m.everyone {
			return
		}
		if r.m.roleGroups[r.role][group] != "" && r.n(2) == 0 {
			boss("take the role out of "+r.ids[group], func(m *model) { delete(m.roleGroups[r.role], group) },
				func() error { return r.Users.RemoveRoleGroup(ctx, r.boss, r.role, group) })
			return
		}
		boss(fmt.Sprintf("make the role %s of %s", member, r.ids[group]), func(m *model) { m.roleGroups[r.role][group] = member },
			func() error { _, err := r.Users.SetRoleGroup(ctx, r.boss, r.role, group, member); return err })
	case k < 93:
		to := []string{"member", "guest", r.role, "admin", "member"}[r.n(5)]
		base := core.Role(to)
		if to == r.role {
			base = core.RoleMember
		}
		boss("give "+r.ids[other]+" the role "+to, func(m *model) {
			u := m.users[other]
			for id, sp := range m.spaces {
				if sp.owner == other && base == core.RoleGuest {
					if len(sp.root.kids) > 0 {
						refuse(core.ErrConflict)
					}
					delete(m.nodes, sp.root.id)
					delete(m.spaces, id)
				}
			}
			u.role, u.base = to, base
		}, func() error { _, err := r.Users.Update(ctx, r.boss, other, core.UserUpdate{RoleID: &to}); return err })
	case k < 95:
		boss("disable "+r.ids[other], func(m *model) { m.users[other].disabled = true },
			func() error { return r.Users.SetStatus(ctx, r.boss, other, core.UserDisabled) })
	case k < 96:
		to := ""
		if r.n(3) > 0 {
			if to = r.people[r.n(len(r.people))]; to == other {
				return
			}
		}
		name := r.ids[other]
		boss("delete "+name+" and give the files to "+r.ids[to], func(m *model) { m.deleteUser(other, to) }, func() error {
			err := r.Users.Delete(ctx, r.boss, other, to)
			if err == nil {
				r.people = slices.DeleteFunc(r.people, func(x string) bool { return x == other })
				r.made++
				r.later = append(r.later, fmt.Sprintf("%.3s%d", name, r.made))
			}
			return err
		})
	case k < 97:
		if group == r.m.everyone || r.n(2) == 0 {
			return
		}
		boss("delete the group "+r.ids[group], func(m *model) {
			for id, sp := range m.spaces {
				if sp.group == group {
					for _, n := range sorted(sp.root.kids) {
						m.drop(n)
					}
					for sid, x := range m.shares {
						if x.node == sp.root.id {
							delete(m.shares, sid)
						}
					}
					delete(m.nodes, sp.root.id)
					delete(m.spaces, id)
				}
			}
			delete(m.groups, group)
			delete(m.roleGroups[r.role], group)
			for _, n := range m.nodes {
				delete(n.grants, "group:"+group)
			}
		}, func() error {
			err := r.Users.DeleteGroup(ctx, r.boss, group)
			if err == nil {
				r.groups = slices.DeleteFunc(r.groups, func(x string) bool { return x == group })
				r.made++
				r.laterGroup = append(r.laterGroup, fmt.Sprintf("Team %d", r.made))
			}
			return err
		})
	case k < 98:
		role := []string{"member", "guest", r.role}[r.n(3)]
		access := []string{"none", "view", "edit", "manage"}[r.n(4)]
		boss("the public workspace for "+role+": "+access, func(m *model) { m.workspace[role] = access }, func() error {
			_, err := r.Users.SetWorkspace(ctx, r.boss, core.WorkspaceInput{Access: map[string]string{role: access}})
			return err
		})
	case k < 99:
		on := !r.m.adminAll
		boss(fmt.Sprintf("administrators open everything: %v", on), func(m *model) { m.adminAll = on },
			func() error { r.set("auth.admin_can_access_files", on); return nil })
	default:
		q := []int64{0, 20, 60, 200}[r.n(4)]
		boss(fmt.Sprintf("quota of %s: %d", r.ids[other], q), func(m *model) { m.users[other].quota = q },
			func() error {
				_, err := r.Users.Update(ctx, r.boss, other, core.UserUpdate{QuotaBytes: core.Some(q)})
				return err
			})
	}
}

// catchUp replaces deleted accounts and groups, and takes over the ids of new
// links and spaces.
func (r *runner) catchUp() {
	if r.later != nil || r.laterGroup != nil {
		for _, id := range r.orphans() {
			r.left[id] = true
		}
	}
	if s := r.m.shares["?"]; s != nil {
		delete(r.m.shares, "?")
		r.made++
		s.seq = r.made
		r.m.shares[s.id] = s
	}
	r.syncSpaces()
	for _, n := range r.later {
		r.addUser(n, core.RoleMember, "")
	}
	for _, n := range r.laterGroup {
		r.addGroup(n)
	}
	r.later, r.laterGroup = nil, nil
}
