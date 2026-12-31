package wire

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"fileparcel/internal/core"
	"fileparcel/internal/crypt"
	"fileparcel/internal/names"
)

type stepClock struct{ ms atomic.Int64 }

func (c *stepClock) Now() time.Time { return time.UnixMilli(c.ms.Load()).UTC() }

var modelStart = time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)

// at is the time of a step.
func at(step int64) time.Time { return modelStart.Add(time.Duration(step) * time.Second) }

// mOp is one random operation: the numbers choose the actor, the operation
// and its arguments among what exists at that moment, so that a sequence can
// be shortened and replayed.
type mOp [12]uint32

// difference is what a run ended with.
type difference struct{ msg string }

type runner struct {
	*storeEnv
	clock             *stepClock
	m                 *model
	log               []string
	people            []string // user ids, in order of creation
	groups            []string
	role              string
	boss              *core.Principal
	op                mOp
	next              int
	made              int
	seen              map[string]int
	multi             bool
	ids               map[string]string // id → short name for the log
	left              map[string]bool   // blobs of deleted accounts and groups: the daily cleanup removes them
	later, laterGroup []string          // accounts and groups to create in place of deleted ones
}

func (r *runner) failf(format string, a ...any) {
	panic(difference{fmt.Sprintf(format, a...)})
}

func (r *runner) check(err error) {
	if err != nil {
		r.failf("%v", err)
	}
}

// n takes the next number of the operation, below k.
func (r *runner) n(k int) int {
	v := r.op[r.next%len(r.op)] ^ uint32(r.next/len(r.op)*7919)
	r.next++
	return int(v % uint32(k))
}

func newRunner(t *testing.T, multi bool, seen map[string]int) *runner {
	e := newStoreEnv(t)
	r := &runner{storeEnv: e, clock: &stepClock{}, seen: seen, multi: multi, left: map[string]bool{}, ids: map[string]string{}}
	r.clock.ms.Store(modelStart.UnixMilli())
	e.Env.Clock = r.clock
	r.boss = core.SystemPrincipal(core.ViaOffline)
	r.set("storage.versions_keep", 3)
	r.set("storage.fsync", false)
	r.m = &model{users: map[string]*mUser{}, groups: map[string]map[string]string{}, roleGroups: map[string]map[string]string{},
		workspace: map[string]string{"owner": "manage", "admin": "manage", "member": "edit", "guest": "view"}, adminAll: true, keep: 3,
		spaces: map[string]*mSpace{}, nodes: map[string]*mNode{}, shares: map[string]*mShare{}, open: map[string]map[int]bool{}}
	r.m.everyone = r.str(`SELECT id FROM groups WHERE everyone = 1`)
	r.groups = append(r.groups, r.m.everyone)
	r.ids[r.m.everyone] = "Public"
	r.m.groups[r.m.everyone] = map[string]string{}
	role, err := e.Users.CreateRole(r.ctx, r.boss, core.RoleDefInput{Name: "Crew", Base: core.RoleMember,
		Permissions: &[]core.Capability{core.CapShareLinks, core.CapShareRequests}})
	r.check(err)
	r.role = role.ID
	r.m.roleGroups[r.role] = map[string]string{}
	r.syncSpaces()
	r.addUser("ann", core.RoleMember, "")
	r.addGroup("One")
	r.check(e.Users.SetMember(r.ctx, r.boss, r.groups[1], r.people[0], "manager"))
	r.m.groups[r.groups[1]][r.people[0]] = "manager"
	if multi {
		r.addUser("bob", core.RoleMember, "")
		r.addUser("cho", core.RoleMember, r.role)
		r.addUser("gus", core.RoleGuest, "")
		r.addUser("zoe", core.RoleAdmin, "")
		r.addGroup("Two")
	}
	return r
}

func (r *runner) set(key string, v any) {
	raw, _ := json.Marshal(v)
	_, err := r.Settings.Set(r.ctx, r.boss, map[string]json.RawMessage{key: raw})
	r.check(err)
}

func (r *runner) str(q string, a ...any) (s string) {
	if err := r.DB.QueryRow(r.ctx, q, a...).Scan(&s); err != nil {
		r.failf("%s: %v", q, err)
	}
	return s
}

func (r *runner) addUser(name string, base core.Role, role string) {
	in := core.NewUser{Username: name, RoleID: role}
	if role == "" {
		in.Role, role = base, string(base)
	}
	u, err := r.Users.Create(r.ctx, r.boss, in)
	r.check(err)
	r.m.users[u.ID] = &mUser{name: name, role: role, base: base}
	r.people = append(r.people, u.ID)
	r.ids[u.ID] = name
	r.syncSpaces()
}

func (r *runner) addGroup(name string) {
	g, err := r.Users.CreateGroup(r.ctx, r.boss, core.GroupInput{Name: name})
	r.check(err)
	r.m.groups[g.ID] = map[string]string{}
	r.groups = append(r.groups, g.ID)
	r.ids[g.ID] = name
	r.syncSpaces()
}

// syncSpaces gives the model the spaces that came with an account or a group.
func (r *runner) syncSpaces() {
	rows, err := r.DB.Query(r.ctx, `SELECT s.id, COALESCE(s.owner_user_id, ''), COALESCE(s.group_id, ''), n.id, n.name FROM spaces s
		JOIN nodes n ON n.space_id = s.id AND n.parent_id IS NULL`)
	r.check(err)
	defer rows.Close()
	for rows.Next() {
		s := &mSpace{}
		var root, name string
		r.check(rows.Scan(&s.id, &s.owner, &s.group, &root, &name))
		if r.m.spaces[s.id] != nil {
			continue
		}
		r.m.nextSeq++
		s.root = &mNode{id: root, seq: r.m.nextSeq, space: s, name: name, dir: true, kids: map[*mNode]bool{}, stars: map[string]bool{}, grants: map[string]mGrant{}}
		r.m.spaces[s.id], r.m.nodes[root] = s, s.root
		r.ids[root] = "root of " + r.ids[s.owner+s.group]
	}
	r.check(rows.Err())
}

func (r *runner) who(uid string, ses int) *core.Principal {
	p, err := r.Files.SysPrincipalFor(r.ctx, uid)
	r.check(err)
	p.Via, p.SessionID = core.ViaSession, r.session(uid, ses)
	return p
}

func (r *runner) session(uid string, i int) string { return fmt.Sprintf("ses_%s_%d", uid, i) }

func codeOf(err error) string {
	if err == nil {
		return ""
	}
	if e := core.AsError(err); e != nil {
		return e.Code
	}
	return "internal: " + err.Error()
}

// all returns the ids of the nodes that match, oldest first.
func (r *runner) all(match func(*mNode) bool) []string {
	var l []*mNode
	for _, n := range r.m.nodes {
		if match(n) {
			l = append(l, n)
		}
	}
	slices.SortFunc(l, func(a, b *mNode) int { return a.seq - b.seq })
	out := make([]string, len(l))
	for i, n := range l {
		out[i] = n.id
	}
	return out
}

func (r *runner) pick(l []string) string {
	i := r.n(1 << 16)
	if len(l) == 0 {
		return "nod_none"
	}
	return l[i%len(l)]
}

func (r *runner) some(l []string) (out []string) {
	k := []int{1, 1, 1, 2, 3}[r.n(5)]
	for range k {
		out = append(out, r.pick(l))
	}
	return out
}

func (r *runner) show(ids ...string) string {
	var out []string
	for _, id := range ids {
		if n := r.m.nodes[id]; n != nil {
			s := "#" + strconv.Itoa(n.seq) + " " + n.path()
			s = strings.ReplaceAll(s, n.space.id, r.ids[n.space.owner+n.space.group])
			if n.trashed {
				s += " (trash)"
			}
			out = append(out, s)
		} else {
			out = append(out, "?")
		}
	}
	return strings.Join(out, ", ")
}

var modelNames = []string{"a.txt", "a.txt", "A.TXT", "a (1).txt", "a (1).txt", "A (2).txt", "a (1) (1).txt", "b", "b", "B", "b (1)", "b (1)", "b (2)", "é.txt", "e\u0301.txt", "É.TXT",
	"straße", "STRASSE", " a.txt ", ".bashrc", "x.", strings.Repeat("l", 250) + ".txt", strings.Repeat("L", 251) + ".tx", "a", "a (1)", "c.tar.gz"}
var modelBad = []string{"", "..", "x/y", "a\u202e"}
var modelData = []string{"", "one", "two", "three", "a longer content", "one"}
var policies = []core.ConflictPolicy{core.ConflictFail, core.ConflictRename, core.ConflictReplace, core.ConflictSkip}

func (r *runner) name() string {
	if r.n(40) == 0 {
		return modelBad[r.n(len(modelBad))]
	}
	return modelNames[r.n(len(modelNames))]
}

func (r *runner) files() (out []mFile) {
	k := []int{1, 1, 2, 3, 5}[r.n(5)]
	for range k {
		var segs []string
		for range []int{0, 0, 1, 1, 2}[r.n(5)] {
			segs = append(segs, []string{"a", "b", "B", "b (1)", "a.txt", "d", "a (1).txt"}[r.n(7)])
		}
		segs = append(segs, strings.Trim(modelNames[r.n(len(modelNames))], " "))
		f := mFile{path: strings.Join(segs, "/"), data: modelData[r.n(len(modelData))]}
		if r.n(3) == 0 {
			r.made++
			f.data = fmt.Sprintf("content %d", r.made)
		}
		if r.n(7) == 0 {
			f.dir, f.data = true, ""
		}
		out = append(out, f)
	}
	return out
}

// sendUpload sends files as the web page does and returns what became of each.
func (r *runner) sendUpload(a core.UploadActor, dest string, files []mFile, c core.ConflictPolicy, parts int) ([]string, error) {
	in := core.BatchInput{FolderID: dest, Conflict: c}
	for i, f := range files {
		k := core.UploadKindFile
		if f.dir {
			k = core.UploadKindDir
		}
		in.Files = append(in.Files, core.UploadFileInput{ClientRef: strconv.Itoa(i), RelPath: f.path, Size: int64(len(f.data)), Kind: k})
	}
	b, err := r.Uploads.CreateBatch(r.ctx, a, in)
	if err != nil {
		return nil, err
	}
	for i, f := range files {
		if f.dir || b.Files[i].State == core.UploadSkipped {
			continue
		}
		sum := sha256.Sum256([]byte(f.data))
		if parts>>i&1 == 1 && f.data != "" {
			err = r.Uploads.PutPart(r.ctx, a, b.Files[i].ID, 0, strings.NewReader(f.data), int64(len(f.data)), sum[:])
			if err == nil {
				_, err = r.Uploads.CompleteFile(r.ctx, a, b.Files[i].ID)
			}
		} else {
			_, err = r.Uploads.PutSmall(r.ctx, a, b.ID, strconv.Itoa(i), strings.NewReader(f.data), int64(len(f.data)), sum[:])
		}
		if c := codeOf(err); c != "" && c != "conflict" {
			_ = r.Uploads.AbortBatch(r.ctx, a, b.ID)
			return nil, fmt.Errorf("file %d: %w", i, err)
		}
	}
	if _, err := r.Uploads.CompleteBatch(r.ctx, a, b.ID); err != nil {
		return nil, err
	}
	b, err = r.Uploads.GetBatch(r.ctx, a, b.ID)
	if err != nil {
		return nil, err
	}
	if b.State != core.BatchDone || b.ReservedBytes != 0 {
		r.failf("the upload is %s and holds %d bytes", b.State, b.ReservedBytes)
	}
	states := make([]string, len(files))
	for i := range files {
		states[i] = b.Files[i].State
	}
	return states, nil
}

// step runs one operation on both sides.
func (r *runner) step(op mOp) {
	r.op, r.next = op, 0
	r.m.step++
	r.clock.ms.Store(at(r.m.step).UnixMilli())
	uid := r.people[r.n(len(r.people))]
	if r.m.users[uid].disabled {
		if r.n(3) > 0 {
			r.check(r.Users.SetStatus(r.ctx, r.boss, uid, core.UserActive))
			r.m.users[uid].disabled = false
			r.note("enable "+r.ids[uid], "")
		}
		return
	}
	ses := r.n(2)
	p, s := r.who(uid, ses), r.session(uid, ses)
	anyNode := r.all(func(n *mNode) bool { return n.parent != nil })
	alive := r.all(func(n *mNode) bool { return n.parent != nil && !n.trashed })
	files := r.all(func(n *mNode) bool { return !n.dir && !n.trashed })
	dirs := r.all(func(n *mNode) bool { return n.dir && !n.trashed })
	trash := r.all(func(n *mNode) bool { return n.trashed })
	locks := r.all(func(n *mNode) bool { return n.lock != "" })
	if r.n(30) == 0 {
		alive, dirs, files = anyNode, anyNode, anyNode
	}
	if r.n(6) > 0 { // mostly what this person can do something with
		mine := func(l []string) []string {
			return slices.DeleteFunc(slices.Clone(l), func(id string) bool { return r.m.perm(uid, r.m.nodes[id]) < core.PermEdit })
		}
		alive, files, dirs, trash, locks = mine(alive), mine(files), mine(dirs), mine(trash), mine(locks)
	}
	c := policies[r.n(4)]
	var what, want string
	var err error
	after := r.m
	do := func(desc string, model func(*model), real func() error) {
		what = desc
		after, want = r.m.try(model)
		err = real()
	}
	ctx := r.ctx
	k := r.n(100)
	if r.multi && k >= 62 {
		r.manage(k, uid, s, p, alive, dirs, do)
		if what == "" {
			return
		}
	} else {
		if !r.multi {
			k = k * 62 / 100
		}
		switch {
		case k < 14:
			d, l, parts := r.pick(dirs), r.files(), r.n(32)
			var wantStates, got []string
			do(fmt.Sprintf("upload %s into %s: %+v", c, r.show(d), l), func(m *model) { wantStates = m.upload(uid, s, d, l, c, false) },
				func() (err error) { got, err = r.sendUpload(core.UploadActor{P: p}, d, l, c, parts); return err })
			if err == nil && want == "" && !slices.Equal(got, wantStates) {
				r.failf("%s: the files are %q, want %q", what, got, wantStates)
			}
		case k < 18:
			d, name := r.pick(dirs), r.name()
			do(fmt.Sprintf("mkdir %q in %s", name, r.show(d)), func(m *model) { m.mkdir(uid, s, d, name) },
				func() error { _, err := r.Files.Mkdir(ctx, p, d, name); return err })
		case k < 22:
			id, name := r.pick(alive), r.name()
			do(fmt.Sprintf("rename %s to %q", r.show(id), name), func(m *model) { m.rename(uid, s, id, name) },
				func() error { _, err := r.Files.Rename(ctx, p, id, name); return err })
		case k < 29:
			l, d := r.some(alive), r.pick(dirs)
			do(fmt.Sprintf("move %s: %s to %s", c, r.show(l...), r.show(d)), func(m *model) { m.move(uid, s, l, d, c) },
				func() error { _, err := r.Files.Move(ctx, p, l, d, c); return err })
		case k < 34:
			l, d := r.some(alive), r.pick(dirs)
			if len(r.m.nodes) > 90 {
				return
			}
			do(fmt.Sprintf("copy %s: %s to %s", c, r.show(l...), r.show(d)), func(m *model) { m.copy(uid, s, l, d, c) },
				func() error { _, err := r.Files.Copy(ctx, p, l, d, c); return err })
		case k < 39:
			l := r.some(alive)
			do("trash "+r.show(l...), func(m *model) { m.trash(uid, s, l) }, func() error { return r.Files.Trash(ctx, p, l) })
		case k < 44:
			l := r.some(trash)
			do("restore "+r.show(l...), func(m *model) { m.restore(uid, s, l) },
				func() error { _, err := r.Files.Restore(ctx, p, l); return err })
		case k < 47:
			l := r.some(trash)
			do("purge "+r.show(l...), func(m *model) { m.purge(uid, s, l) }, func() error { return r.Files.Purge(ctx, p, l) })
		case k < 48:
			do("empty the trash", func(m *model) { m.emptyTrash(uid) }, func() error { return r.Files.EmptyTrash(ctx, p) })
		case k < 51:
			id := r.pick(files)
			i := 0
			ver := "ver_none"
			if n := r.m.nodes[id]; n != nil && !n.dir {
				i = r.n(len(n.versions))
				ver = r.str(`SELECT id FROM file_versions WHERE node_id = ? ORDER BY rowid LIMIT 1 OFFSET ?`, id, i)
			}
			if ver == "ver_none" {
				return
			}
			do(fmt.Sprintf("restore version %d of %s", i, r.show(id)), func(m *model) { m.restoreVersion(uid, s, id, i) },
				func() error { _, err := r.Files.RestoreVersion(ctx, p, id, ver); return err })
		case k < 53:
			id, on := r.pick(alive), r.n(4) > 0
			do(fmt.Sprintf("star %v %s", on, r.show(id)), func(m *model) {
				if on {
					m.may(uid, s, id, core.PermView, false, itemOnly).stars[uid] = true
					return
				}
				n := m.nodes[id]
				if n == nil || m.perm(uid, n) == core.PermNone {
					refuse(core.ErrNotFound)
				}
				delete(n.stars, uid)
			}, func() error { return r.Files.Star(ctx, p, id, on) })
		case k < 56:
			id := r.pick(alive)
			r.made++
			pw := fmt.Sprintf("harbour-%d-violet", r.made)
			do("lock "+r.show(id), func(m *model) { m.setLock(uid, s, id, pw) },
				func() error {
					_, err := r.Files.(core.FileLocks).SetNodeLock(ctx, p, id, core.LockInput{Password: core.Secret(pw)})
					return err
				})
		case k < 62:
			id := r.pick(locks)
			if id == "nod_none" {
				return
			}
			fl, pw := r.Files.(core.FileLocks), core.Secret(r.m.nodes[id].lock)
			if r.n(5) == 0 { // through something inside it
				id = r.pick(r.all(func(n *mNode) bool { return n.within(r.m.nodes[id]) }))
			}
			switch r.n(6) {
			case 0, 1:
				do("open "+r.show(id), func(m *model) { m.openLock(uid, s, id) },
					func() error { _, err := fl.OpenNodeLock(ctx, p, id, pw.Reveal()); return err })
			case 2:
				do("close "+r.show(id), func(m *model) { m.closeLock(uid, s, id) }, func() error { return fl.CloseNodeLock(ctx, p, id) })
			case 3:
				r.made++
				next := fmt.Sprintf("changed-%d-violet", r.made)
				do("new password for "+r.show(id), func(m *model) { m.changeLock(uid, s, id, next) },
					func() error {
						_, err := fl.UpdateNodeLock(ctx, p, id, core.LockUpdate{Password: pw, NewPassword: core.Secret(next)})
						return err
					})
			case 4:
				do("unlock "+r.show(id), func(m *model) { m.changeLock(uid, s, id, "") },
					func() error { _, err := fl.RemoveNodeLock(ctx, p, id, pw.Reveal()); return err })
			default:
				_, err := fl.OpenNodeLock(ctx, p, id, "wrong password")
				if err == nil {
					r.failf("a wrong password opens %s", r.show(id))
				}
				return
			}
		}
	}
	if what == "" {
		return
	}
	got := codeOf(err)
	r.note(r.ids[uid]+"/"+strconv.Itoa(ses)+": "+what, got)
	if got != want {
		r.failf("%s: %q (%v), want %q", what, got, err, want)
	}
	if err == nil {
		r.seen[strings.Fields(what)[0]]++
	}
	r.m = after
	r.sync()
	r.catchUp()
}

func (r *runner) note(what, code string) {
	r.log = append(r.log, fmt.Sprintf("%3d %s → %s", r.m.step, what, code))
}

// sync finds the ids of what the model has just created.
func (r *runner) sync() {
	for _, n := range r.m.fresh {
		if n.parent == nil || !n.parent.kids[n] {
			continue
		}
		rows, err := r.DB.Query(r.ctx, `SELECT id FROM nodes WHERE parent_id = ? AND name_key = ? AND trashed_at IS NULL`, n.parent.id, n.key())
		r.check(err)
		for rows.Next() {
			r.check(rows.Scan(&n.id))
		}
		rows.Close()
		if n.id == "" {
			r.failf("%s is missing", r.path(n))
		}
		r.m.nodes[n.id] = n
	}
	r.m.fresh = nil
}

func (r *runner) path(n *mNode) string {
	return strings.ReplaceAll(n.path(), n.space.id, r.ids[n.space.owner+n.space.group])
}

// compare compares everything that is stored with the model.
func (r *runner) compare() {
	type row struct {
		space, parent, kind, name, key string
		size                           int64
		trashed, root                  bool
		lock, hash                     string
	}
	rows, err := r.DB.Query(r.ctx, `SELECT n.id, n.space_id, COALESCE(n.parent_id, ''), n.kind, n.name, n.name_key, n.size,
		n.trashed_at IS NOT NULL, n.trash_root, COALESCE((SELECT node_id FROM node_locks l WHERE l.id = n.lock_id), n.lock_id, ''),
		COALESCE(n.content_hash, '') FROM nodes n`)
	r.check(err)
	have := map[string]row{}
	for rows.Next() {
		var id string
		var x row
		r.check(rows.Scan(&id, &x.space, &x.parent, &x.kind, &x.name, &x.key, &x.size, &x.trashed, &x.root, &x.lock, &x.hash))
		have[id] = x
	}
	rows.Close()
	vers := map[string][]mVersion{}
	rows, err = r.DB.Query(r.ctx, `SELECT v.node_id, v.size, COALESCE(v.content_hash, ''), COALESCE(v.charged_to, ''), v.id = n.version_id
		FROM file_versions v JOIN nodes n ON n.id = v.node_id ORDER BY v.rowid`)
	r.check(err)
	lastIsCurrent := map[string]bool{}
	for rows.Next() {
		var id string
		var size int64
		var v mVersion
		var cur bool
		r.check(rows.Scan(&id, &size, &v.data, &v.payer, &cur))
		v.data = fmt.Sprint(size, " ", v.data)
		vers[id] = append(vers[id], v)
		lastIsCurrent[id] = cur
	}
	rows.Close()
	for id, n := range r.m.nodes {
		x, ok := have[id]
		if !ok {
			r.failf("%s is gone", r.path(n))
		}
		w := row{space: n.space.id, kind: core.KindFolder, name: n.name, key: n.key(), trashed: n.trashed, root: n.trashRoot, hash: x.hash}
		if n.parent != nil {
			w.parent = n.parent.id
		}
		if l := n.locked(); l != nil {
			w.lock, w.hash = l.id, ""
		}
		if !n.dir {
			w.kind, w.size = core.KindFile, int64(len(n.current().data))
			if w.lock == "" {
				w.hash = hashOf(n.current().data)
			}
			if !lastIsCurrent[id] {
				r.failf("the newest version of %s is not the current one", r.path(n))
			}
			var l []mVersion
			for _, v := range n.versions {
				h := hashOf(v.data)
				if w.lock != "" {
					h = ""
				}
				l = append(l, mVersion{data: fmt.Sprint(len(v.data), " ", h), payer: v.payer})
			}
			if !slices.Equal(l, vers[id]) {
				r.failf("the versions of %s are %v, want %v", r.path(n), vers[id], l)
			}
		}
		if x != w {
			r.failf("%s is %+v, want %+v", r.path(n), x, w)
		}
	}
	if len(have) != len(r.m.nodes) {
		for id, x := range have {
			if r.m.nodes[id] == nil {
				r.failf("%d items instead of %d: what is %+v", len(have), len(r.m.nodes), x)
			}
		}
	}
	for _, s := range r.m.spaces {
		if got := r.str(`SELECT used_bytes FROM spaces WHERE id = ?`, s.id); got != fmt.Sprint(s.used()) {
			r.failf("space %s: %s bytes used, want %d", r.ids[s.owner+s.group], got, s.used())
		}
	}
	for uid := range r.m.users {
		u, err := r.Files.Usage(r.ctx, uid)
		r.check(err)
		if u.UsedBytes != r.m.usage(uid) || u.SharedBytes != r.m.sharedUsed(uid) || u.ReservedBytes != 0 {
			r.failf("usage of %s: %+v, want %d and %d in groups", r.ids[uid], u, r.m.usage(uid), r.m.sharedUsed(uid))
		}
	}
	// Every stored blob is used, and every used one is there.
	for _, id := range r.orphans() {
		if !r.left[id] {
			r.failf("nothing uses the blob %s", id)
		}
	}
	if got := r.str(`SELECT COUNT(*) FROM file_versions v JOIN blobs b ON b.id = v.blob_id WHERE b.state <> 'ready'`); got != "0" {
		r.failf("%s versions without a stored blob", got)
	}
	for _, s := range r.m.shares {
		_, _, err := r.Shares.Resolve(r.ctx, s.token)
		if (err == nil) != r.m.works(s) {
			r.failf("link %s of %s to %s: %v, want it to work: %v", s.id, r.ids[s.by], r.show(s.node), err, r.m.works(s))
		}
	}
}

func (r *runner) orphans() []string {
	return strings.Fields(r.storeEnv.list(`SELECT b.id FROM blobs b WHERE NOT EXISTS (SELECT 1 FROM file_versions v WHERE v.blob_id = b.id)
		AND NOT EXISTS (SELECT 1 FROM nodes n WHERE n.thumb_blob_id = b.id)
		AND NOT EXISTS (SELECT 1 FROM upload_files f JOIN upload_batches u ON u.id = f.batch_id WHERE f.blob_id = b.id AND f.state <> 'committed' AND u.state IN ('open', 'finalizing'))`))
}

func (r *runner) visible(uid, ses string, n *mNode) bool { return n.lock != "" || r.m.isOpen(ses, n) }

func (r *runner) list(what string, want []string, got []core.Node, err error, uid string) {
	r.check(err)
	var ids []string
	for _, n := range got {
		ids = append(ids, n.ID)
		if m := r.m.nodes[n.ID]; m != nil && n.Perm != r.m.perm(uid, m) {
			r.failf("%s shows %s with %q permission, want %q", what, r.show(n.ID), n.Perm, r.m.perm(uid, m))
		}
	}
	slices.Sort(ids)
	slices.Sort(want)
	if !slices.Equal(ids, want) {
		r.failf("%s of %s has %s, want %s", what, r.ids[uid], r.show(ids...), r.show(want...))
	}
}

// look compares what one person sees with what the rules say.
func (r *runner) look(uid string, ses int, term string) {
	m, s := r.m, r.session(uid, ses)
	if m.users[uid].disabled {
		return
	}
	p := r.who(uid, ses)
	q := core.PageReq{Limit: 500}
	for id, n := range m.nodes {
		perm := m.perm(uid, n)
		want := ""
		switch {
		case perm == core.PermNone:
			want = "not_found"
		case !r.visible(uid, s, n):
			want = "node_locked"
		case n.trashed && perm < core.PermEdit:
			want = "not_found"
		}
		got, err := r.Files.Get(r.ctx, p, id)
		if codeOf(err) != want {
			r.failf("%s looks at %s: %v, want %q", r.ids[uid], r.show(id), err, want)
		}
		if err == nil && (got.Perm != perm || got.Starred != n.stars[uid]) {
			r.failf("%s has %q permission on %s (star %v), want %q (%v)", r.ids[uid], got.Perm, r.show(id), got.Starred, perm, n.stars[uid])
		}
		if perm > 0 && !m.isOpen(s, n) {
			want = "node_locked"
		}
		if n.dir {
			page, err := r.Files.List(r.ctx, p, id, core.ListQuery{PageReq: q})
			if codeOf(err) != want {
				r.failf("%s lists %s: %v, want %q", r.ids[uid], r.show(id), err, want)
			}
			if err != nil {
				continue
			}
			var kids []string
			var bytes int64
			for k := range n.kids {
				if (k.trashed == n.trashed && !k.trashRoot) && r.visible(uid, s, k) {
					kids = append(kids, k.id)
				}
			}
			n.walk(func(k *mNode) bool { return k.trashed == n.trashed && !k.trashRoot }, func(k *mNode) {
				if !k.dir {
					bytes += int64(len(k.current().data))
				}
			})
			r.list("the folder "+r.show(id), kids, page.Items, nil, uid)
			st, err := r.Files.Stats(r.ctx, p, id)
			if err != nil || st.Bytes != bytes {
				r.failf("%s holds %+v (%v), want %d bytes", r.show(id), st, err, bytes)
			}
			continue
		}
		_, rd, err := r.Files.Open(r.ctx, p, id, "")
		if want == "" && n.trashed {
			if err == nil {
				rd.Close()
			}
			continue
		}
		if codeOf(err) != want {
			r.failf("%s opens %s: %v, want %q", r.ids[uid], r.show(id), err, want)
		}
		if err == nil {
			b, err := io.ReadAll(rd)
			rd.Close()
			if err != nil || string(b) != n.current().data {
				r.failf("%s contains %q (%v), want %q", r.show(id), b, err, n.current().data)
			}
			vs, err := r.Files.Versions(r.ctx, p, id)
			if err != nil || len(vs) != len(n.versions) {
				r.failf("%s has %d versions (%v), want %d", r.show(id), len(vs), err, len(n.versions))
			}
			for i, v := range vs {
				data := n.versions[len(vs)-1-i].data
				_, rd, err := r.Files.Open(r.ctx, p, id, v.ID)
				r.check(err)
				b, _ := io.ReadAll(rd)
				rd.Close()
				if !bytes.Equal(b, []byte(data)) {
					r.failf("version %d of %s contains %q, want %q", i, r.show(id), b, data)
				}
			}
		}
	}
	find := func(ok func(*mNode) bool) []string {
		return r.all(func(n *mNode) bool { return ok(n) && r.visible(uid, s, n) })
	}
	page, err := r.Files.Search(r.ctx, p, core.SearchQuery{PageReq: q, Q: term})
	r.list(fmt.Sprintf("the search for %q", term), find(func(n *mNode) bool {
		return n.parent != nil && !n.trashed && m.ownPerm(uid, n) > 0 && strings.Contains(n.key(), names.Key(strings.TrimSpace(term)))
	}), page.Items, err, uid)
	recent, err := r.Files.Recent(r.ctx, p, 200)
	r.list("the list of recent files", find(func(n *mNode) bool { return !n.dir && !n.trashed && m.ownPerm(uid, n) > 0 }), recent, err, uid)
	page, err = r.Files.Starred(r.ctx, p, core.ListQuery{PageReq: q})
	r.list("the list of favourites", find(func(n *mNode) bool { return !n.trashed && n.stars[uid] && m.perm(uid, n) > 0 }), page.Items, err, uid)
	page, err = r.Files.SharedWithMe(r.ctx, p, core.ListQuery{PageReq: q})
	r.list("the list of shared items", find(func(n *mNode) bool {
		return !n.trashed && m.granted(uid, n) > 0 && m.spacePerm(uid, n.space) == 0
	}), page.Items, err, uid)
	page, err = r.Files.ListTrash(r.ctx, p, core.ListQuery{PageReq: q})
	r.list("the trash", find(func(n *mNode) bool {
		return n.trashRoot && m.perm(uid, n) >= core.PermEdit && (m.spacePerm(uid, n.space) > 0 || n.trashedBy == uid)
	}), page.Items, err, uid)
}

// run runs a sequence and returns how it differed from the model ("" = not),
// with the operations up to then and their number.
func runModel(t *testing.T, ops []mOp, multi bool, seen map[string]int) (diff string, log []string, n int) {
	ok := t.Run("run", func(t *testing.T) {
		var r *runner
		defer func() {
			if x := recover(); x != nil {
				d, ok := x.(difference)
				if !ok {
					panic(x)
				}
				diff = d.msg
			}
			if r != nil {
				log = r.log
			}
		}()
		r = newRunner(t, multi, seen)
		for i, op := range ops {
			n = i + 1
			r.step(op)
			r.compare()
			r.next = 7
			term := []string{"a", "tx", "a (1)", "straß", "STRASSE", "É", ".TXT", "lll", "(", "b (", " a.t"}[r.n(11)]
			r.look(r.people[r.n(len(r.people))], r.n(2), term)
			if i%20 == 19 || i == len(ops)-1 {
				for _, u := range r.people {
					r.look(u, 0, "a")
					r.look(u, 1, "b")
				}
				r.disk()
			}
		}
	})
	if !ok && diff == "" {
		diff = "the test failed"
	}
	return diff, log, n
}

// disk compares the files of the blob store with the database.
func (r *runner) disk() {
	n := 0
	r.check(fsWalk(r.Env.Home.BlobsDir(), &n))
	if got := r.str(`SELECT COUNT(*) FROM blobs`); got != strconv.Itoa(n) {
		r.failf("%d files in the blob store, %s in the database", n, got)
	}
}

// fsWalk counts the files of the blob store.
func fsWalk(dir string, n *int) error {
	return filepath.WalkDir(dir, func(_ string, e fs.DirEntry, err error) error {
		if err == nil && !e.IsDir() && len(e.Name()) == 32 {
			*n++
		}
		return err
	})
}

func modelOps(seed uint64, steps int) []mOp {
	rnd := rand.New(rand.NewPCG(seed, 9))
	ops := make([]mOp, steps)
	for i := range ops {
		for j := range ops[i] {
			ops[i][j] = rnd.Uint32()
		}
	}
	return ops
}

// TestModel compares the services with the model over random operations: one
// person, then several. FP_MODEL runs other seeds: "seeds@first:steps", and
// FP_SHRINK=1 shortens a sequence that fails.
func TestModel(t *testing.T) {
	old := crypt.PasswordParams
	crypt.PasswordParams = crypt.Argon2Params{MemoryKiB: 64, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32}
	defer func() { crypt.PasswordParams = old }()
	seeds, first, steps := 1, 0, 40
	if s := os.Getenv("FP_MODEL"); s != "" {
		if _, err := fmt.Sscanf(s, "%d@%d:%d", &seeds, &first, &steps); err != nil {
			t.Fatal(err)
		}
	}
	for _, multi := range []bool{false, true} {
		name := "one"
		if multi {
			name = "several"
		}
		t.Run(name, func(t *testing.T) {
			seen := map[string]int{}
			for seed := first; seed < first+seeds; seed++ {
				ops := modelOps(uint64(seed), steps)
				diff, log, n := runModel(t, ops, multi, seen)
				if diff == "" {
					continue
				}
				if os.Getenv("FP_SHRINK") != "" {
					diff, log = shrink(t, ops[:n], multi, diff, log)
				}
				t.Errorf("seed %d: %s\n\t%s", seed, diff, strings.Join(log, "\n\t"))
			}
			t.Log("succeeded:", seen)
		})
	}
}

// kindOf tells one difference from another while shrinking.
func kindOf(diff string) string {
	var out []string
	for _, w := range strings.Fields(diff) {
		if strings.Trim(w, "abcdefghijklmnopqrstuvwxyz:,") == "" {
			out = append(out, w)
		}
	}
	return strings.Join(out[:min(len(out), 3)], " ")
}

// shrink leaves out operations as long as the same difference remains.
func shrink(t *testing.T, ops []mOp, multi bool, diff string, log []string) (string, []string) {
	kind := kindOf(diff)
	for size := len(ops) / 2; size > 0; size /= 2 {
		for from := 0; from < len(ops); {
			less := slices.Concat(ops[:from], ops[min(from+size, len(ops)):])
			if d, l, n := runModel(t, less, multi, map[string]int{}); d != "" && kindOf(d) == kind {
				ops, diff, log = less[:n], d, l
			} else {
				from += size
			}
		}
	}
	return diff, log
}
