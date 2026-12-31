package wire

// A model of what the documentation promises (DESIGN §6, §6b, §6c, §7.9,
// §8.1), as plain maps in memory. TestModel runs random operations of several
// people against the model and the real services and compares the two after
// each one.

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"slices"
	"strings"

	"fileparcel/internal/core"
	"fileparcel/internal/names"
)

type mVersion struct {
	data  string
	payer string // group spaces: the account that pays ("" = nobody); personal spaces: ""
}

type mGrant struct {
	level core.Perm
	until int64 // step at which it expires, 0 = never
}

type mNode struct {
	id        string
	seq       int // order of creation
	space     *mSpace
	parent    *mNode
	kids      map[*mNode]bool
	name      string
	dir       bool
	versions  []mVersion // oldest first, the last one is current
	trashed   bool
	trashRoot bool
	trashedBy string
	lock      string // the password on this very item
	lockID    int
	stars     map[string]bool
	grants    map[string]mGrant // "user:…", "group:…", "role:…"
}

type mSpace struct {
	id, owner, group string
	root             *mNode
}

type mUser struct {
	name     string
	role     string // built-in role or custom role id
	base     core.Role
	disabled bool
	quota    int64
}

type mShare struct {
	id, token string
	seq       int
	node      string
	by        string
	request   bool
	upload    bool
	viaAdmin  bool
	disabled  bool
	until     int64
	max, used int
}

type model struct {
	step       int64
	users      map[string]*mUser
	groups     map[string]map[string]string // group id → user id → manager|member
	roleGroups map[string]map[string]string // role id → group id → manager|member
	everyone   string                       // the group of the public workspace
	workspace  map[string]string            // role → none|view|edit|manage
	adminAll   bool
	keep       int
	spaces     map[string]*mSpace
	nodes      map[string]*mNode
	fresh      []*mNode // created by the operation under way: no id yet
	shares     map[string]*mShare
	open       map[string]map[int]bool // session → locks it has open
	nextLock   int
	nextSeq    int
	ownOnly    bool // a link not made with the administrators' access to everything is being used
}

// merr is a refusal the documentation asks for.
type merr string

func refuse(code *core.Error) { panic(merr(code.Code)) }

// try runs one operation on a copy of the model: a refused operation changes
// nothing.
func (m *model) try(fn func(m *model)) (after *model, code string) {
	c := m.clone()
	defer func() {
		if r := recover(); r != nil {
			e, ok := r.(merr)
			if !ok {
				panic(r)
			}
			after, code = m, string(e)
		}
	}()
	fn(c)
	return c, ""
}

func (m *model) clone() *model {
	c := *m
	c.fresh = nil
	c.users = map[string]*mUser{}
	for k, u := range m.users {
		v := *u
		c.users[k] = &v
	}
	deep := func(in map[string]map[string]string) map[string]map[string]string {
		out := map[string]map[string]string{}
		for k, v := range in {
			out[k] = maps.Clone(v)
		}
		return out
	}
	c.groups, c.roleGroups = deep(m.groups), deep(m.roleGroups)
	c.workspace = maps.Clone(m.workspace)
	c.shares = map[string]*mShare{}
	for k, s := range m.shares {
		v := *s
		c.shares[k] = &v
	}
	c.open = map[string]map[int]bool{}
	for k, v := range m.open {
		c.open[k] = maps.Clone(v)
	}
	c.spaces, c.nodes = map[string]*mSpace{}, map[string]*mNode{}
	var copyNode func(n *mNode, sp *mSpace, parent *mNode) *mNode
	copyNode = func(n *mNode, sp *mSpace, parent *mNode) *mNode {
		v := *n
		v.space, v.parent, v.kids = sp, parent, map[*mNode]bool{}
		v.versions, v.stars, v.grants = slices.Clone(n.versions), maps.Clone(n.stars), maps.Clone(n.grants)
		for k := range n.kids {
			v.kids[copyNode(k, sp, &v)] = true
		}
		c.nodes[v.id] = &v
		return &v
	}
	for id, s := range m.spaces {
		v := *s
		c.spaces[id] = &v
		v2 := c.spaces[id]
		v2.root = copyNode(s.root, v2, nil)
	}
	return &c
}

// ---------- the tree ----------

func (n *mNode) key() string { return names.Key(n.name) }

func (n *mNode) child(key string) *mNode {
	for k := range n.kids {
		if !k.trashed && k.key() == key {
			return k
		}
	}
	return nil
}

// within reports whether n is a or below it.
func (n *mNode) within(a *mNode) bool {
	for ; n != nil; n = n.parent {
		if n == a {
			return true
		}
	}
	return false
}

func (n *mNode) depth() (d int) {
	for ; n.parent != nil; n = n.parent {
		d++
	}
	return d
}

func (n *mNode) path() string {
	if n.parent == nil {
		return "/" + n.space.id
	}
	return n.parent.path() + "/" + n.name
}

// walk visits n and everything below it that pass accepts (n itself always).
func (n *mNode) walk(pass func(*mNode) bool, fn func(*mNode)) {
	fn(n)
	for _, k := range sorted(n.kids) {
		if pass == nil || pass(k) {
			k.walk(pass, fn)
		}
	}
}

func sorted(kids map[*mNode]bool) []*mNode {
	out := slices.Collect(maps.Keys(kids))
	slices.SortFunc(out, func(a, b *mNode) int { return cmp.Compare(a.seq, b.seq) })
	return out
}

func live(n *mNode) bool { return !n.trashed }

func (n *mNode) attach(p *mNode) {
	if n.parent != nil {
		delete(n.parent.kids, n)
	}
	n.parent = p
	p.kids[n] = true
	n.walk(nil, func(k *mNode) { k.space = p.space })
}

func (m *model) create(p *mNode, name string, dir bool) *mNode {
	m.nextSeq++
	n := &mNode{seq: m.nextSeq, space: p.space, name: name, dir: dir, kids: map[*mNode]bool{}, stars: map[string]bool{}, grants: map[string]mGrant{}}
	n.attach(p)
	m.fresh = append(m.fresh, n)
	return n
}

func (n *mNode) current() mVersion { return n.versions[len(n.versions)-1] }

// freeName is the first "name (n)" that nothing live in p has.
func freeName(p *mNode, name string, dir bool) string {
	for i := 1; ; i++ {
		if c := names.Numbered(name, i, dir); p.child(names.Key(c)) == nil {
			return c
		}
	}
}

// ---------- locks ----------

// locked returns the item whose password covers n.
func (n *mNode) locked() *mNode {
	for ; n != nil; n = n.parent {
		if n.lock != "" {
			return n
		}
	}
	return nil
}

func (m *model) isOpen(ses string, n *mNode) bool {
	l := n.locked()
	return l == nil || m.open[ses][l.lockID]
}

// ---------- rights ----------

var rank = map[string]core.Perm{"manager": core.PermManage, "member": core.PermEdit, "viewer": core.PermView,
	"manage": core.PermManage, "edit": core.PermEdit, "view": core.PermView}

// inGroup is the best membership of uid in a group: direct, through the role
// or as everyone in the public workspace.
func (m *model) inGroup(uid, group string) core.Perm {
	u := m.users[uid]
	best := max(rank[m.groups[group][uid]], rank[m.roleGroups[u.role][group]])
	if group == m.everyone {
		a, ok := m.workspace[u.role]
		if !ok {
			a = m.workspace[string(u.base)]
		}
		best = max(best, rank[a])
	}
	return best
}

func (m *model) spacePerm(uid string, s *mSpace) core.Perm {
	if s.owner != "" {
		if s.owner == uid {
			return core.PermOwner
		}
		return core.PermNone
	}
	return m.inGroup(uid, s.group)
}

// granted is the best valid grant to uid on n itself.
func (m *model) granted(uid string, n *mNode) (best core.Perm) {
	for who, g := range n.grants {
		if g.until != 0 && g.until <= m.step {
			continue
		}
		kind, id, _ := strings.Cut(who, ":")
		if kind == "user" && id == uid || kind == "group" && m.inGroup(uid, id) > 0 || kind == "role" && m.users[uid].role == id {
			best = max(best, g.level)
		}
	}
	return best
}

func (m *model) isAdmin(uid string) bool {
	return m.users[uid].base == core.RoleAdmin || m.users[uid].base == core.RoleOwner
}

func (m *model) ownPerm(uid string, n *mNode) core.Perm {
	p := m.spacePerm(uid, n.space)
	for a := n; a != nil; a = a.parent {
		p = max(p, m.granted(uid, a))
	}
	return p
}

func (m *model) perm(uid string, n *mNode) core.Perm {
	p := m.ownPerm(uid, n)
	if m.adminAll && !m.ownOnly && m.isAdmin(uid) {
		p = max(p, core.PermManage)
	}
	return p
}

type lockRule int

const (
	needOpen lockRule = iota
	itemOnly          // the locked item itself needs no password
	anyLock
)

// may is what every operation asks first.
func (m *model) may(uid, ses, id string, need core.Perm, trash bool, rule lockRule) *mNode {
	n := m.nodes[id]
	if n == nil {
		refuse(core.ErrNotFound)
	}
	p := m.perm(uid, n)
	switch {
	case p == core.PermNone:
		refuse(core.ErrNotFound)
	case p < need:
		refuse(core.ErrForbidden)
	case rule != anyLock && !(rule == itemOnly && n.lock != "") && !m.isOpen(ses, n):
		refuse(core.ErrNodeLocked)
	case n.trashed && (!trash || p < core.PermEdit):
		refuse(core.ErrNotFound)
	}
	return n
}

// fullRights is what purging, locking and taking out of a space need.
func fullRights(s *mSpace) core.Perm {
	if s.owner != "" {
		return core.PermOwner
	}
	return core.PermManage
}

// ---------- storage ----------

func (s *mSpace) used() (total int64) {
	s.root.walk(nil, func(n *mNode) {
		for _, v := range n.versions {
			total += int64(len(v.data))
		}
	})
	return total
}

func (m *model) sharedUsed(uid string) (total int64) {
	for _, s := range m.spaces {
		if s.group != "" {
			s.root.walk(nil, func(n *mNode) {
				for _, v := range n.versions {
					if v.payer == uid {
						total += int64(len(v.data))
					}
				}
			})
		}
	}
	return total
}

func (m *model) usage(uid string) int64 {
	total := m.sharedUsed(uid)
	for _, s := range m.spaces {
		if s.owner == uid {
			total += s.used()
		}
	}
	return total
}

func payerOf(uid string, s *mSpace) string {
	if s.owner != "" {
		return s.owner
	}
	return uid
}

// checkQuota refuses to add bytes that whoever pays has no room for.
func (m *model) checkQuota(uid string, s *mSpace, added int64) {
	u := m.users[payerOf(uid, s)]
	if u == nil || u.quota == 0 || added == 0 && s.owner != "" {
		return
	}
	if m.usage(payerOf(uid, s)) > u.quota {
		refuse(core.ErrQuota)
	}
}

func (m *model) version(uid string, s *mSpace, data string) mVersion {
	if s.owner != "" {
		return mVersion{data: data}
	}
	return mVersion{data: data, payer: uid}
}

func (m *model) addVersion(n *mNode, v mVersion) {
	n.versions = append(n.versions, v)
	if len(n.versions) > m.keep {
		n.versions = slices.Clone(n.versions[len(n.versions)-m.keep:])
	}
}

// ---------- operations ----------

func cleanName(s string) string {
	nfc, _, err := names.Clean(s)
	if err != nil {
		refuse(core.ErrInvalid)
	}
	return nfc
}

func (m *model) mkdir(uid, ses, parent, name string) {
	name = cleanName(name)
	p := m.may(uid, ses, parent, core.PermEdit, false, needOpen)
	if !p.dir {
		refuse(core.ErrInvalid)
	}
	if p.child(names.Key(name)) != nil {
		refuse(core.ErrConflict)
	}
	m.create(p, name, true)
}

func (m *model) rename(uid, ses, id, name string) {
	name = cleanName(name)
	n := m.may(uid, ses, id, core.PermEdit, false, itemOnly)
	if n.parent == nil {
		refuse(core.ErrForbidden)
	}
	if c := n.parent.child(names.Key(name)); c != nil && c != n {
		refuse(core.ErrConflict)
	}
	n.name = name
}

// folder is where the folders of an uploaded path lead to. A file in the way
// is left alone: "name (1)" is used.
func (m *model) folder(p *mNode, segs []string, visitor bool) *mNode {
	for _, s := range segs {
		for i := 0; ; i++ {
			name := names.Numbered(s, i, true)
			c := p.child(names.Key(name))
			if c == nil {
				p = m.create(p, name, true)
				break
			}
			if c.dir && !(visitor && c.locked() != nil) {
				p = c
				break
			}
		}
	}
	return p
}

type mFile struct {
	path string
	data string
	dir  bool
}

// peek is folder without creating anything: nil when it does not exist yet.
// A locked folder on the way needs its password.
func (m *model) peek(ses string, p *mNode, segs []string) *mNode {
	for _, s := range segs {
		for i := 0; ; i++ {
			c := p.child(names.Key(names.Numbered(s, i, true)))
			if c == nil {
				return nil
			}
			if c.dir {
				p = c
				break
			}
		}
		if !m.isOpen(ses, p) {
			refuse(core.ErrNodeLocked)
		}
	}
	return p
}

// upload stores a whole upload, one file after the other. It returns what
// becomes of each entry: committed, skipped or failed.
func (m *model) upload(uid, ses, dest string, files []mFile, c core.ConflictPolicy, visitor bool) (states []string) {
	d := m.may(uid, ses, dest, core.PermEdit, false, needOpen)
	if !d.dir {
		refuse(core.ErrInvalid)
	}
	states = make([]string, len(files))
	paths := make([][]string, len(files))
	var need int64
	for i, f := range files {
		segs, err := names.SplitRelPath(f.path)
		if err != nil {
			refuse(core.ErrInvalid)
		}
		paths[i] = segs
	}
	for i, f := range files {
		segs := paths[i]
		if visitor {
			need += int64(len(f.data))
			continue
		}
		if f.dir {
			m.peek(ses, d, segs)
			continue
		}
		var t *mNode
		if in := m.peek(ses, d, segs[:len(segs)-1]); in != nil {
			t = in.child(names.Key(segs[len(segs)-1]))
		}
		switch {
		case t != nil && c == core.ConflictFail:
			refuse(core.ErrConflict)
		case t != nil && c == core.ConflictSkip:
			states[i] = core.UploadSkipped
			continue
		case t != nil && c == core.ConflictReplace && !m.isOpen(ses, t):
			refuse(core.ErrNodeLocked)
		}
		need += int64(len(f.data))
	}
	if u := m.users[payerOf(uid, d.space)]; u.quota > 0 && need > 0 && m.usage(payerOf(uid, d.space))+need > u.quota {
		refuse(core.ErrQuota)
	}
	mine := map[*mNode]bool{} // where the files of this upload went
	for i, f := range files {
		if f.dir || states[i] != "" {
			continue
		}
		segs := paths[i]
		p := m.folder(d, segs[:len(segs)-1], visitor)
		name := segs[len(segs)-1]
		t := p.child(names.Key(name))
		states[i] = core.UploadCommitted
		v := m.version(uid, p.space, f.data)
		policy := c
		if t != nil && mine[t] && (c == core.ConflictReplace || c == core.ConflictSkip) {
			policy = core.ConflictRename // what was in the folder before is what the policy is about
		}
		if t != nil {
			switch policy {
			case core.ConflictFail:
				states[i] = core.UploadFailed
				continue
			case core.ConflictSkip:
				states[i] = core.UploadSkipped
				continue
			case core.ConflictReplace:
				if t.dir {
					states[i] = core.UploadFailed
					continue
				}
				mine[t] = true
				if t.locked() != nil || t.current().data != f.data {
					m.addVersion(t, v)
				}
				continue
			}
			name = freeName(p, name, false)
		}
		n := m.create(p, name, false)
		n.versions = []mVersion{v}
		mine[n] = true
	}
	var dirs [][]string // created last, in the order of their paths
	for i, f := range files {
		if f.dir {
			dirs = append(dirs, paths[i])
			states[i] = core.UploadCommitted
		}
	}
	slices.SortFunc(dirs, func(a, b []string) int { return cmp.Compare(strings.Join(a, "/"), strings.Join(b, "/")) })
	for _, p := range dirs {
		m.folder(d, p, visitor)
	}
	return states
}

// outermost drops what lies inside another item of the list, and doubles.
func (m *model) outermost(list []string) (out []string) {
	for i, id := range list {
		if slices.Contains(list[:i], id) {
			continue
		}
		n := m.nodes[id]
		inner := n != nil && n.parent != nil && slices.ContainsFunc(list, func(o string) bool { return m.nodes[o] != nil && n.parent.within(m.nodes[o]) })
		if !inner {
			out = append(out, id)
		}
	}
	return out
}

func (m *model) dest(uid, ses, id string) *mNode {
	d := m.may(uid, ses, id, core.PermEdit, false, needOpen)
	if !d.dir {
		refuse(core.ErrInvalid)
	}
	return d
}

func (m *model) move(uid, ses string, list []string, dest string, c core.ConflictPolicy) {
	d := m.dest(uid, ses, dest)
	for _, id := range m.outermost(list) {
		n := m.may(uid, ses, id, core.PermEdit, false, itemOnly)
		if n.parent == nil {
			refuse(core.ErrForbidden)
		}
		if d.within(n) {
			refuse(core.ErrInvalid)
		}
		from, cross := n.space, n.space != d.space
		if !cross && m.perm(uid, n) < core.PermManage && m.perm(uid, d) > m.perm(uid, n) {
			refuse(core.ErrForbidden) // nobody gains rights by moving
		}
		if cross && m.perm(uid, n) < fullRights(from) {
			refuse(core.ErrForbidden)
		}
		if n.parent == d {
			continue
		}
		name := n.name
		if t := d.child(n.key()); t != nil {
			switch c {
			case core.ConflictFail:
				refuse(core.ErrConflict)
			case core.ConflictSkip:
				continue
			case core.ConflictReplace:
				if t.dir || n.dir {
					refuse(core.ErrConflict)
				}
				m.trashOne(uid, t)
			default:
				name = freeName(d, n.name, n.dir)
			}
		}
		if cross {
			// What was deleted from the folder stays in the old space.
			if n.dir {
				var stay []*mNode
				n.walk(live, func(k *mNode) {
					for _, t := range sorted(k.kids) {
						if t.trashed && (t.locked() == nil || t.locked() == n.parent.locked()) {
							stay = append(stay, t)
						}
					}
				})
				for _, t := range stay {
					t.attach(n.parent)
				}
			}
			shared, locked := false, false
			n.walk(nil, func(k *mNode) {
				for _, g := range k.grants {
					shared = shared || g.until == 0 || g.until > m.step
				}
				for _, s := range m.shares {
					shared = shared || s.node == k.id && !s.disabled && (s.until == 0 || s.until > m.step)
				}
				locked = locked || k.lock != ""
			})
			if shared && m.perm(uid, d) < core.PermManage || locked && m.perm(uid, d) < fullRights(d.space) {
				refuse(core.ErrForbidden)
			}
			var bytes int64
			n.walk(nil, func(k *mNode) {
				for i := range k.versions {
					bytes += int64(len(k.versions[i].data))
					switch {
					case d.space.owner != "":
						k.versions[i].payer = ""
					case from.owner != "":
						k.versions[i].payer = from.owner
					}
				}
			})
			if d.space.owner != "" && bytes > 0 {
				u := m.users[d.space.owner]
				if u.quota > 0 && m.usage(d.space.owner)+bytes > u.quota {
					refuse(core.ErrQuota)
				}
			}
		}
		if d.locked() != nil && n.locked() != d.locked() {
			n.walk(nil, func(k *mNode) {
				if k.lock != "" {
					refuse(core.ErrConflict) // locks never nest
				}
			})
		}
		n.name = name
		n.attach(d)
	}
}

func (m *model) copy(uid, ses string, list []string, dest string, c core.ConflictPolicy) {
	d := m.dest(uid, ses, dest)
	for _, id := range m.outermost(list) {
		n := m.may(uid, ses, id, core.PermView, false, needOpen)
		if d.within(n) {
			refuse(core.ErrInvalid)
		}
		n.walk(live, func(k *mNode) {
			if !m.isOpen(ses, k) {
				refuse(core.ErrNodeLocked)
			}
		})
		name := n.name
		if t := d.child(n.key()); t != nil {
			switch c {
			case core.ConflictFail:
				refuse(core.ErrConflict)
			case core.ConflictSkip:
				continue
			case core.ConflictReplace:
				if t.dir || n.dir {
					refuse(core.ErrConflict)
				}
				if t == n {
					continue
				}
				if !m.isOpen(ses, t) {
					refuse(core.ErrNodeLocked)
				}
				m.addVersion(t, m.version(uid, d.space, n.current().data))
				m.checkQuota(uid, d.space, int64(len(n.current().data)))
				continue
			default:
				name = freeName(d, n.name, n.dir)
			}
		}
		var bytes int64
		var dup func(n, p *mNode, name string)
		dup = func(n, p *mNode, name string) {
			k := m.create(p, name, n.dir)
			if !n.dir {
				k.versions = []mVersion{m.version(uid, d.space, n.current().data)}
				bytes += int64(len(n.current().data))
				return
			}
			for _, c := range sorted(n.kids) {
				if !c.trashed && c != k {
					dup(c, k, c.name)
				}
			}
		}
		dup(n, d, name)
		m.checkQuota(uid, d.space, bytes)
	}
}

func (m *model) trashOne(uid string, n *mNode) {
	n.walk(live, func(k *mNode) { k.trashed, k.trashRoot, k.trashedBy = true, k == n, uid })
}

func (m *model) trash(uid, ses string, list []string) {
	for _, id := range m.outermost(list) {
		n := m.may(uid, ses, id, core.PermEdit, true, itemOnly)
		if n.trashed {
			continue
		}
		if n.parent == nil {
			refuse(core.ErrForbidden)
		}
		m.trashOne(uid, n)
	}
}

func (m *model) restore(uid, ses string, list []string) {
	list = slices.Clone(list)
	depth := map[string]int{}
	for _, id := range list {
		if n := m.nodes[id]; n != nil {
			depth[id] = n.depth()
		}
	}
	slices.SortStableFunc(list, func(a, b string) int { return cmp.Compare(depth[a], depth[b]) })
	for _, id := range list {
		n := m.may(uid, ses, id, core.PermEdit, true, itemOnly)
		if !n.trashed {
			continue
		}
		p := n.parent
		if p.trashed {
			if n.lock == "" && n.locked() != nil {
				refuse(core.ErrConflict)
			}
			p = n.space.root
			if m.perm(uid, p) < core.PermEdit {
				refuse(core.ErrForbidden)
			}
		}
		if p.child(n.key()) != nil {
			n.name = freeName(p, n.name, n.dir)
		}
		n.walk(func(k *mNode) bool { return k.trashed && !k.trashRoot }, func(k *mNode) { k.trashed, k.trashRoot, k.trashedBy = false, false, "" })
		n.attach(p)
	}
}

func (m *model) drop(n *mNode) {
	delete(n.parent.kids, n)
	n.walk(nil, func(k *mNode) {
		delete(m.nodes, k.id)
		for id, s := range m.shares {
			if s.node == k.id {
				delete(m.shares, id)
			}
		}
	})
}

func (m *model) purge(uid, ses string, list []string) {
	for _, id := range list {
		n := m.may(uid, ses, id, core.PermEdit, true, anyLock)
		if m.perm(uid, n) < fullRights(n.space) {
			refuse(core.ErrForbidden)
		}
		if !n.trashed {
			refuse(core.ErrInvalid)
		}
	}
	for _, id := range list {
		if n := m.nodes[id]; n != nil {
			m.drop(n)
		}
	}
}

func (m *model) emptyTrash(uid string) {
	for _, s := range m.spaces {
		if s.owner == uid || s.group != "" && m.inGroup(uid, s.group) == core.PermManage {
			var roots []*mNode
			s.root.walk(nil, func(n *mNode) {
				if n.trashRoot {
					roots = append(roots, n)
				}
			})
			for _, n := range roots {
				if m.nodes[n.id] != nil {
					m.drop(n)
				}
			}
		}
	}
}

// restoreVersion brings version i back: it moves to the top.
func (m *model) restoreVersion(uid, ses, id string, i int) {
	n := m.may(uid, ses, id, core.PermEdit, false, needOpen)
	if n.dir {
		refuse(core.ErrInvalid)
	}
	v := n.versions[i]
	n.versions = append(slices.Delete(slices.Clone(n.versions), i, i+1), v)
}

func (m *model) mayLock(uid string, n *mNode) {
	if m.perm(uid, n) < fullRights(n.space) {
		refuse(core.ErrForbidden)
	}
}

func (m *model) setLock(uid, ses, id, pw string) {
	n := m.may(uid, ses, id, core.PermManage, false, anyLock)
	m.mayLock(uid, n)
	if n.parent == nil {
		refuse(core.ErrInvalid)
	}
	if n.locked() != nil {
		refuse(core.ErrConflict)
	}
	n.walk(nil, func(k *mNode) {
		if k.lock != "" {
			refuse(core.ErrConflict)
		}
	})
	m.nextLock++
	n.lock, n.lockID = pw, m.nextLock
	m.openFor(ses, n)
}

func (m *model) openFor(ses string, n *mNode) {
	if m.open[ses] == nil {
		m.open[ses] = map[int]bool{}
	}
	m.open[ses][n.lockID] = true
}

func (m *model) openLock(uid, ses, id string) {
	n := m.may(uid, ses, id, core.PermView, true, anyLock).locked()
	if n == nil {
		refuse(core.ErrNotFound)
	}
	m.openFor(ses, n)
}

func (m *model) closeLock(uid, ses, id string) {
	n := m.may(uid, ses, id, core.PermView, true, anyLock).locked()
	if n == nil {
		refuse(core.ErrNotFound)
	}
	delete(m.open[ses], n.lockID)
}

// changeLock sets a new password, or takes it off (pw = "").
func (m *model) changeLock(uid, ses, id, pw string) {
	n := m.may(uid, ses, id, core.PermManage, true, anyLock)
	if n.locked() == nil {
		refuse(core.ErrNotFound)
	}
	if n.lock == "" {
		refuse(core.ErrConflict)
	}
	m.mayLock(uid, n)
	n.lock = pw
	for _, o := range m.open {
		delete(o, n.lockID)
	}
	if pw != "" {
		m.openFor(ses, n)
	}
}

func (m *model) grant(uid, ses, id, who string, level core.Perm, until int64) {
	n := m.may(uid, ses, id, core.PermManage, false, itemOnly)
	kind, sub, _ := strings.Cut(who, ":")
	if kind == "user" && sub == uid {
		refuse(core.ErrInvalid)
	}
	// Whoever has the right only for a time cannot give it to a group or role
	// of their own for longer.
	mine := kind == "group" && m.inGroup(uid, sub) > 0 || kind == "role" && m.users[uid].role == sub
	if mine && !(m.adminAll && m.isAdmin(uid)) && m.spacePerm(uid, n.space) < level {
		limit := int64(-1) // no access of that level at all
		for a := n; a != nil; a = a.parent {
			for w, g := range a.grants {
				k, s, _ := strings.Cut(w, ":")
				hits := k == "user" && s == uid || k == "group" && m.inGroup(uid, s) > 0 || k == "role" && m.users[uid].role == s
				if !hits || g.level < level || g.until != 0 && g.until <= m.step {
					continue
				}
				if g.until == 0 || limit == 0 {
					limit = 0
				} else {
					limit = max(limit, g.until)
				}
			}
		}
		if limit != 0 && (until == 0 || until > limit) {
			refuse(core.ErrInvalid)
		}
	}
	n.grants[who] = mGrant{level: level, until: until}
}

func (m *model) ungrant(uid, ses, id, who string) {
	n := m.may(uid, ses, id, core.PermManage, false, itemOnly)
	if g, ok := n.grants[who]; !ok || g.until != 0 && g.until <= m.step {
		refuse(core.ErrNotFound)
	}
	delete(n.grants, who)
}

// works reports whether a link opens now.
func (m *model) works(s *mShare) bool {
	n, by := m.nodes[s.node], m.users[s.by]
	if n == nil || n.trashed || n.locked() != nil || by == nil || by.disabled || s.disabled ||
		s.until != 0 && s.until <= m.step || s.max > 0 && s.used >= s.max {
		return false
	}
	need := core.PermView
	if s.request {
		need = core.PermEdit
	}
	return m.sharePerm(s) >= need
}

// sharePerm is what the visitors of a link can do at most: what its creator can.
func (m *model) sharePerm(s *mShare) core.Perm {
	if s.viaAdmin {
		return m.perm(s.by, m.nodes[s.node])
	}
	return m.ownPerm(s.by, m.nodes[s.node])
}

// deleteUser removes an account; to != "" gets its files.
func (m *model) deleteUser(uid, to string) {
	u := m.users[uid]
	var src, dst *mSpace
	for _, s := range m.spaces {
		if s.owner == uid {
			src = s
		}
		if s.owner == to && to != "" {
			dst = s
		}
	}
	if to != "" && dst == nil {
		refuse(core.ErrInvalid)
	}
	if to != "" && src != nil && len(src.root.kids) > 0 {
		name := "From " + u.name
		if dst.root.child(names.Key(name)) != nil {
			name = freeName(dst.root, name, true)
		}
		f := m.create(dst.root, name, true)
		for _, k := range sorted(src.root.kids) {
			k.attach(f)
		}
	}
	if src != nil {
		for _, k := range sorted(src.root.kids) {
			m.drop(k)
		}
		delete(m.nodes, src.root.id)
		delete(m.spaces, src.id)
	}
	for id, s := range m.shares {
		if s.by == uid {
			delete(m.shares, id)
		}
	}
	for _, g := range m.groups {
		delete(g, uid)
	}
	for _, n := range m.nodes {
		delete(n.grants, "user:"+uid)
		delete(n.stars, uid)
		for i := range n.versions {
			if n.versions[i].payer == uid {
				n.versions[i].payer = ""
			}
		}
		if n.trashedBy == uid {
			n.trashedBy = ""
		}
	}
	delete(m.users, uid)
}

// hashOf is the content hash of data (DESIGN §7.3).
func hashOf(data string) string {
	h := sha256.New()
	if data != "" {
		s := sha256.Sum256([]byte(data))
		h.Write(s[:])
	}
	return "fp1:" + hex.EncodeToString(h.Sum(nil))
}
