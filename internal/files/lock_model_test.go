package files

import (
	"fmt"
	"math/rand/v2"
	"os"
	"strconv"
	"strings"
	"testing"

	"fileparcel/internal/core"
)

// lockModel drives the service with random operations and knows what every
// blob contains and every lock's password.
type lockModel struct {
	*lockEnv
	r       *rand.Rand
	content map[string]string // blob id → content
	pw      map[string]string // lock id → password
	knows   *user             // a session that enters every password
	other   *user             // the same administrator, without any password
	log     []string
	seen    map[string]int
}

func (m *lockModel) failf(format string, args ...any) {
	m.t.Helper()
	m.t.Log("the last operations:\n\t" + strings.Join(m.log[max(0, len(m.log)-25):], "\n\t"))
	m.t.Fatalf(format, args...)
}

func (m *lockModel) ids(q string, args ...any) []string {
	m.t.Helper()
	rows, err := m.db.Query(m.ctx, q, args...)
	if err != nil {
		m.t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			m.t.Fatal(err)
		}
		out = append(out, s)
	}
	return out
}

func (m *lockModel) pick(l []string) string {
	if len(l) == 0 {
		return "none"
	}
	return l[m.r.IntN(len(l))]
}

// some picks one item, sometimes two.
func (m *lockModel) some(l []string) []string {
	out := []string{m.pick(l)}
	if m.r.IntN(3) == 0 {
		out = append(out, m.pick(l))
	}
	return dedupe(out)
}

// check compares the whole database with the model: the invariants of the
// keys, the accounting, that every password opens its lock and every version
// has its content — and that without the passwords exactly the unlocked ones
// can be read.
func (m *lockModel) check() {
	m.t.Helper()
	m.checkInvariant()
	for what, q := range map[string]string{
		"space with a wrong total": `SELECT COUNT(*) FROM spaces s WHERE used_bytes <>
			COALESCE((SELECT SUM(v.size) FROM file_versions v JOIN nodes n ON n.id = v.node_id WHERE n.space_id = s.id), 0)`,
		"account with a wrong total": `SELECT COUNT(*) FROM users u WHERE shared_used_bytes <>
			COALESCE((SELECT SUM(v.size) FROM file_versions v WHERE v.charged_to = u.id), 0)`,
		"version nobody or the wrong one pays for": `SELECT COUNT(*) FROM file_versions v JOIN nodes n ON n.id = v.node_id
			JOIN spaces s ON s.id = n.space_id WHERE (s.kind = 'group') <> (v.charged_to IS NOT NULL)`,
	} {
		if n := m.count(q); n != 0 {
			m.failf("%d × %s", n, what)
		}
	}
	for _, l := range m.ids(`SELECT id FROM node_locks`) {
		if _, err := m.svc.OpenNodeLock(m.ctx, m.knows.Principal, m.lockedNode(l), m.pw[l]); err != nil {
			m.failf("the password of %s does not open it: %v", l, err)
		}
	}
	for _, v := range m.ids(`SELECT v.id || ' ' || v.node_id || ' ' || v.blob_id || ' ' || (n.lock_id IS NOT NULL)
		FROM file_versions v JOIN nodes n ON n.id = v.node_id`) {
		f := strings.Fields(v)
		_, r, err := m.svc.Open(m.ctx, m.knows.Principal, f[1], f[0])
		if err != nil {
			m.failf("version %s of %s is lost: %v", f[0], f[1], err)
		}
		b := make([]byte, 200)
		n, _ := r.Read(b)
		r.Close()
		if string(b[:n]) != m.content[f[2]] {
			m.failf("%s contains %q, want %q", f[1], b[:n], m.content[f[2]])
		}
		if _, r, err = m.svc.Open(m.ctx, m.other.Principal, f[1], f[0]); err == nil {
			r.Close()
		}
		if (f[3] == "1") != (code(err) == "node_locked") {
			m.failf("%s (locked: %s) without a password: %v", f[1], f[3], err)
		}
	}
}

func (m *lockModel) lockedNode(lock string) string {
	return m.pick(m.ids(`SELECT node_id FROM node_locks WHERE id = ?`, lock))
}

// step runs one random operation as p.
func (m *lockModel) step(i int, p *user) (op string, err error) {
	live := m.ids(`SELECT id FROM nodes WHERE trashed_at IS NULL AND parent_id IS NOT NULL`)
	dirs := m.ids(`SELECT id FROM nodes WHERE trashed_at IS NULL AND kind = 'folder'`)
	trash := m.ids(`SELECT id FROM nodes WHERE trashed_at IS NOT NULL`)
	locks := m.ids(`SELECT id FROM node_locks`)
	policy := []core.ConflictPolicy{core.ConflictFail, core.ConflictRename, core.ConflictReplace, core.ConflictSkip}[m.r.IntN(4)]
	name := fmt.Sprintf("n%d", m.r.IntN(5))
	switch k := m.r.IntN(20); {
	case k < 5:
		data := fmt.Sprintf("s%d-%d", i, m.r.IntN(1000))
		w, err := m.store.Create(m.ctx)
		if err != nil {
			m.t.Fatal(err)
		}
		_, _ = w.Write([]byte(data))
		info, err := w.Commit(m.ctx)
		if err != nil {
			m.t.Fatal(err)
		}
		m.content[info.ID] = data
		rel := name + ".txt"
		if m.r.IntN(4) == 0 {
			rel = fmt.Sprintf("d%d/%s", m.r.IntN(3), rel)
		}
		_, err = m.svc.CommitFile(m.ctx, p.Principal, m.pick(dirs), rel, info, core.FileMeta{}, policy)
		return "upload", err
	case k < 7:
		_, err = m.svc.Mkdir(m.ctx, p.Principal, m.pick(dirs), fmt.Sprintf("d%d", m.r.IntN(3)))
		return "mkdir", err
	case k < 9:
		pw := fmt.Sprintf("harbour-%d-violet", i)
		n, err := m.svc.SetNodeLock(m.ctx, p.Principal, m.pick(live), core.LockInput{Password: core.Secret(pw)})
		if err == nil {
			m.pw[n.LockID] = pw
		}
		return "lock", err
	case k == 9:
		l := m.pick(locks)
		_, err = m.svc.RemoveNodeLock(m.ctx, p.Principal, m.lockedNode(l), m.pw[l])
		return "unlock", err
	case k == 10 && m.r.IntN(2) == 0:
		l := m.pick(locks)
		_, err = m.svc.OpenNodeLock(m.ctx, p.Principal, m.lockedNode(l), m.pw[l])
		return "open", err
	case k == 10:
		l, pw := m.pick(locks), fmt.Sprintf("changed-%d-violet", i)
		_, err = m.svc.UpdateNodeLock(m.ctx, p.Principal, m.lockedNode(l), core.LockUpdate{Password: core.Secret(m.pw[l]), NewPassword: core.Secret(pw)})
		if err == nil {
			m.pw[l] = pw
		}
		return "new password", err
	case k < 13:
		_, err = m.svc.Move(m.ctx, p.Principal, m.some(live), m.pick(dirs), policy)
		return "move", err
	case k < 15:
		if len(live) > 120 { // copies of copies
			return "", nil
		}
		_, err = m.svc.Copy(m.ctx, p.Principal, m.some(live), m.pick(dirs), policy)
		return "copy", err
	case k == 15:
		return "trash", m.svc.Trash(m.ctx, p.Principal, m.some(live))
	case k == 16:
		_, err = m.svc.Restore(m.ctx, p.Principal, m.some(trash))
		return "restore", err
	case k == 17:
		return "purge", m.svc.Purge(m.ctx, p.Principal, m.some(trash))
	case k == 18:
		v := m.pick(m.ids(`SELECT id FROM file_versions`))
		_, err = m.svc.RestoreVersion(m.ctx, p.Principal, m.pick(m.ids(`SELECT node_id FROM file_versions WHERE id = ?`, v)), v)
		return "restore version", err
	}
	switch m.r.IntN(4) {
	case 0, 1:
		_, err = m.svc.Rename(m.ctx, p.Principal, m.pick(live), name+".md")
		return "rename", err
	case 2:
		m.svc.ForgetLocks(p.Principal)
		return "close all", nil
	}
	return "rotate keys", m.keys.RotateKEK(m.ctx, []string{core.KEKBlob, core.KEKField}[m.r.IntN(2)], func(int64, int64) {})
}

// TestLockModel runs random operations of members, group managers and
// administrators on personal and group spaces and compares the outcome with
// a model after each one. FP_LOCK_SEEDS runs more than the few seeds of a
// normal run ("20" or, starting at 100, "20@100").
func TestLockModel(t *testing.T) {
	seeds, from := 4, 0
	if s := os.Getenv("FP_LOCK_SEEDS"); s != "" {
		n, f, _ := strings.Cut(s, "@")
		seeds, _ = strconv.Atoi(n)
		from, _ = strconv.Atoi(f)
	}
	seen := map[string]int{}
	for seed := from; seed < from+seeds; seed++ {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			e := newLockEnv(t)
			e.settings.set(settingVersionsKeep, 3)
			ann := session(e.user("ann", core.RoleMember), "ses_a")
			bob := session(e.user("bob", core.RoleMember), "ses_b")
			zed := session(e.user("zed", core.RoleAdmin), "ses_z")
			m := &lockModel{lockEnv: e, r: rand.New(rand.NewPCG(uint64(seed), 7)), content: map[string]string{},
				pw: map[string]string{}, knows: session(zed, "ses_k"), other: session(zed, "ses_o"), seen: seen}
			one, _, _ := e.group("One")
			two, _, _ := e.group("Two")
			e.member(one, ann, core.GroupRoleManager)
			e.member(one, bob, core.GroupRoleMember)
			e.member(two, bob, core.GroupRoleManager)
			who := []*user{ann, ann, bob, bob, zed, m.knows, m.knows}
			for i := range 150 {
				p := who[m.r.IntN(len(who))]
				e.clock.Advance(1e6)
				op, err := m.step(i, p)
				if op == "" {
					continue
				}
				c := code(err)
				m.log = append(m.log, fmt.Sprintf("%s: %s: %v", p.SessionID, op, err))
				if err == nil {
					seen[op]++
				}
				switch c {
				case "", "node_locked", "conflict", "not_found", "forbidden", "invalid", "validation", "quota_exceeded", "too_large":
				default:
					m.failf("%s: %v", op, err)
				}
				m.check()
			}
		})
	}
	t.Log("succeeded:", seen)
	for _, op := range []string{"upload", "lock", "unlock", "new password", "move", "copy", "restore", "purge", "restore version", "rotate keys"} {
		if seen[op] == 0 {
			t.Errorf("no %q succeeded: the test does not cover it", op)
		}
	}
}
