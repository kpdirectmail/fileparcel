package files

import (
	"context"
	"crypto/ecdh"
	"crypto/hpke"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"

	"fileparcel/internal/core"
	"fileparcel/internal/crypt"
	"fileparcel/internal/db"
	"fileparcel/internal/ids"
)

// Password locks (DESIGN §7.9).
//
// A lock covers one file or folder and everything below it; locks never
// nest. nodes.lock_id names the lock of every covered node. Each lock has an
// X25519 key pair: the private key is sealed with a key derived from the
// password (argon2id) and then with the field KEK, so opening it takes both
// the password and the server's keys. The data key of every blob that a
// covered file uses is sealed to the public key (HPKE, table blob_locks), and
// the copy the server could open by itself (blobs.wrapped_dek) is emptied
// unless an unlocked file uses the same blob. Locking therefore rewrites no
// file data, and files can be added to a locked folder without the password.
//
// The invariant between nodes.lock_id, blob_locks and blobs.wrapped_dek is
// kept by syncLocks, which every write transaction runs before it commits
// for the blobs whose references changed.

// Limits of locks.
const (
	lockPasswordMin = 8
	lockPasswordMax = 256 // bytes
	lockHintMax     = 200 // characters
	// lockMaxOpen is how long an opened lock stays open at most, however
	// much it is used.
	lockMaxOpen = 12 * time.Hour
	// Wrong passwords: per lock and account, and per lock from all accounts.
	lockFailWindow  = 10 * time.Minute
	lockFailsMine   = 10
	lockFailsAll    = 50
	lockKDFPrefix   = "argon2id"
	lockSaltSize    = 16
	lockKeySize     = 32
	dekSize         = 32
	settingLockIdle = "storage.lock_idle_min"
)

// maxLockVersions bounds the stored versions a new password covers: they are
// re-keyed in one transaction on the single writer connection. (A variable
// for the tests.)
var maxLockVersions int64 = 20_000

// lockKEM is the KEM of sealed data keys; with HKDF-SHA256 and AES-256-GCM it
// makes the HPKE (RFC 9180) suite of sealBlobKey.
var lockKEM = hpke.DHKEM(ecdh.X25519())

// lockInfo binds a sealed data key to its lock and blob.
func lockInfo(lockID, blobID string) []byte {
	return []byte("fileparcel node lock v1|" + lockID + "|" + blobID)
}

func lockFieldAAD(lockID string) string { return "node_locks.private_key_enc|" + lockID }

func lockKeyAAD(lockID string) []byte { return []byte("fp-lock-key|" + lockID) }

// ---------- opened locks (memory only) ----------

// openLock is a lock whose password a session has entered.
type openLock struct {
	key   hpke.PrivateKey
	until time.Time // moves with every use
	hard  time.Time
}

type lockFails struct {
	n     int
	reset time.Time
}

// lockRing remembers which sessions have opened which locks, and counts
// wrong passwords. Nothing of it is ever written to disk: a restart closes
// every lock.
type lockRing struct {
	mu      sync.Mutex
	open    map[string]map[string]*openLock // holder → lock id
	fails   map[string]*lockFails
	tickets map[string]ticketHolder // archive ticket hash → holder
}

type ticketHolder struct {
	holder string
	until  time.Time
}

func newLockRing() *lockRing {
	return &lockRing{open: map[string]map[string]*openLock{}, fails: map[string]*lockFails{}, tickets: map[string]ticketHolder{}}
}

// lockHolder names what an opened lock belongs to: the browser session, the
// API token or, for the local CLI, the account it acts as. "" never holds
// one (public shares, jobs, the bare system principal).
func lockHolder(p *core.Principal) string {
	switch {
	case p == nil || p.Via == core.ViaShare || p.UserID == "":
		return ""
	case p.SessionID != "":
		return "ses:" + p.SessionID
	case p.TokenID != "":
		return "tok:" + p.TokenID
	case p.Via == core.ViaSocket || p.Via == core.ViaOffline:
		return string(p.Via) + ":" + p.UserID
	}
	return ""
}

// get returns the private key of a lock holder has open and until when, and
// keeps it open for another idle (0 = only look).
func (r *lockRing) get(holder, lockID string, now time.Time, idle time.Duration) (hpke.PrivateKey, time.Time, bool) {
	if holder == "" || lockID == "" {
		return nil, time.Time{}, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	l := r.open[holder][lockID]
	if l == nil {
		return nil, time.Time{}, false
	}
	if !now.Before(l.until) || !now.Before(l.hard) {
		r.dropLocked(holder, lockID)
		return nil, time.Time{}, false
	}
	if u := now.Add(idle); u.After(l.until) {
		l.until = u
	}
	if l.until.After(l.hard) {
		l.until = l.hard
	}
	return l.key, l.until, true
}

func (r *lockRing) put(holder, lockID string, key hpke.PrivateKey, now time.Time, idle time.Duration) time.Time {
	if holder == "" {
		return time.Time{}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sweepLocked(now)
	m := r.open[holder]
	if m == nil {
		m = map[string]*openLock{}
		r.open[holder] = m
	}
	l := &openLock{key: key, until: now.Add(idle), hard: now.Add(lockMaxOpen)}
	m[lockID] = l
	return l.until
}

func (r *lockRing) dropLocked(holder, lockID string) {
	if m := r.open[holder]; m != nil {
		delete(m, lockID)
		if len(m) == 0 {
			delete(r.open, holder)
		}
	}
}

func (r *lockRing) drop(holder, lockID string) {
	r.mu.Lock()
	r.dropLocked(holder, lockID)
	r.mu.Unlock()
}

// dropLock closes a lock for every session (its password changed or it is gone).
func (r *lockRing) dropLock(lockID string) {
	r.mu.Lock()
	for h := range r.open {
		r.dropLocked(h, lockID)
	}
	r.mu.Unlock()
}

func (r *lockRing) dropHolder(holder string) {
	r.mu.Lock()
	delete(r.open, holder)
	r.mu.Unlock()
}

// openIDs lists the locks holder has open.
func (r *lockRing) openIDs(holder string, now time.Time) []string {
	if holder == "" {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for id, l := range r.open[holder] {
		if now.Before(l.until) && now.Before(l.hard) {
			out = append(out, id)
		}
	}
	return out
}

// keys returns the private keys of the locks holder has open.
func (r *lockRing) keys(holder string, now time.Time) map[string]hpke.PrivateKey {
	out := map[string]hpke.PrivateKey{}
	if holder == "" {
		return out
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, l := range r.open[holder] {
		if now.Before(l.until) && now.Before(l.hard) {
			out[id] = l.key
		}
	}
	return out
}

func (r *lockRing) sweepLocked(now time.Time) {
	for h, m := range r.open {
		for id, l := range m {
			if !now.Before(l.until) || !now.Before(l.hard) {
				r.dropLocked(h, id)
			}
		}
	}
	for k, f := range r.fails {
		if !now.Before(f.reset) {
			delete(r.fails, k)
		}
	}
	for k, t := range r.tickets {
		if !now.Before(t.until) {
			delete(r.tickets, k)
		}
	}
}

// attempt books one password attempt and reports whether it may go ahead.
// It is booked before the password is checked, so that parallel attempts
// cannot get past the limit; success gives it back (attemptOK).
func (r *lockRing) attempt(lockID, userID string, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	mine, all := r.failsLocked(lockID+"|"+userID, now), r.failsLocked(lockID, now)
	if mine.n >= lockFailsMine || all.n >= lockFailsAll {
		return false
	}
	mine.n++
	all.n++
	return true
}

func (r *lockRing) failsLocked(key string, now time.Time) *lockFails {
	f := r.fails[key]
	if f == nil || !now.Before(f.reset) {
		f = &lockFails{reset: now.Add(lockFailWindow)}
		r.fails[key] = f
	}
	return f
}

func (r *lockRing) attemptOK(lockID, userID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, k := range []string{lockID + "|" + userID, lockID} {
		if f := r.fails[k]; f != nil && f.n > 0 {
			f.n--
		}
	}
}

func (r *lockRing) setTicket(hash, holder string, now, until time.Time) {
	if holder == "" {
		return
	}
	r.mu.Lock()
	r.sweepLocked(now)
	r.tickets[hash] = ticketHolder{holder: holder, until: until}
	r.mu.Unlock()
}

func (r *lockRing) takeTicket(hash string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	h := r.tickets[hash].holder
	delete(r.tickets, hash)
	return h
}

func (svc *Service) lockIdle() time.Duration {
	return time.Duration(max(1, svc.settingInt(settingLockIdle, 30))) * time.Minute
}

// ---------- use inside an operation ----------

// lockRef is what it takes to read a blob: nothing for an ordinary file, the
// lock and its private key for a locked one.
type lockRef struct {
	id  string
	key hpke.PrivateKey
}

// lockMode says how authorize treats a node covered by a password lock.
type lockMode int

const (
	// lockContent (default): the lock must be open.
	lockContent lockMode = iota
	// lockItem: the locked item itself may be handled as a whole without its
	// password (its name, sharing, moving it, the trash) — what is inside may
	// not.
	lockItem
	// lockAny: no check. For describing the lock, and for storing uploads that
	// were started while it was open (only the public key is needed).
	lockAny
)

func errNodeLocked(name string) error {
	return core.Errorf(core.ErrNodeLocked, "“%s” is locked with a password", name)
}

// lockKey returns the private key of lockID when the actor's session has it
// open, and keeps it open for another idle period: this is a use of the
// content.
func (o *op) lockKey(lockID string) (hpke.PrivateKey, bool) {
	return o.lockKeyFor(lockID, o.svc.lockIdle())
}

// lockIsOpen reports whether the actor's session has lockID open, for
// showing or counting: that is no use, so looking at the folder around a
// locked item does not keep it open.
func (o *op) lockIsOpen(lockID string) bool {
	_, ok := o.lockKeyFor(lockID, 0)
	return ok
}

func (o *op) lockKeyFor(lockID string, idle time.Duration) (hpke.PrivateKey, bool) {
	if k := o.lockKeys[lockID]; k != nil {
		return k, true
	}
	k, _, ok := o.svc.locks.get(o.a.holder, lockID, o.now, idle)
	return k, ok
}

// lockRefOf returns how to read r's content (r was authorized for it).
func (o *op) lockRefOf(r *nodeRow) lockRef {
	if r.LockID == "" {
		return lockRef{}
	}
	k, _ := o.lockKey(r.LockID)
	return lockRef{id: r.LockID, key: k}
}

// checkLock applies mode to r and sets LockOpen.
func (o *op) checkLock(r *nodeRow, mode lockMode) error {
	if r.LockID == "" {
		return nil
	}
	if mode == lockContent {
		_, r.LockOpen = o.lockKey(r.LockID)
	} else {
		r.LockOpen = o.lockIsOpen(r.LockID)
	}
	switch {
	case r.LockOpen, mode == lockAny, mode == lockItem && r.Locked:
		return nil
	}
	name := r.Name
	if !r.Locked { // name the item the password belongs to, as listings show it
		if err := o.q.QueryRowContext(o.ctx, `SELECT n.name FROM node_locks l JOIN nodes n ON n.id = l.node_id WHERE l.id = ?`,
			r.LockID).Scan(&name); err != nil && !db.IsNoRows(err) {
			return err
		}
	}
	return errNodeLocked(name)
}

// lockVisible reports whether r may appear in listings: not locked, the
// locked item itself, or inside a lock this session has open.
func (o *op) lockVisible(r *nodeRow) bool {
	if r.LockID == "" {
		return true
	}
	r.LockOpen = o.lockIsOpen(r.LockID)
	return r.LockOpen || (r.Locked && !o.a.public)
}

// lockCond is lockVisible as an SQL condition on n. Visitors of public
// links (actor.public) see nothing of a locked item, not even its name.
func (o *op) lockCond() (string, []any) {
	if o.a.public {
		return "n.lock_id IS NULL", nil
	}
	open := o.svc.locks.openIDs(o.a.holder, o.now)
	cond := `(n.lock_id IS NULL OR EXISTS (SELECT 1 FROM node_locks nl WHERE nl.node_id = n.id)`
	if len(open) > 0 {
		cond += ` OR n.lock_id IN (` + placeholders(len(open)) + `)`
	}
	return cond + ")", anyArgs(open)
}

// closedLockWithin returns the name of a locked item in the live subtree of
// id (id included) that this session has not opened, "" when there is none.
func (o *op) closedLockWithin(id string) (string, error) {
	var any bool // the usual case: nothing on the server is locked
	if err := o.q.QueryRowContext(o.ctx, `SELECT EXISTS(SELECT 1 FROM node_locks)`).Scan(&any); err != nil || !any {
		return "", err
	}
	rows, err := o.q.QueryContext(o.ctx, liveSubtreeSQL+` SELECT DISTINCT l.id, r.name FROM sub JOIN nodes n ON n.id = sub.id
		JOIN node_locks l ON l.id = n.lock_id JOIN nodes r ON r.id = l.node_id`, id)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	name := ""
	for rows.Next() {
		var lockID, n string
		if err := rows.Scan(&lockID, &n); err != nil {
			return "", err
		}
		if !o.lockIsOpen(lockID) && name == "" {
			name = n
		}
	}
	return name, rows.Err()
}

// requireOpenWithin fails when the subtree of n holds a locked item the
// session has not opened.
func (o *op) requireOpenWithin(n *nodeRow) error {
	name, err := o.closedLockWithin(n.ID)
	if err != nil || name == "" {
		return err
	}
	if name == n.Name {
		return errNodeLocked(name)
	}
	return core.Errorf(core.ErrNodeLocked, "“%s” contains “%s”, which is locked with a password: open it first, or leave it out", n.Name, name)
}

// placeLock makes the lock of n's subtree match the folder d it is now in:
// items moved into a locked folder become part of it, items taken out of one
// become ordinary files. A locked item keeps its own lock, and cannot be
// moved into another locked folder.
func (o *op) placeLock(n, d *nodeRow) error {
	if n.LockID == "" && d.LockID == "" || n.LockID == d.LockID {
		return nil
	}
	if d.LockID == "" {
		if n.Locked {
			return nil
		}
		return o.relock(n.ID, "")
	}
	var nested bool
	if err := o.q.QueryRowContext(o.ctx, subtreeSQL+` SELECT EXISTS(SELECT 1 FROM sub JOIN node_locks l ON l.node_id = sub.id)`,
		n.ID).Scan(&nested); err != nil {
		return err
	}
	if nested {
		return core.Errorf(core.ErrConflict, "“%s” has its own password, so it cannot be put into the locked folder “%s”: remove its password first", n.Name, d.Name)
	}
	return o.relock(n.ID, d.LockID)
}

// relock sets the lock of the whole subtree of id (lockID "" = none) and
// queues its blobs for syncLocks. Thumbnails of locked files are dropped
// (they would show the content); files that are no longer locked get new ones.
// The size limit is for putting a password on: taking one off must always be
// possible, however much was added to the folder since.
func (o *op) relock(id, lockID string) error {
	var count int64
	if lockID != "" {
		if err := o.q.QueryRowContext(o.ctx, subtreeSQL+` SELECT COUNT(*) FROM file_versions v JOIN sub ON v.node_id = sub.id`,
			id).Scan(&count); err != nil {
			return err
		}
	}
	if count > maxLockVersions {
		return core.Wrap(core.ErrTooLarge, fmt.Sprintf("too many files for one password (at most %d, counting earlier versions); lock smaller folders instead", maxLockVersions), nil)
	}
	rows, err := o.q.QueryContext(o.ctx, subtreeSQL+` SELECT DISTINCT v.blob_id FROM file_versions v JOIN sub ON v.node_id = sub.id`, id)
	if err != nil {
		return err
	}
	if err := eachString(rows, func(b string) { o.lockSync = append(o.lockSync, b) }); err != nil {
		return err
	}
	if lockID != "" {
		rows, err := o.q.QueryContext(o.ctx, subtreeSQL+` SELECT DISTINCT n.thumb_blob_id FROM nodes n JOIN sub ON n.id = sub.id
			WHERE n.thumb_blob_id IS NOT NULL`, id)
		if err != nil {
			return err
		}
		if err := eachString(rows, func(b string) { o.blobCheck = append(o.blobCheck, b) }); err != nil {
			return err
		}
		// The digests of uploaded parts identify the content as well: of a
		// file here, or of one that was packed into a .zip here (node_id).
		if _, err := o.q.ExecContext(o.ctx, subtreeSQL+` DELETE FROM upload_parts WHERE upload_id IN
			(SELECT uf.id FROM upload_files uf WHERE uf.state = 'committed' AND (uf.node_id IN (SELECT id FROM sub)
			 OR uf.blob_id IN (SELECT v.blob_id FROM file_versions v JOIN sub ON sub.id = v.node_id)))`, id); err != nil {
			return err
		}
		// The list of jobs names the .zip files that uploads were packed into;
		// what is inside a locked folder has no name there (the locked item
		// itself keeps it).
		if _, err := o.q.ExecContext(o.ctx, subtreeSQL+` UPDATE jobs SET result = json_remove(result, '$.name')
			WHERE kind = ?2 AND json_valid(result) AND json_extract(result, '$.node_id') IN
			(SELECT id FROM sub WHERE id NOT IN (SELECT node_id FROM node_locks WHERE id = ?3))`, id, core.JobUploadZip, lockID); err != nil {
			return err
		}
		_, err = o.q.ExecContext(o.ctx, subtreeSQL+` UPDATE nodes SET lock_id = ?2, thumb_blob_id = NULL WHERE id IN (SELECT id FROM sub)`, id, lockID)
		return err
	}
	if _, err := o.q.ExecContext(o.ctx, subtreeSQL+` UPDATE nodes SET lock_id = NULL WHERE id IN (SELECT id FROM sub)`, id); err != nil {
		return err
	}
	files, err := o.q.QueryContext(o.ctx, liveSubtreeSQL+` SELECT n.id, n.version_id, COALESCE(n.mime, ''), n.size FROM nodes n
		JOIN sub ON n.id = sub.id WHERE n.kind = 'file' AND n.thumb_blob_id IS NULL AND n.mime LIKE 'image/%'`, id)
	if err != nil {
		return err
	}
	defer files.Close()
	for files.Next() {
		var nid, ver, mime string
		var size int64
		if err := files.Scan(&nid, &ver, &mime, &size); err != nil {
			return err
		}
		o.thumbFor(nid, ver, mime, size, "")
	}
	return files.Err()
}

func eachString(rows *sql.Rows, fn func(string)) error {
	defer rows.Close()
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return err
		}
		fn(s)
	}
	return rows.Err()
}

// ---------- keeping blob keys and locks consistent ----------

// syncLocks brings blob_locks, blobs.wrapped_dek and the content hashes in
// line with the current references of the blobs this operation touched: those
// queued by lockSync, and those that lost a reference (blobCheck) while a
// locked file still uses them. It runs inside the transaction, right before
// the commit.
func (o *op) syncLocks() error {
	todo := dedupe(o.lockSync)
	o.lockSync = nil
	seen := make(map[string]bool, len(todo))
	for _, b := range todo {
		seen[b] = true
	}
	lost := dedupe(o.blobCheck)
	for len(lost) > 0 {
		k := min(len(lost), 500)
		rows, err := o.q.QueryContext(o.ctx, `SELECT DISTINCT blob_id FROM blob_locks WHERE blob_id IN (`+placeholders(k)+`)`,
			anyArgs(lost[:k])...)
		if err != nil {
			return err
		}
		if err := eachString(rows, func(b string) {
			if !seen[b] {
				seen[b] = true
				todo = append(todo, b)
			}
		}); err != nil {
			return err
		}
		lost = lost[k:]
	}
	for _, b := range todo {
		if err := o.syncBlobLock(b); err != nil {
			return err
		}
	}
	return nil
}

// touchBlob queues blob for syncLocks when a password lock is involved: the
// node that starts using it is locked, or a locked file uses it already.
func (o *op) touchBlob(blobID string, nodeLocked bool) error {
	if !nodeLocked {
		var has bool
		if err := o.q.QueryRowContext(o.ctx, `SELECT EXISTS(SELECT 1 FROM blob_locks WHERE blob_id = ?)`, blobID).Scan(&has); err != nil || !has {
			return err
		}
	}
	o.lockSync = append(o.lockSync, blobID)
	return nil
}

func (o *op) syncBlobLock(blobID string) error {
	// Who uses it now.
	rows, err := o.q.QueryContext(o.ctx, `SELECT DISTINCT COALESCE(n.lock_id, '') FROM file_versions v
		JOIN nodes n ON n.id = v.node_id WHERE v.blob_id = ?`, blobID)
	if err != nil {
		return err
	}
	want, plain := map[string]bool{}, false
	if err := eachString(rows, func(l string) {
		if l == "" {
			plain = true
		} else {
			want[l] = true
		}
	}); err != nil {
		return err
	}
	if len(want) == 0 && !plain {
		return nil // unreferenced: it is about to be deleted
	}
	var wrapped []byte
	var kekID, hash string
	err = o.q.QueryRowContext(o.ctx, `SELECT kek_id, wrapped_dek, COALESCE(content_hash, '') FROM blobs WHERE id = ?`, blobID).
		Scan(&kekID, &wrapped, &hash)
	if db.IsNoRows(err) {
		return nil
	}
	if err != nil {
		return err
	}
	have := map[string][]byte{}
	rows, err = o.q.QueryContext(o.ctx, `SELECT lock_id, sealed_key FROM blob_locks WHERE blob_id = ?`, blobID)
	if err != nil {
		return err
	}
	for rows.Next() {
		var l string
		var sealed []byte
		if err := rows.Scan(&l, &sealed); err != nil {
			rows.Close()
			return err
		}
		have[l] = sealed
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	missing := false
	for l := range want {
		if have[l] == nil {
			missing = true
		}
	}
	idRaw := []byte(blobID)
	if missing || (plain && len(wrapped) == 0) {
		var dek []byte
		if len(wrapped) > 0 {
			if o.svc.env.Keys == nil {
				return core.ErrKeysLocked
			}
			if dek, err = o.svc.env.Keys.UnwrapDEK(idRaw, kekID, wrapped); err != nil {
				return err
			}
		} else if dek, hash, err = o.openSealedKey(blobID, have); err != nil {
			return err
		}
		defer crypt.Zero(dek)
		for l := range want {
			if have[l] != nil {
				continue
			}
			var pub []byte
			if err := o.q.QueryRowContext(o.ctx, `SELECT public_key FROM node_locks WHERE id = ?`, l).Scan(&pub); err != nil {
				return err
			}
			sealed, err := sealBlobKey(pub, l, blobID, dek, hash)
			if err != nil {
				return err
			}
			if _, err := o.q.ExecContext(o.ctx, `INSERT INTO blob_locks (blob_id, lock_id, sealed_key) VALUES (?, ?, ?)`,
				blobID, l, sealed); err != nil {
				return err
			}
		}
		if plain && len(wrapped) == 0 {
			w, ok := o.svc.env.Keys.(core.DEKWrapper)
			if !ok {
				return core.ErrUnavailable
			}
			nw, kid, err := w.WrapDEK(idRaw, dek)
			if err != nil {
				return err
			}
			if _, err := o.q.ExecContext(o.ctx, `UPDATE blobs SET wrapped_dek = ?, kek_id = ?, content_hash = ?, locked_at = NULL WHERE id = ?`,
				nw, kid, db.NullString(hash), blobID); err != nil {
				return err
			}
		}
	}
	for l := range have {
		if !want[l] {
			if _, err := o.q.ExecContext(o.ctx, `DELETE FROM blob_locks WHERE blob_id = ? AND lock_id = ?`, blobID, l); err != nil {
				return err
			}
		}
	}
	if !plain && (len(wrapped) > 0 || hash != "") {
		if _, err := o.q.ExecContext(o.ctx, `UPDATE blobs SET wrapped_dek = x'', content_hash = NULL, locked_at = COALESCE(locked_at, ?)
			WHERE id = ?`, db.Ms(o.now), blobID); err != nil {
			return err
		}
		o.scrub = true
	}
	// The content hash is a fingerprint of the content: it lives inside the
	// sealed key while a file is locked, and comes back with it.
	if len(want) > 0 {
		if _, err := o.q.ExecContext(o.ctx, `UPDATE file_versions SET content_hash = NULL WHERE blob_id = ? AND content_hash IS NOT NULL
			AND EXISTS (SELECT 1 FROM nodes n WHERE n.id = file_versions.node_id AND n.lock_id IS NOT NULL)`, blobID); err != nil {
			return err
		}
	}
	if plain && hash != "" {
		if _, err := o.q.ExecContext(o.ctx, `UPDATE file_versions SET content_hash = ? WHERE blob_id = ? AND content_hash IS NULL
			AND EXISTS (SELECT 1 FROM nodes n WHERE n.id = file_versions.node_id AND n.lock_id IS NULL)`, hash, blobID); err != nil {
			return err
		}
	}
	_, err = o.q.ExecContext(o.ctx, `UPDATE nodes SET content_hash = (SELECT v.content_hash FROM file_versions v WHERE v.id = nodes.version_id)
		WHERE id IN (SELECT node_id FROM file_versions WHERE blob_id = ?1) AND version_id IN (SELECT id FROM file_versions WHERE blob_id = ?1)`, blobID)
	return err
}

// openSealedKey opens the data key of a blob through a lock this session has
// open.
func (o *op) openSealedKey(blobID string, have map[string][]byte) (dek []byte, hash string, err error) {
	for l, sealed := range have {
		key, ok := o.lockKey(l)
		if !ok {
			continue
		}
		return openBlobKey(key, l, blobID, sealed)
	}
	if len(have) == 0 {
		return nil, "", core.Wrap(core.ErrCorrupt, "the stored content has no key", nil)
	}
	return nil, "", core.Errorf(core.ErrNodeLocked, "this item is locked with a password: open it first")
}

func sealBlobKey(pub []byte, lockID, blobID string, dek []byte, hash string) ([]byte, error) {
	pk, err := lockKEM.NewPublicKey(pub)
	if err != nil {
		return nil, core.Wrap(core.ErrCorrupt, "the lock has an invalid public key", err)
	}
	pt := append(append(make([]byte, 0, len(dek)+len(hash)), dek...), hash...)
	defer crypt.Zero(pt)
	return hpke.Seal(pk, hpke.HKDFSHA256(), hpke.AES256GCM(), lockInfo(lockID, blobID), pt)
}

func openBlobKey(key hpke.PrivateKey, lockID, blobID string, sealed []byte) (dek []byte, hash string, err error) {
	pt, err := hpke.Open(key, hpke.HKDFSHA256(), hpke.AES256GCM(), lockInfo(lockID, blobID), sealed)
	if err != nil || len(pt) < dekSize {
		return nil, "", core.Wrap(core.ErrCorrupt, "the key of a locked file failed authentication", err)
	}
	return pt[:dekSize:dekSize], string(pt[dekSize:]), nil
}

// openLocked opens the content of a locked file with the lock's private key.
func (svc *Service) openLocked(ctx context.Context, blobID string, lk lockRef) (core.BlobReader, error) {
	if lk.key == nil {
		return nil, core.ErrNodeLocked
	}
	var sealed []byte
	err := svc.env.DB.QueryRow(ctx, `SELECT sealed_key FROM blob_locks WHERE blob_id = ? AND lock_id = ?`, blobID, lk.id).Scan(&sealed)
	if db.IsNoRows(err) {
		return nil, core.NotFoundf("the file changed, please try again")
	}
	if err != nil {
		return nil, err
	}
	dek, _, err := openBlobKey(lk.key, lk.id, blobID, sealed)
	if err != nil {
		return nil, err
	}
	defer crypt.Zero(dek)
	kb, ok := svc.blobs.(core.KeyedBlobStore)
	if !ok {
		return nil, core.ErrUnavailable
	}
	return kb.OpenWithKey(ctx, blobID, dek)
}

// SweepLocks implements core.LockSweeper: it repairs blobs whose last
// unlocked reference went away outside this service (a deleted account or
// group cascades in the database): the server's own copy of the key is
// emptied. The users service calls it after such a deletion, and
// maintenance.versions every night.
func (svc *Service) SweepLocks(ctx context.Context) (int, error) {
	rows, err := svc.env.DB.Query(ctx, `SELECT DISTINCT bl.blob_id FROM blob_locks bl JOIN blobs b ON b.id = bl.blob_id
		WHERE length(b.wrapped_dek) > 0 AND NOT EXISTS (SELECT 1 FROM file_versions v JOIN nodes n ON n.id = v.node_id
			WHERE v.blob_id = bl.blob_id AND n.lock_id IS NULL)`)
	if err != nil {
		return 0, err
	}
	var list []string
	if err := eachString(rows, func(b string) { list = append(list, b) }); err != nil || len(list) == 0 {
		return 0, err
	}
	err = svc.writeSys(ctx, func(o *op) error {
		o.lockSync = append(o.lockSync, list...)
		return nil
	})
	if err != nil {
		return 0, err
	}
	return len(list), nil
}

// scrubber empties the write-ahead log after a change took readable keys out
// of the database: their old values stay in the log until then (in the
// database file itself secure_delete overwrites them).
type scrubber struct {
	mu      sync.Mutex
	running bool // a background run is waiting or working
	again   bool // something changed since it last looked
}

const (
	scrubWait  = 250 * time.Millisecond // how long readers may hold a checkpoint up at once
	scrubFirst = time.Second            // collects the files of one upload
	scrubMax   = time.Minute
)

// scrubNow empties the log before the caller answers, or, when readers are in
// the way, leaves it to the background.
func (svc *Service) scrubNow(ctx context.Context) {
	if done, err := svc.env.DB.TruncateWAL(context.WithoutCancel(ctx), scrubWait); !done {
		if err != nil {
			svc.log.Debug("checkpoint after a lock", "err", err)
		}
		svc.scrubSoon()
	}
}

// scrubSoon empties the log in the background, trying until it succeeds or
// the database is closed (which empties it as well).
func (svc *Service) scrubSoon() {
	s := &svc.scrubber
	s.mu.Lock()
	defer s.mu.Unlock()
	s.again = true
	if s.running {
		return
	}
	s.running = true
	go func() {
		for delay := scrubFirst; ; delay = min(2*delay, scrubMax) {
			time.Sleep(delay)
			s.mu.Lock()
			s.again = false
			s.mu.Unlock()
			done, err := svc.env.DB.TruncateWAL(context.Background(), scrubWait)
			s.mu.Lock()
			if (done && !s.again) || errors.Is(err, db.ErrClosed) {
				s.running = false
				s.mu.Unlock()
				return
			}
			s.mu.Unlock()
			if done {
				delay = scrubFirst / 2
			}
		}
	}()
}

// ---------- passwords ----------

// cleanLockPassword normalises a password (NFC, so that the same characters
// typed on another system match) and applies the rules for new ones.
func cleanLockPassword(field, pw string) (string, error) {
	switch {
	case !utf8.ValidString(pw):
		return "", core.Invalid(field, "the password contains invalid characters")
	case strings.IndexFunc(pw, unicode.IsControl) >= 0:
		return "", core.Invalid(field, "the password must not contain line breaks or control characters")
	}
	pw = norm.NFC.String(pw)
	switch {
	case utf8.RuneCountInString(pw) < lockPasswordMin:
		return "", core.Invalid(field, fmt.Sprintf("the password must be at least %d characters long", lockPasswordMin))
	case len(pw) > lockPasswordMax:
		return "", core.Invalid(field, "the password is too long")
	case crypt.IsCommonPassword(pw):
		return "", core.Invalid(field, "this password is too common; choose something less predictable")
	}
	seen := map[rune]bool{}
	for _, r := range pw {
		seen[unicode.ToLower(r)] = true
	}
	if len(seen) < 4 {
		return "", core.Invalid(field, "the password is too simple; use more different characters")
	}
	return pw, nil
}

func cleanLockHint(hint, pw string) (string, error) {
	hint = strings.TrimSpace(norm.NFC.String(hint))
	switch {
	case !utf8.ValidString(hint) || strings.IndexFunc(hint, unicode.IsControl) >= 0:
		return "", core.Invalid("hint", "the hint contains invalid characters")
	case utf8.RuneCountInString(hint) > lockHintMax:
		return "", core.Invalid("hint", fmt.Sprintf("the hint must be at most %d characters long", lockHintMax))
	case pw != "" && strings.Contains(strings.ToLower(hint), strings.ToLower(pw)):
		return "", core.Invalid("hint", "the hint must not contain the password: everyone who can see the item can read it")
	}
	return hint, nil
}

// lockKDF is the stored key derivation: "argon2id$t$m$p$cipher$salt".
type lockKDF struct {
	t, m   uint32
	p      uint8
	cipher uint8
	salt   []byte
}

func newLockKDF() lockKDF {
	d := crypt.PasswordParams
	return lockKDF{t: d.Time, m: d.MemoryKiB, p: d.Threads, cipher: crypt.AutoCipher(), salt: crypt.RandomBytes(lockSaltSize)}
}

func (k lockKDF) String() string {
	return fmt.Sprintf("%s$%d$%d$%d$%d$%s", lockKDFPrefix, k.t, k.m, k.p, k.cipher, base64.RawStdEncoding.EncodeToString(k.salt))
}

func parseLockKDF(s string) (lockKDF, error) {
	bad := func() (lockKDF, error) {
		return lockKDF{}, core.Wrap(core.ErrCorrupt, "the lock has unreadable key parameters", nil)
	}
	f := strings.Split(s, "$")
	if len(f) != 6 || f[0] != lockKDFPrefix {
		return bad()
	}
	var n [4]uint64
	for i := range n {
		v, err := strconv.ParseUint(f[i+1], 10, 32)
		if err != nil || v == 0 {
			return bad()
		}
		n[i] = v
	}
	salt, err := base64.RawStdEncoding.DecodeString(f[5])
	if err != nil || len(salt) < 8 || n[0] > 64 || n[1] > 1<<20 || n[2] > 255 || n[3] > 255 {
		return bad()
	}
	return lockKDF{t: uint32(n[0]), m: uint32(n[1]), p: uint8(n[2]), cipher: uint8(n[3]), salt: salt}, nil
}

func (k lockKDF) key(ctx context.Context, pw string) ([]byte, error) {
	b, err := crypt.Argon2KeyContext(ctx, []byte(pw), k.salt, k.t, k.m, k.p, lockKeySize)
	if errors.Is(err, crypt.ErrArgonBusy) {
		return nil, core.Errorf(core.ErrUnavailable, "the server is busy checking passwords; try again in a moment")
	}
	return b, err
}

// sealLockKey seals the private key with the password and then with the
// field KEK.
func (svc *Service) sealLockKey(ctx context.Context, lockID, pw string, key hpke.PrivateKey) (kdf, enc string, err error) {
	if svc.env.Keys == nil {
		return "", "", core.ErrKeysLocked
	}
	raw, err := key.Bytes()
	if err != nil {
		return "", "", err
	}
	defer crypt.Zero(raw)
	k := newLockKDF()
	pk, err := k.key(ctx, pw)
	if err != nil {
		return "", "", err
	}
	defer crypt.Zero(pk)
	inner, err := crypt.SealWithKey(k.cipher, pk, raw, lockKeyAAD(lockID))
	if err != nil {
		return "", "", err
	}
	enc, err = svc.env.Keys.SealField(lockFieldAAD(lockID), inner)
	return k.String(), enc, err
}

// lockRow is a node_locks row.
type lockRow struct {
	core.NodeLock
	kdf, enc string
}

// loadLock loads the lock covering r (ErrNotFound when it has none).
func (o *op) loadLock(r *nodeRow) (*lockRow, error) {
	var l lockRow
	var created, updated int64
	err := o.q.QueryRowContext(o.ctx, `SELECT l.id, l.node_id, n.name, n.kind, l.hint, l.created_at, l.updated_at, COALESCE(l.created_by, ''),
		l.kdf, l.private_key_enc FROM node_locks l JOIN nodes n ON n.id = l.node_id WHERE l.id = ?`, r.LockID).
		Scan(&l.ID, &l.NodeID, &l.NodeName, &l.NodeKind, &l.Hint, &created, &updated, &l.CreatedBy, &l.kdf, &l.enc)
	if db.IsNoRows(err) {
		return nil, core.NotFoundf("“%s” is not locked", r.Name)
	}
	if err != nil {
		return nil, err
	}
	l.CreatedAt, l.UpdatedAt = db.FromMs(created), db.FromMs(updated)
	if _, until, ok := o.svc.locks.get(o.a.holder, l.ID, o.now, 0); ok {
		l.Open, l.OpenUntil = true, &until
	}
	return &l, nil
}

// checkLockPassword opens l's private key with pw. Wrong passwords are
// limited (lockFails…) and audited.
func (svc *Service) checkLockPassword(ctx context.Context, p *core.Principal, l *lockRow, pw string) (hpke.PrivateKey, error) {
	if svc.env.Keys == nil {
		return nil, core.ErrKeysLocked
	}
	if !utf8.ValidString(pw) || len(pw) > lockPasswordMax*4 {
		pw = ""
	}
	pw = norm.NFC.String(pw)
	now := svc.env.Now()
	if !svc.locks.attempt(l.ID, p.UserID, now) {
		return nil, core.Errorf(core.ErrRateLimited, "too many wrong passwords for “%s”; try again in %d minutes", l.NodeName, int(lockFailWindow/time.Minute))
	}
	k, err := parseLockKDF(l.kdf)
	if err != nil {
		return nil, err
	}
	inner, err := svc.env.Keys.OpenField(lockFieldAAD(l.ID), l.enc)
	if err != nil {
		svc.locks.attemptOK(l.ID, p.UserID)
		return nil, err
	}
	dk, err := k.key(ctx, pw)
	if err != nil { // not checked: not a wrong password
		svc.locks.attemptOK(l.ID, p.UserID)
		return nil, err
	}
	defer crypt.Zero(dk)
	raw, err := crypt.OpenWithKey(k.cipher, dk, inner, lockKeyAAD(l.ID))
	if err != nil {
		svc.record(context.WithoutCancel(ctx), p, core.AuditEntry{Action: core.ActFileLockFail, Outcome: core.OutcomeFailure,
			TargetType: "node", TargetID: l.NodeID, TargetName: l.NodeName})
		return nil, core.Invalid("password", "the password is not correct")
	}
	defer crypt.Zero(raw)
	svc.locks.attemptOK(l.ID, p.UserID)
	key, err := lockKEM.NewPrivateKey(raw)
	if err != nil {
		return nil, core.Wrap(core.ErrCorrupt, "the lock has an invalid private key", err)
	}
	return key, nil
}

// ---------- core.FileLocks ----------

var _ core.FileLocks = (*Service)(nil)

// lockOf authorizes id for need and loads the lock covering it.
func (svc *Service) lockOf(ctx context.Context, p *core.Principal, id string, need core.Perm, scope string) (*nodeRow, *lockRow, error) {
	var n *nodeRow
	var l *lockRow
	err := svc.read(ctx, p, func(o *op) error {
		var err error
		if n, err = o.authorize(id, need, authOpt{allowTrashed: true, scope: scope, lock: lockAny}); err != nil {
			return err
		}
		l, err = o.loadLock(n)
		return err
	})
	return n, l, err
}

// NodeLock implements core.FileLocks.
func (svc *Service) NodeLock(ctx context.Context, p *core.Principal, id string) (*core.NodeLock, error) {
	_, l, err := svc.lockOf(ctx, p, id, core.PermView, "")
	if err != nil {
		return nil, err
	}
	// The same rule as Backup.HoldsUnlocked, for one lock.
	if err := svc.env.DB.QueryRow(ctx, `WITH locked(at, blob_id, stored) AS MATERIALIZED (SELECT b.locked_at, b.id, b.created_at FROM blob_locks bl
			JOIN blobs b ON b.id = bl.blob_id WHERE bl.lock_id = ? AND b.locked_at IS NOT NULL)
		SELECT COUNT(*) FROM backups k WHERE k.state = 'ready' AND k.created_at < (SELECT max(at) FROM locked)
			AND EXISTS (SELECT 1 FROM locked l JOIN file_versions v ON v.blob_id = l.blob_id
				WHERE l.at > k.created_at AND min(v.created_at, l.stored) <= k.created_at)`, l.ID).Scan(&l.OlderBackups); err != nil {
		return nil, err
	}
	return &l.NodeLock, nil
}

// mayLock checks who may set, change or remove the password of n: whoever may
// also delete its content for good (transferPerm). In a personal space that
// is its owner alone — a password only somebody else knows would take their
// files from them, whether that is a person they shared a folder with or an
// administrator.
func mayLock(n *nodeRow) error {
	if n.Perm >= transferPerm(n.spaceKind) {
		return nil
	}
	if n.LockID != "" && !n.Locked { // its name is not for everyone who can see the folder
		return forbiddenf("only the owner can set, change or remove this password")
	}
	return forbiddenf("only the owner of “%s” can set, change or remove its password", n.Name)
}

// checkLockable refuses what cannot get a password of its own.
func (o *op) checkLockable(n *nodeRow) error {
	if err := mayLock(n); err != nil {
		return err
	}
	switch {
	case n.ParentID == "":
		return core.Invalid("id", "a whole space cannot be locked: choose a folder or file in it")
	case n.Locked:
		return core.Errorf(core.ErrConflict, "“%s” already has a password", n.Name)
	case n.LockID != "":
		return core.Errorf(core.ErrConflict, "%s is inside a folder that already has a password", o.name(n))
	}
	var inner string
	err := o.q.QueryRowContext(o.ctx, subtreeSQL+` SELECT n.name FROM sub JOIN node_locks l ON l.node_id = sub.id
		JOIN nodes n ON n.id = sub.id LIMIT 1`, n.ID).Scan(&inner)
	if db.IsNoRows(err) {
		return nil
	}
	if err != nil {
		return err
	}
	return core.Errorf(core.ErrConflict, "“%s” contains “%s”, which has its own password: remove that one first", n.Name, inner)
}

// SetNodeLock implements core.FileLocks.
func (svc *Service) SetNodeLock(ctx context.Context, p *core.Principal, id string, in core.LockInput) (*core.Node, error) {
	pw, err := cleanLockPassword("password", in.Password.Reveal())
	if err != nil {
		return nil, err
	}
	hint, err := cleanLockHint(in.Hint, pw)
	if err != nil {
		return nil, err
	}
	// Permission and state first: deriving the key is expensive.
	if err := svc.read(ctx, p, func(o *op) error {
		n, err := o.authorize(id, core.PermManage, authOpt{lock: lockAny})
		if err != nil {
			return err
		}
		return o.checkLockable(n)
	}); err != nil {
		return nil, err
	}
	key, err := lockKEM.GenerateKey()
	if err != nil {
		return nil, err
	}
	lockID := ids.New(ids.PrefixLock)
	kdf, enc, err := svc.sealLockKey(ctx, lockID, pw, key)
	if err != nil {
		return nil, err
	}
	// A large folder takes a while: a proxy or a browser that gives up must
	// not undo the work.
	ctx = context.WithoutCancel(ctx)
	err = svc.write(ctx, p, func(o *op) error {
		n, err := o.authorize(id, core.PermManage, authOpt{lock: lockAny, noAdminAudit: true})
		if err != nil {
			return err
		}
		if err := o.checkLockable(n); err != nil {
			return err
		}
		if _, err := o.q.ExecContext(o.ctx, `INSERT INTO node_locks (id, node_id, public_key, kdf, private_key_enc, hint, created_at, updated_at, created_by)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, lockID, n.ID, key.PublicKey().Bytes(), kdf, enc, hint, o.ms, o.ms, o.uid()); err != nil {
			return err
		}
		if err := o.relock(n.ID, lockID); err != nil {
			return err
		}
		o.audit(nodeAudit(core.ActFileLock, &n.Node, map[string]any{"kind": n.Kind, "blobs": len(o.lockSync)}))
		return nil
	})
	if err != nil {
		return nil, err
	}
	svc.scrubNow(ctx)
	svc.locks.put(lockHolder(p), lockID, key, svc.env.Now(), svc.lockIdle())
	return svc.Get(ctx, p, id)
}

// OpenNodeLock implements core.FileLocks.
func (svc *Service) OpenNodeLock(ctx context.Context, p *core.Principal, id, password string) (*core.NodeLock, error) {
	n, l, err := svc.lockOf(ctx, p, id, core.PermView, "")
	if err != nil {
		return nil, err
	}
	key, err := svc.checkLockPassword(ctx, p, l, password)
	if err != nil {
		return nil, err
	}
	holder := lockHolder(p)
	if holder == "" {
		return nil, core.Errorf(core.ErrForbidden, "sign in to open locked items")
	}
	until := svc.locks.put(holder, l.ID, key, svc.env.Now(), svc.lockIdle())
	// The password may have been changed while it was being checked. That
	// closes the lock everywhere, but this session was not in the list yet;
	// the key pair stays the same, so nothing else would stop it.
	if cur, err := svc.lockKDFNow(ctx, l.ID); err != nil || cur != l.kdf {
		svc.locks.drop(holder, l.ID)
		if err != nil {
			return nil, err
		}
		return nil, errLockChanged()
	}
	l.Open, l.OpenUntil = true, &until
	svc.record(ctx, p, core.AuditEntry{Action: core.ActFileLockOpen, TargetType: "node", TargetID: l.NodeID, TargetName: l.NodeName,
		Details: map[string]any{"space_id": n.SpaceID}})
	return &l.NodeLock, nil
}

func errLockChanged() error {
	return core.Errorf(core.ErrConflict, "the password was changed meanwhile; try again")
}

// lockKDFNow reads the key derivation of a lock, which every new password
// changes ("" when the lock is gone).
func (svc *Service) lockKDFNow(ctx context.Context, lockID string) (string, error) {
	var kdf string
	err := svc.env.DB.QueryRow(ctx, `SELECT kdf FROM node_locks WHERE id = ?`, lockID).Scan(&kdf)
	if db.IsNoRows(err) {
		return "", nil
	}
	return kdf, err
}

// sameLock is a compare-and-swap on the password checked before the
// transaction: a change made meanwhile wins. (The outer seal may have been
// renewed by a key rotation, which only the kdf column tells apart from a new
// password.)
func (o *op) sameLock(n *nodeRow, l *lockRow) error {
	var cur string
	err := o.q.QueryRowContext(o.ctx, `SELECT kdf FROM node_locks WHERE id = ? AND node_id = ?`, l.ID, n.ID).Scan(&cur)
	switch {
	case db.IsNoRows(err):
		return core.NotFoundf("“%s” is not locked", n.Name)
	case err != nil:
		return err
	case cur != l.kdf:
		return errLockChanged()
	}
	return nil
}

// CloseNodeLock implements core.FileLocks.
func (svc *Service) CloseNodeLock(ctx context.Context, p *core.Principal, id string) error {
	_, l, err := svc.lockOf(ctx, p, id, core.PermView, "")
	if err != nil {
		return err
	}
	svc.locks.drop(lockHolder(p), l.ID)
	return nil
}

// UpdateNodeLock implements core.FileLocks. The key pair stays the same, so
// nothing else has to be re-keyed; every session has to enter the new
// password.
func (svc *Service) UpdateNodeLock(ctx context.Context, p *core.Principal, id string, in core.LockUpdate) (*core.NodeLock, error) {
	n, l, err := svc.lockOf(ctx, p, id, core.PermManage, "")
	if err != nil {
		return nil, err
	}
	if !n.Locked {
		return nil, core.Errorf(core.ErrConflict, "the password belongs to the folder “%s”: change it there", l.NodeName)
	}
	if err := mayLock(n); err != nil {
		return nil, err
	}
	newPw := in.NewPassword.Reveal()
	if newPw != "" {
		if newPw, err = cleanLockPassword("new_password", newPw); err != nil {
			return nil, err
		}
	} else if in.Hint == nil {
		return nil, core.Invalid("new_password", "enter a new password")
	}
	hint := l.Hint
	if in.Hint != nil {
		pw := newPw
		if pw == "" {
			pw = in.Password.Reveal()
		}
		if hint, err = cleanLockHint(*in.Hint, pw); err != nil {
			return nil, err
		}
	} else if newPw != "" {
		hint = "" // it described the old password
	}
	key, err := svc.checkLockPassword(ctx, p, l, in.Password.Reveal())
	if err != nil {
		return nil, err
	}
	kdf, enc := l.kdf, l.enc
	if newPw != "" {
		if kdf, enc, err = svc.sealLockKey(ctx, l.ID, newPw, key); err != nil {
			return nil, err
		}
	}
	err = svc.write(ctx, p, func(o *op) error {
		n, err := o.authorize(id, core.PermManage, authOpt{allowTrashed: true, lock: lockAny, noAdminAudit: true})
		if err != nil {
			return err
		}
		if err := mayLock(n); err != nil {
			return err
		}
		if err := o.sameLock(n, l); err != nil {
			return err
		}
		if newPw == "" {
			_, err = o.q.ExecContext(o.ctx, `UPDATE node_locks SET hint = ?, updated_at = ? WHERE id = ?`, hint, o.ms, l.ID)
		} else {
			_, err = o.q.ExecContext(o.ctx, `UPDATE node_locks SET kdf = ?, private_key_enc = ?, hint = ?, updated_at = ? WHERE id = ?`,
				kdf, enc, hint, o.ms, l.ID)
		}
		if err != nil {
			return err
		}
		o.audit(nodeAudit(core.ActFileLockChange, &n.Node, map[string]any{"password": newPw != "", "hint": in.Hint != nil}))
		return nil
	})
	if err != nil {
		return nil, err
	}
	if newPw != "" {
		svc.scrubNow(ctx)
		svc.locks.dropLock(l.ID)
		svc.locks.put(lockHolder(p), l.ID, key, svc.env.Now(), svc.lockIdle())
	}
	return svc.NodeLock(ctx, p, id)
}

// RemoveNodeLock implements core.FileLocks.
func (svc *Service) RemoveNodeLock(ctx context.Context, p *core.Principal, id, password string) (*core.Node, error) {
	n, l, err := svc.lockOf(ctx, p, id, core.PermManage, "")
	if err != nil {
		return nil, err
	}
	if !n.Locked {
		return nil, core.Errorf(core.ErrConflict, "the password belongs to the folder “%s”: remove it there", l.NodeName)
	}
	if err := mayLock(n); err != nil {
		return nil, err
	}
	key, err := svc.checkLockPassword(ctx, p, l, password)
	if err != nil {
		return nil, err
	}
	ctx = context.WithoutCancel(ctx) // as in SetNodeLock
	err = svc.write(ctx, p, func(o *op) error {
		n, err := o.authorize(id, core.PermManage, authOpt{allowTrashed: true, lock: lockAny, noAdminAudit: true})
		if err != nil {
			return err
		}
		if err := mayLock(n); err != nil {
			return err
		}
		if err := o.sameLock(n, l); err != nil {
			return err
		}
		o.lockKeys = map[string]hpke.PrivateKey{l.ID: key}
		if err := o.relock(n.ID, ""); err != nil {
			return err
		}
		if err := o.syncLocks(); err != nil { // while the lock still has its sealed keys
			return err
		}
		if _, err := o.q.ExecContext(o.ctx, `DELETE FROM node_locks WHERE id = ?`, l.ID); err != nil {
			return err
		}
		o.audit(nodeAudit(core.ActFileLockRemove, &n.Node, nil))
		return nil
	})
	if err != nil {
		return nil, err
	}
	svc.locks.dropLock(l.ID)
	return svc.Get(ctx, p, id)
}

// ForgetLocks implements core.FileLocks.
func (svc *Service) ForgetLocks(p *core.Principal) {
	if h := lockHolder(p); h != "" {
		svc.locks.dropHolder(h)
	}
}
