package uploads

import (
	"context"
	"strings"

	"fileparcel/internal/core"
	"fileparcel/internal/db"
	"fileparcel/internal/names"
)

// Existing names are looked up when files are declared (DESIGN §8.1), so
// that the conflict policies that do not store the new file find out before
// any byte is sent rather than after the whole upload (or the zip job):
//
//   - mode=files, conflict "skip": a file whose name is taken is declared
//     "skipped" (nothing reserved, nothing to send);
//   - mode=files, conflict "fail": a taken name refuses the declaration (409);
//   - mode=zip: "fail" on a taken zip_name and "replace" onto a folder of that
//     name refuse it (409); "skip" declares every file "skipped", and the
//     batch completes without building the .zip.
//
// A path that leads into a folder locked with a password which this session
// has not opened is refused then too (423), whatever the policy: the commit
// would refuse it after the upload, and "skip" and "fail" would tell which
// names exist in there. So is replacing a locked file, unless it is open —
// and always in mode=zip, where a background job stores the .zip without the
// session that could open it.
//
// The node commit still applies the policy, so a name taken or freed in
// between is handled exactly as before.

// maxNumberedDirs bounds the "name (n)" folders followed while resolving a
// path (files.maxNumbered).
const maxNumberedDirs = 10_000

// taken is a live node holding a name.
type taken struct {
	id, name, kind string
	locked         bool   // covered by a password lock, its own or a folder's
	path           string // names.Key of where it is below the destination (set by target)
}

// folderRef is the folder that an uploaded path leads to (zero: it does not
// exist yet).
type folderRef struct {
	id   string
	path string // as in taken, with a "/" after every name
}

// nameCheck resolves declared paths against the destination folder the way
// files.CommitFile will commit them.
type nameCheck struct {
	ctx  context.Context
	q    querier
	root string
	dirs map[string]folderRef  // by rel folder path
	open func(id string) error // fails when the locked node id is not open for the uploader
}

func (svc *Service) newNameCheck(ctx context.Context, a core.UploadActor, root string) *nameCheck {
	return &nameCheck{ctx: ctx, q: svc.env.DB.Reader(), root: root, dirs: map[string]folderRef{}, open: func(id string) error {
		_, err := svc.files.Authorize(ctx, a.P, id, core.PermEdit)
		return err
	}}
}

// child returns the live node of folder parentID with the name key key.
func (c *nameCheck) child(parentID, key string) (*taken, error) {
	var t taken
	err := c.q.QueryRowContext(c.ctx, `SELECT id, name, kind, lock_id IS NOT NULL FROM nodes
		WHERE parent_id = ? AND name_key = ? AND trashed_at IS NULL`, parentID, key).Scan(&t.id, &t.name, &t.kind, &t.locked)
	if db.IsNoRows(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// folder returns the folder that the path segs (below the destination)
// resolves to. As files.CommitFile creates missing folders, a file holding
// a folder's name moves the folder to "name (1)", "name (2)", …
// (names.FindNumbered, as there).
func (c *nameCheck) folder(segs []string) (folderRef, error) {
	if len(segs) == 0 {
		return folderRef{id: c.root}, nil
	}
	k := strings.Join(segs, "/")
	if d, ok := c.dirs[k]; ok {
		return d, nil
	}
	parent, err := c.folder(segs[:len(segs)-1])
	if err != nil {
		return folderRef{}, err
	}
	var out folderRef
	if parent.id != "" {
		name := segs[len(segs)-1]
		var dir *taken // nil: created at commit
		n, err := names.FindNumbered(0, maxNumberedDirs, func(n int) (bool, error) {
			t, err := c.child(parent.id, names.Key(names.Numbered(name, n, true)))
			if err != nil || t != nil && t.kind != core.KindFolder {
				return false, err
			}
			dir = t
			return true, nil
		})
		if err != nil {
			return folderRef{}, err
		}
		if n >= 0 && dir != nil {
			if dir.locked {
				if err := c.open(dir.id); err != nil {
					return folderRef{}, err
				}
			}
			out = folderRef{id: dir.id, path: parent.path + names.Key(dir.name) + "/"}
		}
	}
	c.dirs[k] = out
	return out, nil
}

// target returns the node that holds relPath now (nil when none).
func (c *nameCheck) target(relPath string) (*taken, error) {
	segs := strings.Split(relPath, "/")
	dir, err := c.folder(segs[:len(segs)-1])
	if err != nil || dir.id == "" {
		return nil, err
	}
	key := names.Key(segs[len(segs)-1])
	t, err := c.child(dir.id, key)
	if t != nil {
		t.path = dir.path + key
	}
	return t, err
}

// preflight applies the declaration-time checks above to the entries of
// batch b and marks the entries to declare "skipped". For a mode=zip batch
// it reports whether the .zip is skipped; an AddFiles call passes
// zipSkipped for a batch that already skips it.
func (svc *Service) preflight(ctx context.Context, a core.UploadActor, b *core.UploadBatch, entries []entry, zipSkipped bool) (bool, error) {
	switch {
	case b.ShareID != "": // file requests always rename
		return false, nil
	case b.Mode == core.UploadModeZip:
		skip := zipSkipped
		if !skip && b.Conflict != core.ConflictRename {
			t, err := svc.newNameCheck(ctx, a, b.FolderID).target(b.ZipName)
			if err != nil {
				return false, err
			}
			switch {
			case t == nil:
			case b.Conflict == core.ConflictFail:
				return false, core.Errorf(core.ErrConflict, "“%s” already exists in this folder", t.name)
			case b.Conflict == core.ConflictSkip:
				skip = true
			case b.Conflict == core.ConflictReplace && t.kind != core.KindFile:
				return false, core.Errorf(core.ErrConflict, "“%s” is a folder and cannot be replaced by a file", t.name)
			case b.Conflict == core.ConflictReplace && t.locked && !svc.sameLock(ctx, t.id, b.FolderID):
				return false, core.Errorf(core.ErrConflict, "“%s” has a password of its own, so it cannot be replaced by a new .zip: choose another name, or remove the password first", t.name)
			}
		}
		if skip {
			for i := range entries {
				if entries[i].kind == core.UploadKindFile {
					entries[i].skipped = true
				}
			}
		}
		return skip, nil
	}
	byName := b.Conflict == core.ConflictSkip || b.Conflict == core.ConflictFail
	if !byName { // only locks matter: usually there are none
		var locks bool
		if err := svc.env.DB.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM node_locks)`).Scan(&locks); err != nil || !locks {
			return false, err
		}
	}
	check := svc.newNameCheck(ctx, a, b.FolderID)
	for i := range entries {
		e := &entries[i]
		if e.kind != core.UploadKindFile {
			if _, err := check.folder(strings.Split(e.relPath, "/")); err != nil {
				return false, err
			}
			continue
		}
		t, err := check.target(e.relPath)
		if err != nil {
			return false, err
		}
		switch {
		case t == nil:
		case b.Conflict == core.ConflictFail:
			return false, core.Errorf(core.ErrConflict, "“%s” already exists in this folder", e.relPath)
		case b.Conflict == core.ConflictSkip:
			// not for a name that a file declared earlier has taken (policyFor)
			twin, err := svc.storedTwin(ctx, b.ID, e.ref, t)
			if err != nil {
				return false, err
			}
			e.skipped = !twin
		case b.Conflict == core.ConflictReplace && t.locked:
			if err := check.open(t.id); err != nil {
				return false, err
			}
		}
	}
	return false, nil
}

// sameLock reports whether two nodes are covered by the same password lock:
// a file in a locked folder, unlike one with a password of its own, can be
// replaced without the session that has it open.
func (svc *Service) sameLock(ctx context.Context, a, b string) bool {
	var same bool
	err := svc.env.DB.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM nodes a JOIN nodes b ON b.lock_id = a.lock_id WHERE a.id = ? AND b.id = ?)`,
		a, b).Scan(&same)
	return err == nil && same
}

// sendBytes returns the declared bytes of the files that will be sent (not
// declared skipped).
func sendBytes(entries []entry) int64 {
	var n int64
	for _, e := range entries {
		if e.kind == core.UploadKindFile && !e.skipped {
			n += e.size
		}
	}
	return n
}
