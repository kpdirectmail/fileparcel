package provision

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"fileparcel/internal/app"
	"fileparcel/internal/home"
)

// Builder constructs the services over a prepared home and returns a
// cleanup func (never nil on success). In production it is wire.Build in
// app.ModeOffline followed by wire.Start (only the network service starts);
// tests pass fakes.
type Builder func(ctx context.Context, h *home.Home) (*app.Deps, func(), error)

// Initialize creates and provisions a new home in dir: the checks of
// PrepareHome, the home lock, layout and fileparcel.toml, build, Provision,
// cleanup. It is the whole of `fileparcel init`, the fresh-install step of
// `fileparcel install` and `serve --init-if-missing` (DESIGN §12, §14.2 step
// 3, §14.7).
//
// Options and the directory are checked before anything is created. The
// layout, provisioning and any rollback all happen under the home lock, so
// of two concurrent initialisers of one directory (two containers starting
// on an empty volume) the second gets home.ErrLocked, or ErrExists once the
// first has finished, and never writes or removes anything. On any failure
// after the layout was created the home is removed again (Prepared.Remove:
// only what init created), so a failed init can simply be retried. One that
// was killed leaves home.InitMarker, and the next call removes what it made.
// ErrExists (wrapped) is returned when dir already is a home.
func Initialize(ctx context.Context, dir string, c ConfigOptions, o Options, build Builder) (*Result, error) {
	if build == nil {
		return nil, errors.New("provision: no service builder")
	}
	if err := o.Validate(); err != nil {
		return nil, err
	}
	h, err := home.New(dir)
	if err != nil {
		return nil, err
	}
	if h.Unfinished() {
		if err := discardUnfinished(h); err != nil {
			return nil, err
		}
	}
	// Check first: the lock creates run/, which a refused directory must
	// not get. What existed before is recorded here, before the lock.
	p, err := inspectHome(h, c)
	if err != nil {
		if !errors.Is(err, ErrExists) && lockedByOther(h) {
			// Another initialiser is at work in dir: what failed the
			// check are its half-written files.
			return nil, home.ErrLocked
		}
		return nil, err
	}
	unlock, err := h.Lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	// Check again under the lock: another initialiser may have finished (or
	// left a damaged home behind) between the first check and the lock.
	if _, err := inspectHome(h, c); err != nil {
		return nil, err
	}
	if err := p.mark(); err != nil {
		return nil, err
	}
	if err := p.create(); err != nil {
		return nil, err
	}
	res, err := provisionPrepared(ctx, p, o, build)
	if err == nil {
		err = unmark(h)
	}
	if err != nil {
		if rerr := p.Remove(); rerr != nil {
			err = fmt.Errorf("%w (and cleaning up %s failed: %v)", err, p.Home.Dir(), rerr)
		}
		return nil, err
	}
	return res, nil
}

// provisionPrepared builds the services and provisions the home (the caller
// holds the home lock).
func provisionPrepared(ctx context.Context, p *Prepared, o Options, build Builder) (*Result, error) {
	d, cleanup, err := build(ctx, p.Home)
	if err != nil {
		return nil, fmt.Errorf("build services: %w", err)
	}
	if cleanup != nil {
		defer cleanup()
	}
	if d == nil || d.Env == nil || d.Keys == nil || d.Certs == nil || d.Network == nil || d.Auth == nil || d.Users == nil {
		return nil, errors.New("provision: incomplete services")
	}
	res, err := Provision(ctx, d, o)
	if err != nil {
		return nil, err
	}
	res.Home = p.Home.Dir()
	return res, nil
}

// lockedByOther reports whether another process holds the lock of h, without
// creating run/ when there is no lock file.
func lockedByOther(h *home.Home) bool {
	if _, err := os.Lstat(h.LockFile()); err != nil {
		return false
	}
	unlock, err := h.Lock()
	if err != nil {
		return errors.Is(err, home.ErrLocked)
	}
	unlock()
	return false
}

// initMark is the content of home.InitMarker: what was in the directory
// before the initialisation, which is not its to remove.
type initMark struct {
	Existed []string `json:"existed"`
}

// mark writes home.InitMarker, to the disk before anything else is made.
func (p *Prepared) mark() error {
	m := initMark{Existed: []string{}}
	for name := range p.existed {
		m.Existed = append(m.Existed, name)
	}
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	path := p.Home.Path(home.InitMarker)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, home.ModeSecret) // never through a planted link
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err := errors.Join(err, f.Sync(), f.Close()); err != nil {
		_ = os.Remove(path)
		return err
	}
	return syncDir(p.Home.Dir())
}

// unmark ends the initialisation: from here on the directory is a home.
func unmark(h *home.Home) error {
	if err := os.Remove(h.Path(home.InitMarker)); err != nil {
		return err
	}
	return syncDir(h.Dir())
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

// discardUnfinished removes what an initialisation made that was killed
// (power failure, kill -9) before it ended. Nobody can have used it: without
// its end the directory is not a home (home.IsHome). Should it hold files,
// backups or the record of an installation all the same, nothing is removed.
func discardUnfinished(h *home.Home) error {
	unlock, err := h.Lock()
	if err != nil {
		return err // ErrLocked: it is still at work
	}
	defer unlock()
	st, err := os.Lstat(h.Path(home.InitMarker))
	if errors.Is(err, fs.ErrNotExist) {
		return nil // it has just ended
	}
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() || st.Size() > 1<<16 {
		return fmt.Errorf("%s was not made by FileParcel: nothing was changed", h.Path(home.InitMarker))
	}
	b, err := os.ReadFile(h.Path(home.InitMarker))
	if err != nil {
		return err
	}
	var m initMark
	if json.Unmarshal(b, &m) != nil {
		// Killed while it wrote the marker: it had made nothing else yet.
		return unmark(h)
	}
	// (The installer writes to service/ after the initialisation.)
	for _, dir := range []string{filepath.Join("data", "blobs"), "backups", "service"} {
		if slices.Contains(m.Existed, dir) {
			continue // stays as it is
		}
		if _, err := os.Lstat(h.Path(dir)); err == nil && !onlyEmptyDirs(h.Path(dir)) {
			return fmt.Errorf("%s holds an installation that was never finished (%s), but also files in %s/: nothing was changed; "+
				"move the directory away, or delete it if you do not need them", h.Dir(), home.InitMarker, dir)
		}
	}
	keep := map[string]bool{"run": true} // the lock
	for _, name := range m.Existed {
		keep[name] = true
	}
	entries, err := os.ReadDir(h.Dir())
	if err != nil {
		return err
	}
	for _, e := range entries {
		if name := e.Name(); !keep[name] && (layoutNames[name] || strings.HasPrefix(name, home.ConfigName)) {
			if err := os.RemoveAll(h.Path(name)); err != nil {
				return err
			}
		}
	}
	return unmark(h) // last: cut off here, the next call goes on
}
