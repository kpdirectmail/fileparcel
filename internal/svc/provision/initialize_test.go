package provision

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"fileparcel/internal/app"
	"fileparcel/internal/home"
)

func TestInitialize(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "fp")
	var built *home.Home
	cleaned := 0
	w := newWorld(t)
	build := func(ctx context.Context, h *home.Home) (*app.Deps, func(), error) {
		built = h
		// The lock is held while the services exist.
		if _, err := h.Lock(); !errors.Is(err, home.ErrLocked) {
			t.Errorf("home not locked during build: %v", err)
		}
		return w.d, func() { cleaned++ }, nil
	}
	res, err := Initialize(ctx, dir, ConfigOptions{Name: "box", HTTPSPort: 9443}, Options{Admin: "admin"}, build)
	if err != nil {
		t.Fatal(err)
	}
	if built == nil || built.Dir() != dir || res.Home != dir || res.Owner != "admin" || cleaned != 1 {
		t.Fatalf("res %+v built %v cleaned %d", res, built, cleaned)
	}
	if !home.IsHome(dir) {
		t.Fatal("no fileparcel.toml")
	}
	unlock, err := built.Lock()
	if err != nil {
		t.Fatalf("lock not released: %v", err)
	}
	unlock()

	// Existing home.
	if _, err := Initialize(ctx, dir, ConfigOptions{}, Options{}, build); !errors.Is(err, ErrExists) {
		t.Fatalf("existing: %v", err)
	}
}

func TestInitializeRollsBack(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	w.certs.err = errors.New("ca failed")
	dir := filepath.Join(t.TempDir(), "fp")
	_, err := Initialize(ctx, dir, ConfigOptions{}, Options{Admin: "admin"},
		func(context.Context, *home.Home) (*app.Deps, func(), error) { return w.d, nil, nil })
	if err == nil || !strings.Contains(err.Error(), "ca failed") {
		t.Fatalf("err %v", err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("failed init left the home behind")
	}

	// Build failures roll back too; invalid options fail before anything is created.
	_, err = Initialize(ctx, dir, ConfigOptions{}, Options{},
		func(context.Context, *home.Home) (*app.Deps, func(), error) { return nil, nil, errors.New("db broken") })
	if err == nil || !strings.Contains(err.Error(), "db broken") {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("left behind after build failure")
	}
	if _, err := Initialize(ctx, dir, ConfigOptions{}, Options{Access: "open"}, nil); err == nil {
		t.Fatal("nil builder accepted")
	}
	called := false
	if _, err := Initialize(ctx, dir, ConfigOptions{}, Options{Access: "open"},
		func(context.Context, *home.Home) (*app.Deps, func(), error) { called = true; return nil, nil, nil }); err == nil || called {
		t.Fatal("invalid options accepted")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("invalid options created the home")
	}
	// Incomplete services.
	if _, err := Initialize(ctx, dir, ConfigOptions{}, Options{},
		func(context.Context, *home.Home) (*app.Deps, func(), error) { return &app.Deps{}, nil, nil }); err == nil {
		t.Fatal("incomplete deps accepted")
	}
}

// Two initialisers of one directory (two containers on an empty volume): one
// wins, the other gets ErrExists or ErrLocked and never removes the winner's
// files.
func TestInitializeConcurrent(t *testing.T) {
	ctx := context.Background()
	for i := range 40 {
		dir := filepath.Join(t.TempDir(), "fp")
		if i%2 == 0 {
			if err := os.Mkdir(dir, 0o750); err != nil {
				t.Fatal(err)
			}
		}
		var wg sync.WaitGroup
		start := make(chan struct{})
		errs := make([]error, 2)
		for g := range errs {
			w := newWorld(t)
			build := func(ctx context.Context, h *home.Home) (*app.Deps, func(), error) {
				if err := os.WriteFile(h.Path("data", "marker"), []byte("x"), 0o600); err != nil {
					return nil, nil, err
				}
				time.Sleep(2 * time.Millisecond)
				return w.d, nil, nil
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				_, errs[g] = Initialize(ctx, dir, ConfigOptions{}, Options{Admin: "admin"}, build)
			}()
		}
		close(start)
		wg.Wait()
		ok := 0
		for _, err := range errs {
			switch {
			case err == nil:
				ok++
			case errors.Is(err, ErrExists), errors.Is(err, home.ErrLocked):
			default:
				t.Fatalf("round %d: unexpected error %v", i, err)
			}
		}
		if ok != 1 {
			t.Fatalf("round %d: %d initialisers succeeded (%v)", i, ok, errs)
		}
		if !home.IsHome(dir) {
			t.Fatalf("round %d: fileparcel.toml removed", i)
		}
		if _, err := os.Stat(filepath.Join(dir, "data", "marker")); err != nil {
			t.Fatalf("round %d: the winner's data removed: %v", i, err)
		}
	}

	// A directory locked by someone else is left alone.
	dir := t.TempDir()
	h, err := home.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	unlock, err := h.Lock()
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	w := newWorld(t)
	_, err = Initialize(ctx, dir, ConfigOptions{}, Options{Admin: "admin"},
		func(context.Context, *home.Home) (*app.Deps, func(), error) { return w.d, nil, nil })
	if !errors.Is(err, home.ErrLocked) {
		t.Fatalf("locked dir: %v", err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 || entries[0].Name() != "run" {
		t.Fatalf("locked dir changed: %v", entries)
	}
}

// A refused directory does not get a run/ from the lock.
func TestInitializeRefusalLeavesDirAlone(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	w := newWorld(t)
	_, err := Initialize(context.Background(), dir, ConfigOptions{}, Options{Admin: "admin"},
		func(context.Context, *home.Home) (*app.Deps, func(), error) { return w.d, nil, nil })
	if err == nil || !strings.Contains(err.Error(), "not empty") {
		t.Fatalf("err %v", err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Fatalf("refused dir changed: %v", entries)
	}
}

// An initialisation that was killed (power failure, kill -9) leaves a
// directory that is not a home; the next one removes what it had made, and
// nothing else, and starts again.
func TestInitializeAfterInterruption(t *testing.T) {
	ctx := context.Background()
	// interrupt runs an initialisation of dir up to the build of the
	// services and copies what is on the disk then to a new directory.
	interrupt := func(t *testing.T, dir string) string {
		t.Helper()
		cut := filepath.Join(t.TempDir(), "cut")
		_, err := Initialize(ctx, dir, ConfigOptions{Name: "first"}, Options{Admin: "admin"},
			func(_ context.Context, h *home.Home) (*app.Deps, func(), error) {
				if err := os.WriteFile(h.Path("keys", "half.key"), []byte("half"), 0o600); err != nil {
					return nil, nil, err
				}
				if err := os.CopyFS(cut, os.DirFS(h.Dir())); err != nil {
					return nil, nil, err
				}
				return nil, nil, errors.New("killed")
			})
		if err == nil {
			t.Fatal("not interrupted")
		}
		return cut
	}
	build := func(t *testing.T) Builder {
		w := newWorld(t)
		return func(context.Context, *home.Home) (*app.Deps, func(), error) { return w.d, nil, nil }
	}

	t.Run("starts again", func(t *testing.T) {
		src := filepath.Join(t.TempDir(), "fp")
		if err := os.MkdirAll(filepath.Join(src, "docs"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(src, "docs", "mine.md"), []byte("mine"), 0o644); err != nil {
			t.Fatal(err)
		}
		dir := interrupt(t, src)
		h, err := home.New(dir)
		if err != nil {
			t.Fatal(err)
		}
		if h.Exists() || !h.Unfinished() {
			t.Fatalf("half a home passes for a home: exists %v unfinished %v", h.Exists(), h.Unfinished())
		}
		res, err := Initialize(ctx, dir, ConfigOptions{Name: "second"}, Options{Admin: "admin"}, build(t))
		if err != nil {
			t.Fatal(err)
		}
		if res.Owner != "admin" || !h.Exists() || h.Unfinished() {
			t.Fatalf("res %+v exists %v unfinished %v", res, h.Exists(), h.Unfinished())
		}
		if _, err := os.Stat(h.Path("keys", "half.key")); !os.IsNotExist(err) {
			t.Fatalf("the first try's key is still there: %v", err)
		}
		if b, _ := os.ReadFile(h.Path("docs", "mine.md")); string(b) != "mine" {
			t.Fatal("removed a file that was there before")
		}
		if b, _ := os.ReadFile(h.Config()); !strings.Contains(string(b), "second") {
			t.Fatalf("config of the first try:\n%s", b)
		}
	})

	t.Run("never removes files or backups", func(t *testing.T) {
		for _, name := range []string{"data/blobs/ab/blob", "backups/a.fpbak", "service/installed.json"} {
			dir := interrupt(t, filepath.Join(t.TempDir(), "fp"))
			f := filepath.Join(dir, name)
			if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := Initialize(ctx, dir, ConfigOptions{}, Options{Admin: "admin"}, build(t))
			if err == nil || !strings.Contains(err.Error(), "nothing was changed") {
				t.Fatalf("%s: err %v", name, err)
			}
			for _, keep := range []string{f, filepath.Join(dir, "keys", "half.key")} {
				if _, err := os.Stat(keep); err != nil {
					t.Fatal(err)
				}
			}
		}
	})

	t.Run("marker cut off", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, home.InitMarker), []byte(`{"exis`), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Initialize(ctx, dir, ConfigOptions{}, Options{Admin: "admin"}, build(t)); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("marker is a link", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.Symlink("/dev/zero", filepath.Join(dir, home.InitMarker)); err != nil {
			t.Fatal(err)
		}
		if _, err := Initialize(ctx, dir, ConfigOptions{}, Options{Admin: "admin"}, build(t)); err == nil || !strings.Contains(err.Error(), "nothing was changed") {
			t.Fatalf("err %v", err)
		}
	})

	t.Run("still at work", func(t *testing.T) {
		dir := interrupt(t, filepath.Join(t.TempDir(), "fp"))
		h, err := home.New(dir)
		if err != nil {
			t.Fatal(err)
		}
		unlock, err := h.Lock()
		if err != nil {
			t.Fatal(err)
		}
		defer unlock()
		if _, err := Initialize(ctx, dir, ConfigOptions{}, Options{Admin: "admin"}, build(t)); !errors.Is(err, home.ErrLocked) {
			t.Fatalf("err %v", err)
		}
		if !h.Unfinished() {
			t.Fatal("touched a home that another process is making")
		}
	})
}
