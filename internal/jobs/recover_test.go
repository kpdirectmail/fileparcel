package jobs

import (
	"context"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"fileparcel/internal/core"
	"fileparcel/internal/db"
)

// shiftClock is the real clock plus an offset the test changes.
type shiftClock struct{ off atomic.Int64 }

func (c *shiftClock) Now() time.Time      { return time.Now().Add(time.Duration(c.off.Load())) }
func (c *shiftClock) set(d time.Duration) { c.off.Store(int64(d)) }
func waitUntil(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !ok(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("timed out waiting for: " + what)
		}
	}
}

// TestResultRecordedLate: the disk is full at the moment a scheduled job
// ends. Its row used to say "running" until the next restart, and every later
// run of the schedule was skipped.
func TestResultRecordedLate(t *testing.T) {
	te := newTestEnv(t)
	clk := &shiftClock{}
	te.env.Clock = clk
	ctx := context.Background()
	var runs atomic.Int64
	te.svc.Register("test.backup", func(_ context.Context, h core.JobHandle) error {
		if runs.Add(1) > 1 {
			return nil
		}
		// "database or disk is full" for every statement that needs room.
		if _, err := te.env.DB.Writer().Exec(`PRAGMA max_page_count = 1`); err != nil {
			t.Error(err)
		}
		h.SetResult(strings.Repeat("x", 20000))
		return core.Errorf(core.ErrQuota, "%s", strings.Repeat("no space left on device ", 60))
	}, core.JobOptions{})
	if err := te.svc.Schedule("backup.schedule_full", "* * * * *", "test.backup", nil); err != nil {
		t.Fatal(err)
	}
	te.start(t)
	clk.set(2 * time.Minute)
	te.svc.signal(te.svc.schedWake)
	waitUntil(t, "a result that could not be written", func() bool {
		te.svc.mu.Lock()
		defer te.svc.mu.Unlock()
		return len(te.svc.unsaved) == 1
	})
	state := func() (st string) {
		_ = te.env.DB.QueryRow(ctx, `SELECT state FROM jobs WHERE kind = 'test.backup' ORDER BY created_at LIMIT 1`).Scan(&st)
		return st
	}
	if st := state(); st != core.JobRunning {
		t.Fatalf("the test did not fill the disk: %s", st)
	}
	if _, err := te.env.DB.Writer().Exec(`PRAGMA max_page_count = 1073741823`); err != nil { // room again
		t.Fatal(err)
	}
	waitUntil(t, "the result", func() bool { return state() == core.JobFailed })
	clk.set(4 * time.Minute)
	te.svc.signal(te.svc.schedWake)
	waitUntil(t, "the next scheduled run", func() bool { return runs.Load() == 2 })
}

// TestInlineResultNotRecorded: a job that an offline command runs fails, and
// its result cannot be written, as on a full disk. The command read
// "running" back, took that for no failure and said that all is well.
func TestInlineResultNotRecorded(t *testing.T) {
	te := newTestEnv(t)
	ctx := context.Background()
	te.svc.Register("test.verify", func(_ context.Context, h core.JobHandle) error {
		h.SetResult(map[string]int{"files": 3})
		return core.Errorf(core.ErrQuota, "no space left on device")
	}, core.JobOptions{})
	if _, err := te.env.DB.Exec(ctx, `CREATE TRIGGER t_full BEFORE UPDATE ON jobs BEGIN SELECT RAISE(ABORT, 'full'); END`); err != nil {
		t.Fatal(err)
	}
	j, err := te.svc.RunInline(ctx, "test.verify", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if j.State != core.JobFailed || j.Error != "no space left on device" || string(j.Result) != `{"files":3}` || j.FinishedAt == nil {
		t.Errorf("job is %s, error %q, result %q; want failed with its error and result", j.State, j.Error, j.Result)
	}
}

// TestCancelKeepsLateResult: a job is over but its result could not be written
// yet, so its row still says "running". Canceling it wrote "canceled" over a
// result that was waiting to be written, and that result was lost.
func TestCancelKeepsLateResult(t *testing.T) {
	te := newTestEnv(t)
	ctx := context.Background()
	te.svc.Register("test.backup", func(_ context.Context, h core.JobHandle) error { return nil }, core.JobOptions{})
	id, err := te.svc.Enqueue(ctx, "test.backup", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := te.env.DB.Writer().Exec(`UPDATE jobs SET state = 'running' WHERE id = ?`, id); err != nil {
		t.Fatal(err)
	}
	te.svc.unsaved = []jobResult{{id: id, state: core.JobSucceeded, result: []byte(`{"files":3}`), at: te.env.Now()}}
	err = te.svc.Cancel(ctx, id)
	te.svc.saveUnsaved()
	j, gerr := te.svc.Get(ctx, id)
	if gerr != nil {
		t.Fatal(gerr)
	}
	if j.State != core.JobSucceeded || string(j.Result) != `{"files":3}` {
		t.Errorf("job is %s with result %q, want succeeded with its result", j.State, j.Result)
	}
	if core.AsError(err) == nil || core.AsError(err).Code != "conflict" {
		t.Errorf("Cancel of a finished job: %v, want conflict", err)
	}
}

// TestNextRunPulledBack: the clock was far ahead when the next runs were
// computed. After it was set right the schedules waited for that time, across
// restarts.
func TestNextRunPulledBack(t *testing.T) {
	te := newTestEnv(t)
	clk := &shiftClock{}
	te.env.Clock = clk
	ctx := context.Background()
	var runs atomic.Int64
	te.svc.Register("test.backup", func(context.Context, core.JobHandle) error { runs.Add(1); return nil }, core.JobOptions{})
	clk.set(10 * 365 * 24 * time.Hour)
	if err := te.svc.Schedule("backup.schedule_meta", "0 3 * * *", "test.backup", nil); err != nil {
		t.Fatal(err)
	}
	clk.set(0)
	te.start(t)
	waitUntil(t, "a next run within a day", func() bool {
		var next int64
		_ = te.env.DB.QueryRow(ctx, `SELECT next_run_at FROM schedules WHERE name = 'backup.schedule_meta'`).Scan(&next)
		return next != 0 && time.Until(db.FromMs(next)) < 26*time.Hour
	})
	if runs.Load() != 0 {
		t.Fatal("it ran although it was not due")
	}
	clk.set(26 * time.Hour)
	te.svc.signal(te.svc.schedWake)
	waitUntil(t, "the run of the next day", func() bool { return runs.Load() == 1 })
}

// TestClaimFailureWaitsForPoll: the database refuses the write that claims a
// queued job (disk full, I/O error). Giving the worker back woke the
// dispatcher, which tried again at once: a busy loop with one log line per
// try, on a disk that is already full.
func TestClaimFailureWaitsForPoll(t *testing.T) {
	te := newTestEnv(t)
	ctx := context.Background()
	var log countWriter
	te.env.Log = slog.New(slog.NewTextHandler(&log, nil))
	te.svc.log = te.env.Log
	var runs atomic.Int64
	te.svc.Register("test.claim", func(context.Context, core.JobHandle) error {
		runs.Add(1)
		return nil
	}, core.JobOptions{})
	if _, err := te.env.DB.Writer().Exec(`CREATE TRIGGER full BEFORE UPDATE ON jobs WHEN NEW.state = 'running'
		BEGIN SELECT RAISE(FAIL, 'database or disk is full'); END`); err != nil {
		t.Fatal(err)
	}
	id, err := te.svc.Enqueue(ctx, "test.claim", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	te.start(t)
	waitUntil(t, "a failed claim", func() bool { return log.n.Load() > 0 })
	time.Sleep(10 * pollInterval)
	if n := log.n.Load(); n > 20 {
		t.Errorf("%d tries within about 10 poll intervals", n)
	}
	if _, err := te.env.DB.Writer().Exec(`DROP TRIGGER full`); err != nil {
		t.Fatal(err)
	}
	if j := te.wait(t, id); j.State != core.JobSucceeded || runs.Load() != 1 {
		t.Fatalf("%s after %d runs, want one success once the database takes writes again", j.State, runs.Load())
	}
}

// countWriter counts the log lines that report a failed claim.
type countWriter struct{ n atomic.Int64 }

func (w *countWriter) Write(p []byte) (int, error) {
	if strings.Contains(string(p), "jobs: claim") {
		w.n.Add(1)
	}
	return len(p), nil
}
