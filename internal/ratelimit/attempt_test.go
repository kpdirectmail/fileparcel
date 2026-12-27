package ratelimit

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

// Begin never lets more checks run at once than the bucket has tokens, and
// only wrong guesses cost one.
func TestAttemptsHoldTheirToken(t *testing.T) {
	r, clk, _, _ := newTest(t)
	r.Configure("pw", 60, 3)

	var mu sync.Mutex
	var open []*Attempt
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			if a, ok, _ := r.Begin("pw", "k"); ok {
				mu.Lock()
				open = append(open, a)
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if len(open) != 3 {
		t.Fatalf("%d attempts at once with 3 tokens", len(open))
	}
	if got := r.Tokens("pw", "k"); got != 0 {
		t.Fatalf("tokens while 3 are set aside: %v", got)
	}
	if ok, retry := r.Allow("pw", "k"); ok || retry <= 0 {
		t.Fatalf("Allow took a token that was set aside (ok=%v retry=%v)", ok, retry)
	}
	if _, ok, retry := r.Begin("pw", "other"); !ok || retry != 0 {
		t.Fatal("another key is limited too")
	}

	open[0].Release()
	open[0].Spend() // only the first call counts
	if got := r.Tokens("pw", "k"); got != 1 {
		t.Fatalf("tokens after a release: %v", got)
	}
	open[1].Spend()
	open[1].Release()
	open[2].Spend()
	if got := r.Tokens("pw", "k"); got != 1 {
		t.Fatalf("tokens after two wrong guesses: %v", got)
	}
	a, ok, _ := r.Begin("pw", "k")
	if !ok {
		t.Fatal("the last token was refused")
	}
	a.Spend()
	if _, ok, retry := r.Begin("pw", "k"); ok || retry <= 0 || retry > time.Second {
		t.Fatalf("empty bucket: ok=%v retry=%v", ok, retry)
	}
	clk.Add(time.Second)
	if _, ok, _ := r.Begin("pw", "k"); !ok {
		t.Fatal("no token after the refill time")
	}

	// Disabled buckets and a nil registry never limit.
	if a, ok, _ := r.Begin("unknown", "k"); a != nil || !ok {
		t.Fatal("unknown bucket")
	}
	var none *Registry
	a, ok, _ = none.Begin("pw", "k")
	if !ok {
		t.Fatal("nil registry")
	}
	a.Spend()
	a.Release()
}

// A flood of client addresses must not push out the counters of accounts
// and shares.
func TestProtectedBucketsSurviveAFlood(t *testing.T) {
	r, _, _, _ := newTest(t)
	r.maxKeys = 100
	r.Configure("clients", 60, 5)
	for range AuthFunnelUserBurst {
		r.Allow(BucketAuthFunnelUser, "usr_1")
	}
	for i := range 1000 {
		r.Allow("clients", fmt.Sprint("2001:db8::", i))
	}
	if ok, _ := r.Allow(BucketAuthFunnelUser, "usr_1"); ok {
		t.Fatal("a flood of other keys gave the account a fresh allowance")
	}
	if n := r.Len(); n != 101 {
		t.Fatalf("%d limiters kept, want 100 + 1", n)
	}
	// The protected table is bounded as well.
	for i := range 1000 {
		r.Allow(BucketFunnelSharePW, fmt.Sprint("shr_", i))
	}
	if n := r.Len(); n != 200 {
		t.Fatalf("%d limiters kept, want 100 + 100", n)
	}
	r.Reset(BucketFunnelSharePW, "shr_999")
	if n := r.Len(); n != 199 {
		t.Fatalf("Reset of a protected key: %d", n)
	}
	r.Configure(BucketFunnelSharePW, 0, 0)
	if n := r.Len(); n != 100+1-1 && n != 100 {
		t.Fatalf("disabling a protected bucket kept its limiters: %d", n)
	}
}
