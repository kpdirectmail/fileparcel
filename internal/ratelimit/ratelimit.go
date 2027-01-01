// Package ratelimit provides keyed token-bucket rate limiting (x/time/rate)
// with LRU/TTL eviction (DESIGN §2, §9.1, §9.3; owned by unit B).
//
// Buckets are named ("api", "login", "share", "unlock", …) and configured with
// Configure; keys within a bucket are usually a client IP or a user id. The
// four well-known buckets are configured from the ratelimit.* settings when
// the registry is created and re-configured live on settings.changed:
//
//	api     ratelimit.api_rps per second, burst ratelimit.api_burst
//	login   ratelimit.login_per_min per minute (burst = one minute's allowance)
//	share   ratelimit.share_per_min per minute (burst = one minute's allowance)
//	unlock  ratelimit.unlock_per_min per minute (burst = one minute's allowance)
//
// login_start gets LoginStartFactor times the login allowance: the requests
// of the sign-in pages that check no credential (starting a passkey
// ceremony, which the sign-in page does on every load for passkey autofill,
// and reading an invitation) must not use up the allowance of real attempts,
// yet stay bounded (pending passkey ceremonies are a bounded table).
//
// login, login_start, share and unlock each have an aggregate twin (BucketLoginNet, …) at
// NetFactor times their allowance, keyed by a global IPv6 /64 (mw.RateLimit):
// one host cannot take a fresh per-address bucket for every address of its
// /64, while every client keeps its own per-address allowance.
//
// Requests over Tailscale Funnel (the internet, DESIGN §10.6) have buckets
// of their own, on top of the others:
//
//	funnel            ratelimit.funnel_per_min per client (core.IPLimitKey: IPv6 per /64)
//	funnel_global     ratelimit.funnel_global_per_min for all Funnel requests (key "*")
//	auth_funnel_user     wrong passwords over Funnel per account: burst 10, 2 per hour
//	auth_funnel_client   the same per account and client address: burst 5, 1 per hour
//	auth_funnel_browser  the same per browser that signed in there before (instead of the two above): burst 10, 2 per hour
//	auth_funnel_code     wrong second-factor codes over Funnel per account: burst 10, 2 per hour
//	auth_funnel_stepup   wrong passwords and codes of a signed-in account confirming its identity: burst 10, 2 per hour
//	funnel_share_pw      wrong share passwords over Funnel per share: burst 20, 20 per hour
//
// Messages (package chat) have fixed limits per account:
//
//	chat_send    messages and conversation keys: burst 30, 60 per minute
//	chat_keys    new message keys and new direct conversations: burst 20, 30 per hour
//	chat_rekey   keys made because the last one could not be opened: burst 5, 5 per hour
//	chat_unlock  wrong message passwords and recovery keys: burst 10, 10 per hour
//
// A limit on wrong guesses has to hold for guesses made at the same time:
// Begin sets a token aside before the (slow) check, and the Attempt takes it
// (Spend) or gives it back (Release) when the outcome is known.
//
// Memory is bounded: at most MaxKeys (bucket, key) limiters are kept across
// all buckets, and as many again for the buckets of Protect, whose keys are
// accounts and shares: a flood of client addresses cannot push those out.
// The least recently used limiter is evicted when the cap is
// reached, and limiters idle for longer than their bucket's refill time (at
// least MinIdleTTL) are dropped lazily — an idle limiter is full again, so
// forgetting it never grants more than a fresh key would get.
package ratelimit

import (
	"container/list"
	"math"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"fileparcel/internal/core"
	"fileparcel/internal/events"
)

// Well-known bucket names.
const (
	BucketAPI    = "api"    // per IP, ratelimit.api_rps / api_burst
	BucketLogin  = "login"  // per IP, ratelimit.login_per_min
	BucketShare  = "share"  // per IP, ratelimit.share_per_min
	BucketUnlock = "unlock" // per IP, ratelimit.unlock_per_min

	// BucketLoginStart: per IP, LoginStartFactor × ratelimit.login_per_min
	// (passkey/begin and invitation look-ups, see the package comment).
	BucketLoginStart = "login_start"

	// Aggregates of login, login_start, share and unlock per global IPv6
	// /64, at NetFactor times the per-address allowance.
	BucketLoginNet      = "login_net"
	BucketLoginStartNet = "login_start_net"
	BucketShareNet      = "share_net"
	BucketUnlockNet     = "unlock_net"

	// Tailscale Funnel (requests from the internet).
	BucketFunnel         = "funnel"           // per client, ratelimit.funnel_per_min
	BucketFunnelGlobal   = "funnel_global"    // key "*", ratelimit.funnel_global_per_min
	BucketAuthFunnelUser = "auth_funnel_user" // per user id: wrong passwords over Funnel
	BucketFunnelSharePW  = "funnel_share_pw"  // per share id: wrong passwords over Funnel

	// BucketAuthFunnelClient: per user id and client address, wrong
	// passwords over Funnel, on top of BucketAuthFunnelUser. One address
	// cannot use up what an account has, nor what comes back per hour. Its
	// keys are not bounded, so it is not a protected bucket: losing a counter
	// leaves the limit of the account.
	BucketAuthFunnelClient = "auth_funnel_client"

	// BucketAuthFunnelBrowser: per known browser (auth.knownBrowser), wrong
	// passwords and codes over Funnel. Its owner gets in while somebody else
	// keeps the buckets of the account empty.
	BucketAuthFunnelBrowser = "auth_funnel_browser"

	// BucketAuthFunnelCode: per user id, wrong second-factor codes over
	// Funnel. Only whoever knows the password can use it up.
	BucketAuthFunnelCode = "auth_funnel_code"

	// BucketAuthFunnelStepUp: per user id, wrong passwords and codes of a
	// signed-in account over Funnel (step-up, password change). It is apart
	// from BucketAuthFunnelUser, which anybody who knows a username can
	// empty: that must not keep a signed-in person from confirming who they are.
	BucketAuthFunnelStepUp = "auth_funnel_stepup"

	// Messages, all per user id (see the package comment).
	BucketChatSend   = "chat_send"
	BucketChatKeys   = "chat_keys"
	BucketChatRekey  = "chat_rekey"
	BucketChatUnlock = "chat_unlock"
)

// Fixed allowances of the Funnel sign-in and share-password buckets: an
// internet attacker gets a few guesses per account or share and hour
// without locking the account out of the LAN (DESIGN §10.6).
const (
	AuthFunnelUserBurst    = 10
	AuthFunnelUserPerMin   = 2.0 / 60 // 2 per hour
	AuthFunnelClientBurst  = 5
	AuthFunnelClientPerMin = 1.0 / 60 // 1 per hour
	FunnelSharePWBurst     = 20
	FunnelSharePWPerMin    = 20.0 / 60 // 20 per hour
)

// NetFactor is how many clients' allowance one IPv6 /64 gets in the
// aggregate buckets.
const NetFactor = 8

// LoginStartFactor is how many sign-in allowances (ratelimit.login_per_min)
// the login_start bucket gets.
const LoginStartFactor = 4

// MaxKeys bounds the number of (bucket, key) limiters kept in memory.
const MaxKeys = 100_000

// MinIdleTTL is the minimum time an idle limiter is kept.
const MinIdleTTL = 5 * time.Minute

// maxIdleTTL caps the idle TTL of very slow buckets.
const maxIdleTTL = 24 * time.Hour

// evictPerCall bounds the lazy TTL sweep done by each Allow call.
const evictPerCall = 8

// Registry holds the buckets. It is safe for concurrent use.
type Registry struct {
	env *core.Env
	now func() time.Time

	mu        sync.Mutex
	buckets   map[string]*bucketConfig
	protected map[string]bool            // buckets whose limiters live in kept
	entries   map[entryKey]*list.Element // → *entry
	lru       *list.List                 // front = most recently used
	kept      *list.List                 // the same for the protected buckets
	maxKeys   int                        // cap of each list

	unsub func()
	done  chan struct{}
	wg    sync.WaitGroup
	once  sync.Once
}

type bucketConfig struct {
	perMinute float64
	burst     int
	limit     rate.Limit
	ttl       time.Duration
}

type entryKey struct{ bucket, key string }

type entry struct {
	k       entryKey
	lim     *rate.Limiter
	last    time.Time
	pending int // tokens set aside by Begin
}

// New creates the registry, configures the well-known buckets from the
// ratelimit.* settings (their registered defaults when env.Settings is nil)
// and, when env.Bus is set, re-applies them on every settings.changed event.
// Close stops the subscription.
func New(env *core.Env) (*Registry, error) {
	r := &Registry{
		env:       env,
		buckets:   map[string]*bucketConfig{},
		protected: map[string]bool{},
		entries:   map[entryKey]*list.Element{},
		lru:       list.New(),
		kept:      list.New(),
		maxKeys:   MaxKeys,
		done:      make(chan struct{}),
	}
	r.now = func() time.Time { return env.Now() }
	r.Protect(BucketAuthFunnelUser, BucketAuthFunnelBrowser, BucketAuthFunnelCode, BucketAuthFunnelStepUp, BucketFunnelSharePW,
		BucketChatSend, BucketChatKeys, BucketChatRekey, BucketChatUnlock)
	r.ApplySettings()
	if env != nil && env.Bus != nil {
		ch, unsub := env.Bus.Subscribe(events.TopicSettingsChanged)
		r.unsub = unsub
		r.wg.Add(1)
		go r.watch(ch)
	}
	return r, nil
}

func (r *Registry) watch(ch <-chan events.Event) {
	defer r.wg.Done()
	for {
		select {
		case <-r.done:
			return
		case e, ok := <-ch:
			if !ok {
				return
			}
			if ev, ok := e.Data.(core.SettingsChangedEvent); ok && !touchesRateLimit(ev.Keys) {
				continue
			}
			r.ApplySettings()
		}
	}
}

func touchesRateLimit(keys []string) bool {
	for _, k := range keys {
		if len(k) >= len("ratelimit.") && k[:len("ratelimit.")] == "ratelimit." {
			return true
		}
	}
	return len(keys) == 0
}

// Close stops the settings subscription. It is safe to call more than once.
func (r *Registry) Close() error {
	r.once.Do(func() {
		close(r.done)
		if r.unsub != nil {
			r.unsub()
		}
		r.wg.Wait()
	})
	return nil
}

// ApplySettings (re)configures the well-known buckets from the current
// ratelimit.* settings (and the fixed Funnel sign-in and share-password
// buckets). Invalid or missing values fall back to the defaults.
func (r *Registry) ApplySettings() {
	get := func(key string) int64 {
		if r.env == nil || r.env.Settings == nil {
			return 0
		}
		return r.env.Settings.Int(key)
	}
	pick := func(v, def int64) float64 {
		if v <= 0 {
			v = def
		}
		return float64(v)
	}
	loginPM := pick(get("ratelimit.login_per_min"), DefaultLoginPerMin)
	sharePM := pick(get("ratelimit.share_per_min"), DefaultSharePerMin)
	unlockPM := pick(get("ratelimit.unlock_per_min"), DefaultUnlockPerMin)
	apiRPS := pick(get("ratelimit.api_rps"), DefaultAPIRPS)
	apiBurst := pick(get("ratelimit.api_burst"), DefaultAPIBurst)

	r.Configure(BucketLogin, loginPM, int(loginPM))
	r.Configure(BucketShare, sharePM, int(sharePM))
	r.Configure(BucketUnlock, unlockPM, int(unlockPM))
	r.Configure(BucketAPI, apiRPS*60, int(apiBurst))
	r.Configure(BucketLoginNet, loginPM*NetFactor, int(loginPM*NetFactor))
	r.Configure(BucketLoginStart, loginPM*LoginStartFactor, int(loginPM*LoginStartFactor))
	r.Configure(BucketLoginStartNet, loginPM*LoginStartFactor*NetFactor, int(loginPM*LoginStartFactor*NetFactor))
	r.Configure(BucketShareNet, sharePM*NetFactor, int(sharePM*NetFactor))
	r.Configure(BucketUnlockNet, unlockPM*NetFactor, int(unlockPM*NetFactor))

	funnelPM := pick(get("ratelimit.funnel_per_min"), DefaultFunnelPerMin)
	funnelGlobalPM := pick(get("ratelimit.funnel_global_per_min"), DefaultFunnelGlobalPerMin)
	r.Configure(BucketFunnel, funnelPM, int(funnelPM))
	r.Configure(BucketFunnelGlobal, funnelGlobalPM, int(funnelGlobalPM))
	r.Configure(BucketAuthFunnelUser, AuthFunnelUserPerMin, AuthFunnelUserBurst)
	r.Configure(BucketAuthFunnelClient, AuthFunnelClientPerMin, AuthFunnelClientBurst)
	for _, b := range []string{BucketAuthFunnelBrowser, BucketAuthFunnelCode, BucketAuthFunnelStepUp} {
		r.Configure(b, AuthFunnelUserPerMin, AuthFunnelUserBurst)
	}
	r.Configure(BucketFunnelSharePW, FunnelSharePWPerMin, FunnelSharePWBurst)
	r.Configure(BucketChatSend, 60, 30)
	r.Configure(BucketChatKeys, 30.0/60, 20)
	r.Configure(BucketChatRekey, 5.0/60, 5)
	r.Configure(BucketChatUnlock, 10.0/60, 10)
}

// Protect keeps the limiters of the named buckets in a table of their own.
// It is for buckets keyed by something the server creates (an account, a
// browser, a share): the number of client addresses an attacker can use is not bounded,
// so in one common table a flood of them would evict the few counters that
// limit guessing. Call it before the bucket is used.
func (r *Registry) Protect(buckets ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, b := range buckets {
		if !r.protected[b] {
			r.dropBucketLocked(b)
			r.protected[b] = true
		}
	}
}

// listOf returns the LRU list of a bucket's limiters. r.mu must be held.
func (r *Registry) listOf(bucket string) *list.List {
	if r.protected[bucket] {
		return r.kept
	}
	return r.lru
}

// Configure sets (or replaces) a bucket's rate (events per minute) and burst.
// perMinute <= 0 disables limiting for the bucket; burst < 1 is raised to 1.
// Existing limiters of the bucket are updated in place (their current token
// count is kept, capped at the new burst).
func (r *Registry) Configure(bucket string, perMinute float64, burst int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if perMinute <= 0 || math.IsNaN(perMinute) || math.IsInf(perMinute, 0) {
		delete(r.buckets, bucket)
		r.dropBucketLocked(bucket)
		return
	}
	if burst < 1 {
		burst = 1
	}
	limit := rate.Limit(perMinute / 60)
	// An idle limiter refills completely after burst/limit seconds; keeping it
	// longer than that is pointless.
	ttl := time.Duration(float64(burst) / float64(limit) * float64(time.Second))
	ttl = min(max(ttl, MinIdleTTL), maxIdleTTL)
	cfg := &bucketConfig{perMinute: perMinute, burst: burst, limit: limit, ttl: ttl}
	old := r.buckets[bucket]
	r.buckets[bucket] = cfg
	if old != nil && (old.limit != limit || old.burst != burst) {
		now := r.now()
		for el := r.listOf(bucket).Front(); el != nil; el = el.Next() {
			e := el.Value.(*entry)
			if e.k.bucket == bucket {
				e.lim.SetLimitAt(now, limit)
				e.lim.SetBurstAt(now, burst)
			}
		}
	}
}

// dropBucketLocked forgets every limiter of bucket. r.mu must be held.
func (r *Registry) dropBucketLocked(bucket string) {
	l := r.listOf(bucket)
	for el := l.Front(); el != nil; {
		next := el.Next()
		if e := el.Value.(*entry); e.k.bucket == bucket {
			l.Remove(el)
			delete(r.entries, e.k)
		}
		el = next
	}
}

// Allow consumes one token for key in bucket. When denied it returns the
// time until a token is available (for Retry-After). Unknown or disabled
// buckets always allow.
func (r *Registry) Allow(bucket, key string) (ok bool, retryAfter time.Duration) {
	if r == nil {
		return true, 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	cfg := r.buckets[bucket]
	if cfg == nil {
		return true, 0
	}
	now := r.now()
	r.sweepLocked(now)
	e := r.getLocked(entryKey{bucket, key}, cfg, now)
	if missing := float64(e.pending+1) - e.lim.TokensAt(now); e.pending > 0 && missing > 0 {
		return false, wait(missing, cfg)
	}
	res := e.lim.ReserveN(now, 1)
	if !res.OK() {
		return false, time.Minute
	}
	if d := res.DelayFrom(now); d > 0 {
		res.CancelAt(now)
		return false, d
	}
	return true, 0
}

// wait is how long cfg takes to refill the missing tokens.
func wait(missing float64, cfg *bucketConfig) time.Duration {
	return time.Duration(math.Ceil(missing / float64(cfg.limit) * float64(time.Second)))
}

// Attempt is a token set aside by Begin. Exactly one of Spend and Release
// counts, the first one called; both accept a nil Attempt.
type Attempt struct {
	r    *Registry
	e    *entry
	done bool // guarded by r.mu
}

// Begin sets one token of key in bucket aside for a check whose outcome is
// not known yet, so that no more checks can run at the same time than the
// bucket has tokens. ok is false when there is none (retryAfter as for
// Allow). Unknown and disabled buckets return a nil Attempt and true.
func (r *Registry) Begin(bucket, key string) (a *Attempt, ok bool, retryAfter time.Duration) {
	if r == nil {
		return nil, true, 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	cfg := r.buckets[bucket]
	if cfg == nil {
		return nil, true, 0
	}
	now := r.now()
	r.sweepLocked(now)
	e := r.getLocked(entryKey{bucket, key}, cfg, now)
	if missing := float64(e.pending+1) - e.lim.TokensAt(now); missing > 0 {
		return nil, false, wait(missing, cfg)
	}
	e.pending++
	return &Attempt{r: r, e: e}, true, 0
}

// Spend takes the token (the guess was wrong).
func (a *Attempt) Spend() { a.end(true) }

// Release gives the token back (the guess was right, or nothing was
// checked).
func (a *Attempt) Release() { a.end(false) }

func (a *Attempt) end(spend bool) {
	if a == nil {
		return
	}
	a.r.mu.Lock()
	defer a.r.mu.Unlock()
	if a.done {
		return
	}
	a.done = true
	a.e.pending--
	if spend {
		now := a.r.now()
		a.e.last = now
		a.e.lim.AllowN(now, 1)
	}
}

// Tokens reports the tokens currently available to key in bucket, without
// those set aside by Begin (burst for keys that have not been seen; +Inf for
// unknown or disabled buckets). It does not consume anything.
func (r *Registry) Tokens(bucket, key string) float64 {
	if r == nil {
		return math.Inf(1)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	cfg := r.buckets[bucket]
	if cfg == nil {
		return math.Inf(1)
	}
	el, ok := r.entries[entryKey{bucket, key}]
	if !ok {
		return float64(cfg.burst)
	}
	e := el.Value.(*entry)
	return e.lim.TokensAt(r.now()) - float64(e.pending)
}

// Reset forgets the limiter of key in bucket (it starts full again).
func (r *Registry) Reset(bucket, key string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	k := entryKey{bucket, key}
	if el, ok := r.entries[k]; ok {
		r.listOf(bucket).Remove(el)
		delete(r.entries, k)
	}
}

// Len returns the number of limiters currently held.
func (r *Registry) Len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.lru.Len() + r.kept.Len()
}

// getLocked returns (creating if needed) the limiter entry of k and marks it
// most recently used. r.mu must be held.
func (r *Registry) getLocked(k entryKey, cfg *bucketConfig, now time.Time) *entry {
	l := r.listOf(k.bucket)
	if el, ok := r.entries[k]; ok {
		l.MoveToFront(el)
		e := el.Value.(*entry)
		e.last = now
		return e
	}
	for l.Len() >= r.maxKeys {
		oldest := l.Back()
		l.Remove(oldest)
		delete(r.entries, oldest.Value.(*entry).k)
	}
	lim := rate.NewLimiter(cfg.limit, cfg.burst)
	// rate.NewLimiter starts full, but only relative to its first use: pin the
	// time base to now so the fake clocks of tests behave like the real one.
	lim.SetBurstAt(now, cfg.burst)
	e := &entry{k: k, lim: lim, last: now}
	r.entries[k] = l.PushFront(e)
	return e
}

// sweepLocked examines a few entries at the tail of each LRU list (the least
// recently used ones) and drops those idle for longer than their bucket's
// TTL. r.mu must be held.
func (r *Registry) sweepLocked(now time.Time) {
	r.sweepList(r.lru, now)
	r.sweepList(r.kept, now)
}

func (r *Registry) sweepList(l *list.List, now time.Time) {
	el := l.Back()
	for i := 0; i < evictPerCall && el != nil; i++ {
		prev := el.Prev()
		e := el.Value.(*entry)
		ttl := MinIdleTTL
		if cfg := r.buckets[e.k.bucket]; cfg != nil {
			ttl = cfg.ttl
		}
		if now.Sub(e.last) >= ttl && e.pending == 0 {
			l.Remove(el)
			delete(r.entries, e.k)
		}
		el = prev
	}
}
