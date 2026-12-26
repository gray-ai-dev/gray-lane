package main

import (
	"context"
	"math"
	"net/http"
	"sync"
	"time"
)

// The KMS lease's end at egress (review 11-09; docs/design/relay-no-always-on-host.md H9). A relay stack VM on an
// on-chain KMS serves the relay's accounts only while its lease serves (workers/gateway/src/lane/kms-lease.ts). The lane
// sends the lease bound with every account table (PUT /v1/stack/accounts) and every own-call set (PUT
// /v1/stack/ops/accounts) in X-Gray-Lease-TTL-Ms (bounded remaining milliseconds, 0 while the lease does not serve)
// alongside legacy X-Gray-Lease-Until (Unix milliseconds) for rolling-deploy compatibility. From receipt on, egress
// tracks the deadline monotonically (now.Add(ttl), carrying Go's OS monotonic clock reading), so backward wall-clock
// steps cannot extend a lease or re-arm an expired timer. Before every vendor call egress checks the bound, and once it
// has passed a relay call's credential is unknown (the account table is emptied), no own call starts (the own-call set
// is emptied, its refreshed tokens with it), and no sign-in call or account test is made. Active outbound vendor calls
// and streams are also bound to a lease context and cancelled immediately when the lease expires or a push sets an ended
// lease (such as 0).
//
// A push without either header leaves the bound as it is: a VM without a lease never sends one, so it has none, and a VM
// with one sends it on every push. A later push with either header replaces it, which is how a renewed lease reaches
// egress (the lane re-sends its sets whenever the bound changes). egress never moves the bound itself: with no push, the
// last bound it was told holds.
const (
	leaseUntilHeader = "X-Gray-Lease-Until"
	// Canonical form of X-Gray-Lease-TTL-Ms (HTTP headers are case-insensitive; Go's http.Header canonicalizes keys).
	leaseTTLHeader = "X-Gray-Lease-Ttl-Ms"
	// Cap parsed lease TTLs well below Go's ~292-year monotonic int63 range so now.Add(ttl) always retains its monotonic reading.
	maxLeaseTTL = 100 * 365 * 24 * time.Hour
)

// leaseBound is the last lease bound a push carried; unset, nothing is bounded. Its lock is a leaf: it is taken under
// the stack's and the own calls' locks, never the other way round.
type leaseBound struct {
	// now and afterFunc mirror stack.now / stack.afterFunc when wired by newStack, falling back to
	// time.Now / time.AfterFunc when unset.
	now func() time.Time
	// monoNow, when non-nil (used in tests to step wall clock backward independently of monotonic time),
	// drives deadline comparisons in place of now. When nil, deadlines are anchored via now().Add(ttl),
	// which carries Go's OS monotonic clock reading when now is time.Now.
	monoNow   func() time.Duration
	afterFunc func(time.Duration, func()) *time.Timer

	mu        sync.Mutex
	until     time.Time
	monoUntil time.Duration
	hasMono   bool
	expired   bool
	set       bool
	waiters   map[uint64]context.CancelFunc
	nextID    uint64
	timer     *time.Timer
	gen       uint64
}

func (l *leaseBound) clockNow() time.Time {
	if l.now != nil {
		return l.now()
	}
	return time.Now()
}

func (l *leaseBound) schedule(wait time.Duration, fire func()) *time.Timer {
	if l.afterFunc != nil {
		return l.afterFunc(wait, fire)
	}
	return time.AfterFunc(wait, fire)
}

func (l *leaseBound) remainingLocked(now time.Time) time.Duration {
	if l.expired {
		return 0
	}
	if l.monoNow != nil && l.hasMono {
		return l.monoUntil - l.monoNow()
	}
	return l.until.Sub(now)
}

func (l *leaseBound) stopTimerLocked() {
	l.gen++
	if l.timer != nil {
		l.timer.Stop()
		l.timer = nil
	}
}

func (l *leaseBound) armTimerLocked(wait time.Duration) {
	l.stopTimerLocked()
	gen := l.gen
	l.timer = l.schedule(wait, func() { l.onTimer(gen) })
}

func (l *leaseBound) drainWaitersLocked() []context.CancelFunc {
	if len(l.waiters) == 0 {
		return nil
	}
	cancels := make([]context.CancelFunc, 0, len(l.waiters))
	for id, cancel := range l.waiters {
		cancels = append(cancels, cancel)
		delete(l.waiters, id)
	}
	return cancels
}

func (l *leaseBound) onTimer(gen uint64) {
	l.mu.Lock()
	if l.gen != gen || !l.set {
		l.mu.Unlock()
		return
	}
	rem := l.remainingLocked(l.clockNow())
	if rem > 0 {
		// Monotonic clock has not yet reached the deadline (e.g. early timer wake): re-arm if waiters remain.
		if len(l.waiters) > 0 {
			l.armTimerLocked(rem)
		} else {
			l.timer = nil
		}
		l.mu.Unlock()
		return
	}
	l.timer = nil
	toCancel := l.drainWaitersLocked()
	l.mu.Unlock()
	for _, cancel := range toCancel {
		cancel()
	}
}

// leaseUntilOfAt reads a push's lease headers relative to now:
//   - Prefer X-Gray-Lease-TTL-Ms when present, anchoring now.Add(ttl) (which carries Go's OS monotonic
//     clock reading when now is time.Now).
//   - Fall back to legacy X-Gray-Lease-Until when X-Gray-Lease-TTL-Ms is absent, converting the wall
//     deadline to a monotonic TTL once at receipt (now.Add(max(0, wallUntil.Sub(now)))).
//   - has is false when neither header is present; ok is false for any malformed header, which refuses the push.
func leaseUntilOfAt(h http.Header, now time.Time) (until time.Time, has, ok bool) {
	hasTTL := len(h.Values(leaseTTLHeader)) > 0
	hasUntil := len(h.Values(leaseUntilHeader)) > 0
	if !hasTTL && !hasUntil {
		return time.Time{}, false, true
	}
	var untilMs uint64
	if hasUntil {
		ms, valid := stackU64Header(h, leaseUntilHeader)
		if !valid || ms > math.MaxInt64 {
			return time.Time{}, false, false
		}
		untilMs = ms
	}
	if hasTTL {
		ttlMs, valid := stackU64Header(h, leaseTTLHeader)
		if !valid || ttlMs > uint64(math.MaxInt64/time.Millisecond) {
			return time.Time{}, false, false
		}
		ttl := time.Duration(ttlMs) * time.Millisecond
		if ttl > maxLeaseTTL {
			ttl = maxLeaseTTL
		}
		return now.Add(ttl), true, true
	}
	ttl := time.UnixMilli(int64(untilMs)).Sub(now)
	if ttl < 0 {
		ttl = 0
	}
	if ttl > maxLeaseTTL {
		ttl = maxLeaseTTL
	}
	return now.Add(ttl), true, true
}

func (s *server) leaseUntilOf(h http.Header) (until time.Time, has, ok bool) {
	now := time.Now()
	if s.stack != nil {
		now = s.stack.lease.clockNow()
	} else if s.ops != nil && s.ops.now != nil {
		now = s.ops.now()
	}
	return leaseUntilOfAt(h, now)
}

// setUntil replaces the bound with the one a push carried, anchoring it monotonically on l.clockNow(),
// cancelling active lease-bound contexts immediately when rem <= 0 and rescheduling the shared expiry
// timer when renewed.
func (l *leaseBound) setUntil(until time.Time) {
	l.mu.Lock()
	now := l.clockNow()
	rem := until.Sub(now)
	var toCancel []context.CancelFunc
	if rem <= 0 {
		l.until = until
		l.expired = true
		l.hasMono = false
		l.set = true
		l.stopTimerLocked()
		toCancel = l.drainWaitersLocked()
	} else {
		if rem > maxLeaseTTL {
			rem = maxLeaseTTL
		}
		l.expired = false
		l.set = true
		if l.monoNow != nil {
			l.monoUntil = l.monoNow() + rem
			l.hasMono = true
			l.until = now.Add(rem)
		} else {
			// Anchor on now.Add(rem): when now is time.Now(), this carries Go's OS monotonic clock reading
			// even if a caller passed a wall-only time.Time.
			l.until = now.Add(rem)
			l.hasMono = false
		}
		if len(l.waiters) > 0 {
			l.armTimerLocked(rem)
		} else {
			l.stopTimerLocked()
		}
	}
	l.mu.Unlock()
	for _, cancel := range toCancel {
		cancel()
	}
}

// ended reports whether the bound a push carried has passed at now.
func (l *leaseBound) ended(now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.set && l.remainingLocked(now) <= 0
}

// withContext derives a child context from parent that cancels immediately when the lease has ended
// (rem <= 0), when a later setUntil sets an expired/revoked bound (such as 0), or when the lease timer fires.
// Callers must always invoke the returned cancel function (typically via defer) to detach the waiter.
func (l *leaseBound) withContext(parent context.Context) (context.Context, context.CancelFunc) {
	if l == nil {
		return context.WithCancel(parent)
	}
	ctx, cancel := context.WithCancel(parent)
	l.mu.Lock()
	var rem time.Duration
	if l.set {
		rem = l.remainingLocked(l.clockNow())
		if rem <= 0 {
			l.mu.Unlock()
			cancel()
			return ctx, cancel
		}
	}
	if l.waiters == nil {
		l.waiters = map[uint64]context.CancelFunc{}
	}
	l.nextID++
	id := l.nextID
	l.waiters[id] = cancel
	if l.set && l.timer == nil {
		l.armTimerLocked(rem)
	}
	l.mu.Unlock()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			l.mu.Lock()
			delete(l.waiters, id)
			if len(l.waiters) == 0 {
				l.stopTimerLocked()
			}
			l.mu.Unlock()
			cancel()
		})
	}
	return ctx, stop
}

// leaseEnded is the own calls' view of the stack's lease end (false without a stack, as in tests of the schedule alone).
func (o *stackOps) leaseEnded(now time.Time) bool {
	return o.srv != nil && o.srv.stack != nil && o.srv.stack.lease.ended(now)
}

// dropForLeaseLocked empties the own-call set once the lease has ended and clears persistFirst so a subsequent
// GET /v1/stack/ops/tokens before the lane's next push does not emit `"logins": []` and overwrite vault pacing.
// o.mu is held.
func (o *stackOps) dropForLeaseLocked() {
	if len(o.accounts) > 0 {
		o.accounts = map[string]*opsAccount{}
		if h := o.opsHealth(); h != nil {
			h.forgetTokens(nil)
		}
		if o.familyChanged != nil {
			o.wakeLocked()
		}
	}
	o.left = nil
	o.persistFirst = false
}

// dropIfLeaseEnded checks whether the lease has ended and, if so, re-checks under o.mu and drops
// o.accounts atomically so a concurrent renewal cannot be wiped.
func (o *stackOps) dropIfLeaseEnded() bool {
	if !o.leaseEnded(o.now()) {
		return false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.leaseEnded(o.now()) {
		o.dropForLeaseLocked()
		return true
	}
	return false
}

// withLeaseContext derives a lease-bound context from parent when attached to a stack, or a plain
// cancellable context when running without a stack (schedule unit tests).
func (o *stackOps) withLeaseContext(parent context.Context) (context.Context, context.CancelFunc) {
	if o.srv == nil || o.srv.stack == nil {
		return context.WithCancel(parent)
	}
	return o.srv.stack.lease.withContext(parent)
}
