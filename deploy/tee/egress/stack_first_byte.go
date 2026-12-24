package main

import (
	"context"
	"slices"
	"sync"
	"time"
)

// The limit on a streamed relay call's wait for the vendor's first byte (2026-12-24: calls on two accounts of one relay
// were held 60 to 90 s without a status, while its other accounts answered in seconds).
//
//   - The clock starts when the request is written whole, so a slow upload is not taken for a silent vendor. What the
//     sockets on the way still hold then counts as sent.
//   - It fires only while another account can take the call (otherAccount), and once per request: the call after it waits
//     as long as any did before, so a slow vendor day does not turn into errors. A call with nowhere to go is never cut:
//     finished answers have taken minutes to begin.
//   - The relay's software gets 429 stack_account_cooling (writeFirstByteRefusal) and picks the next account, or passes it
//     on. The feed's `end` says `timeout`, class gray_ended, and first_byte_limit for the lane: Gray ended the call, and the
//     account is blamed for nothing.
//
// The value: of 65,700 finished Claude Opus streams in 7 days, 45 began later than 45 s after the dispatch, none of them on
// the three relays without held calls, where the longest wait was 31.9 s. Many clients give up at 60 s, so a longer limit
// would come too late for them.
const stackFirstByteLimit = 45 * time.Second

// stackFirstByteAway is how long the answer at the limit asks the relay's software to leave the account for the model.
const stackFirstByteAway = 5 * time.Second

// firstByteLimited is an observer whose call may have the limit; nil for a call that has none.
type firstByteLimited interface {
	limitFirstByte(cancel context.CancelFunc) *firstByteLimit
}

// firstByteLimit is one call's limit. Under mu exactly one of the vendor's answer (answered) and the limit (fire) wins.
type firstByteLimit struct {
	// arm starts a timer of stackFirstByteLimit, and moveOn is whether the request may go to another account now, which
	// uses up its one time.
	arm    func(fire func()) *time.Timer
	moveOn func() bool
	cancel context.CancelFunc
	now    func() time.Time

	mu    sync.Mutex
	timer *time.Timer
	// wait numbers the armed timers: one that was stopped too late finds another number.
	wait    int
	settled bool
	fired   bool
}

// connected is a connection got: a call the transport sends again on another one waits afresh.
func (l *firstByteLimit) connected() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.stopLocked()
}

// written is the request written to its connection, or err.
func (l *firstByteLimit) written(err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.stopLocked()
	if err != nil || l.settled {
		return
	}
	wait := l.wait
	l.timer = l.arm(func() { l.fire(wait) })
}

func (l *firstByteLimit) stopLocked() {
	l.wait++
	if l.timer != nil {
		l.timer.Stop()
		l.timer = nil
	}
}

func (l *firstByteLimit) fire(wait int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.settled || wait != l.wait || !l.moveOn() {
		return
	}
	l.settled, l.fired = true, true
	l.cancel()
}

// answered is the call's end of waiting, by the vendor's answer or a failure: false when the limit ended it first, and
// then an answer that still came is dropped.
func (l *firstByteLimit) answered() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.stopLocked()
	l.settled = true
	return !l.fired
}

// limitFirstByte is the call's limit: a streamed generation's alone. A buffered answer's first byte is its last, and a
// token count's its whole answer.
func (o *attemptObserver) limitFirstByte(cancel context.CancelFunc) *firstByteLimit {
	if !o.streamed || o.req.countTokens {
		return nil
	}
	o.firstByte = &firstByteLimit{
		arm: func(fire func()) *time.Timer { return o.stack.afterFunc(stackFirstByteLimit, fire) },
		moveOn: func() bool {
			return o.stack.otherAccount(o.account, o.req.model, o.req.triedAccounts()) && o.req.takeMoveOn(o.stack.now())
		},
		cancel: cancel,
		now:    o.stack.now,
	}
	return o.firstByte
}

// triedAccounts are the accounts the request's calls went out on.
func (req *stackRequest) triedAccounts() []string {
	req.mu.Lock()
	defer req.mu.Unlock()
	return slices.Clone(req.tried)
}

// takeMoveOn takes the request's one move to another account: false when it was taken, no call or time is left for it, or
// another call of the request is under way, which may be that move already.
func (req *stackRequest) takeMoveOn(now time.Time) bool {
	req.mu.Lock()
	defer req.mu.Unlock()
	if req.movedOn || req.feed.closed || len(req.active) != 1 || req.calls >= req.attemptsMax || req.expiresAt.Sub(now) <= stackFirstByteLimit {
		return false
	}
	req.movedOn = true
	return true
}

// lists is whether the account's row names model. A row that names no models says nothing.
func (a stackAccount) lists(model string) bool {
	return model != "" && slices.Contains(a.models, model)
}

// otherAccount is whether an account besides account and tried could take a call for model now: of the same vendor,
// listing the model, with no cooling entry and no wait at its pacing limits. False when that is not known: with the
// cooling rules off nothing is known of any account, and in observe mode an entry refuses nothing but still says that
// the vendor would.
func (st *stack) otherAccount(account stackAccount, model string, tried []string) bool {
	var ids []string
	st.mu.Lock()
	if !st.lease.ended(st.now()) {
		for _, row := range st.accounts {
			if row.id != account.id && row.vendor == account.vendor && row.lists(model) && !slices.Contains(tried, row.id) {
				ids = append(ids, row.id)
			}
		}
	}
	st.mu.Unlock()
	if len(ids) == 0 {
		return false
	}
	waits := st.pacing.statusBatch(ids)
	nowMS := st.now().UnixMilli()
	st.health.mu.Lock()
	defer st.health.mu.Unlock()
	return st.health.mode != coolingOff && slices.ContainsFunc(ids, func(id string) bool {
		return waits[id] == 0 && !st.health.cooledLocked(id, model, nowMS)
	})
}

// cooledLocked is whether an entry of the account, or of the account and model, has not ended, observed or not.
func (h *stackHealth) cooledLocked(account, model string, nowMS int64) bool {
	for _, key := range []coolingKey{{account, model}, {account, ""}} {
		if entry := h.entries[key]; entry != nil && !entry.ended(nowMS) {
			return true
		}
	}
	return false
}
