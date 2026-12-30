package main

import (
	"encoding/json"
	"net/http"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// Per-account pre-dial pacing caps across the stack VM: max_concurrency and sliding request windows.
//
// Each account's configured limits arrive in the S15 account table (`PUT /v1/stack/accounts`) as optional
// `max_concurrency` and `windows` fields. Egress enforces `max_concurrency > 0` and every window with
// `max_requests > 0` before writing an `attempt` record or dialing the vendor, using a sliding window of
// accepted dial timestamps to avoid fixed-window boundary bursts. `max_tokens` is carried on the wire for
// schema parity; egress does not parse 2xx response bodies for vendor token usage (stack.go), so token-based
// windows remain enforced by the relay container and console usage accounting.
//
// Active in-flight counts and accepted call timestamps survive account-table reloads (`tableChanged`): only
// the configured limits update. Refusals answer 429 `stack_account_cooling` with `not_dialed` (no `attempt`
// record), emit one structured log line naming no secret, and increment `refusals`.
//
// Lock order: `stackPacing.mu` is a leaf lock, matching `stackHealth.mu`.
const (
	stackPacingMaxWindows       = 16
	stackPacingMaxWindowSeconds = 604_800   // 7 days (matches console LaneStackWindow)
	stackPacingMaxRequests      = 1_000_000 // bounds per-account sliding-window timestamp storage

	stackPacingStatusPath        = "/v1/stack/pacing/status"
	stackPacingStatusMaxAccounts = 256
	stackPacingStatusMaxBytes    = 64 << 10

	pacingShrinkMinCap         = 64
	pacingReasonConcurrency    = "pacing_concurrency"
	pacingReasonCounts         = "pacing_counts"
	pacingReasonWindow         = "pacing_window"
	pacingConcurrencyBackoffMS = 1_000
	// Recent concurrency-saturation grace window (ms) closing the Path B in-VM loopback/UDS race where
	// an in-flight call finishes right after max_concurrency refused a request and before statusBatch runs.
	pacingConcurrencyGraceMS = 300
	// pacingCountSlots is how many token counts (/v1/messages/count_tokens) one account has in flight at once. They have
	// slots of their own: a count takes none of max_concurrency, and enters no request window. Anthropic documents a
	// limit of its own for counting, apart from messages, for API organizations; for accounts that sign in that is
	// assumed (ruled 2026-12-27). 16 is what one client session was seen to send at once.
	pacingCountSlots = 16

	coolingKindPacing    = "pacing"
	coolingKindRateLimit = "rate_limit"
	coolingKindHold      = "hold"
	coolingKindOther     = "other"
)

// coolingRefusalKind classifies a stack_account_cooling refusal for the feed and Path B status queries.
// Only "pacing" and "rate_limit" carry a retry_after_ms that can surface as 429 upstream_rate_limited.
// Indefinite holds (`coolingHold`: auth, billing, restricted, forbidden, model_gone) and non-rate-limit
// cools (e.g. auth, challenge) never produce retry_after_ms and remain 502 upstream_unavailable
// (matching PacingVerdict.lean's hold_and_other_never_pacing).
func coolingRefusalKind(e *coolingEntry, fromPacing bool) string {
	if fromPacing {
		return coolingKindPacing
	}
	if e == nil {
		return ""
	}
	if e.kind == coolingHold {
		return coolingKindHold
	}
	switch e.class {
	case classWindowExhausted, classRateLimit, classOverloaded:
		return coolingKindRateLimit
	default:
		return coolingKindOther
	}
}

// coolingRetryAfterMS computes a relative wait in milliseconds (>= 1, capped by maxCapMS) for pacing and
// rate-limit cooling refusals, avoiding cross-VM clock skew. Returns 0 for holds and non-rate-limit cools.
func coolingRetryAfterMS(e *coolingEntry, fromPacing bool, maxCapMS int64, nowMS int64) int64 {
	kind := coolingRefusalKind(e, fromPacing)
	if kind != coolingKindPacing && kind != coolingKindRateLimit {
		return 0
	}
	if e == nil {
		return 0
	}
	waitMS := e.untilMS - nowMS
	if waitMS < 1 {
		waitMS = 1
	}
	capMS := maxCapMS
	if capMS <= 0 {
		capMS = stackCoolingSecondsMax * 1000
	}
	if waitMS > capMS {
		waitMS = capMS
	}
	return waitMS
}

type stackAccountWindow struct {
	seconds     uint64
	maxRequests uint64
	maxTokens   uint64
}

type pacingRefusal struct {
	accountID     string
	reason        string
	windowSeconds uint64
	limit         uint64
	count         uint64
	untilMS       int64
	maxCapMS      int64
}

func (r *pacingRefusal) coolingEntry() *coolingEntry {
	return &coolingEntry{
		account: r.accountID,
		kind:    coolingCool,
		untilMS: r.untilMS,
	}
}

type pacingRefusalLog struct {
	Event         string `json:"event"`
	AccountID     string `json:"account_id"`
	Reason        string `json:"reason"`
	WindowSeconds uint64 `json:"window_seconds,omitempty"`
	Limit         uint64 `json:"limit"`
	Count         uint64 `json:"count"`
}

func (s *server) logPacingRefusal(r *pacingRefusal) {
	payload, err := json.Marshal(pacingRefusalLog{
		Event:         "stack_pacing_refused",
		AccountID:     r.accountID,
		Reason:        r.reason,
		WindowSeconds: r.windowSeconds,
		Limit:         r.limit,
		Count:         r.count,
	})
	if err != nil {
		return
	}
	s.logger.Print(string(payload))
}

// pacingSlots are the calls in flight against one cap.
type pacingSlots struct {
	inFlight uint64
	satAtMS  int64 // monotonic ms when inFlight last reached or held >= the cap
	hasSat   bool  // whether satAtMS is valid for the current cap
}

type accountPacing struct {
	pacingSlots             // the answers', against maxConcurrency
	counts      pacingSlots // the token counts', against pacingCountSlots
	timestamps  []int64     // sorted ascending monotonic ms (relative to stackPacing.origin) of accepted dials
	maxSpanMS   int64       // retention span (ms) for pruning timestamps

	// Latest table limits for this account_id (updated atomically on tableChanged).
	fromTable      bool
	maxConcurrency uint64
	windows        []stackAccountWindow
}

func (s *pacingSlots) recordSat(relNowMS int64) {
	if !s.hasSat || relNowMS >= s.satAtMS {
		s.satAtMS = relNowMS
		s.hasSat = true
	}
}

// blocked is whether the slots are all taken, or were within pacingConcurrencyGraceMS. A cap of 0 is none.
func (s *pacingSlots) blocked(limit uint64, relNowMS int64) bool {
	if limit == 0 {
		return false
	}
	if s.inFlight >= limit {
		return true
	}
	if !s.hasSat {
		return false
	}
	ageMS := relNowMS - s.satAtMS
	return ageMS >= 0 && ageMS <= pacingConcurrencyGraceMS
}

// give returns one slot.
func (s *pacingSlots) give() {
	if s.inFlight > 0 {
		s.inFlight--
	}
}

// idle is whether nothing is in flight and no dial is remembered.
func (a *accountPacing) idle() bool {
	return a.inFlight == 0 && a.counts.inFlight == 0 && len(a.timestamps) == 0
}

func (a *accountPacing) shrinkTimestamps() {
	if len(a.timestamps) == 0 {
		a.timestamps = nil
		return
	}
	if cap(a.timestamps) > pacingShrinkMinCap && cap(a.timestamps) > len(a.timestamps)*2 {
		shrunk := make([]int64, len(a.timestamps))
		copy(shrunk, a.timestamps)
		a.timestamps = shrunk
	}
}

func (a *accountPacing) prune(nowMS int64) {
	if len(a.timestamps) == 0 {
		a.timestamps = nil
		return
	}
	if a.maxSpanMS <= 0 {
		a.timestamps = nil
		return
	}
	cutoff := nowMS - a.maxSpanMS
	drop := sort.Search(len(a.timestamps), func(i int) bool { return a.timestamps[i] > cutoff })
	if drop > 0 {
		n := copy(a.timestamps, a.timestamps[drop:])
		a.timestamps = a.timestamps[:n]
		a.shrinkTimestamps()
	}
}

func (a *accountPacing) insertTimestamp(nowMS int64) {
	n := len(a.timestamps)
	if n == 0 || a.timestamps[n-1] <= nowMS {
		a.timestamps = append(a.timestamps, nowMS)
		return
	}
	idx := sort.Search(n, func(i int) bool { return a.timestamps[i] > nowMS })
	a.timestamps = append(a.timestamps, 0)
	copy(a.timestamps[idx+1:], a.timestamps[idx:])
	a.timestamps[idx] = nowMS
}

type stackPacing struct {
	now          func() time.Time
	monoNow      func() int64 // optional test hook: monotonic ms independent of wall clock
	onTicketDone func(string) // optional test hook: called once after release() or rollback() unlocks mu
	refusals     *atomic.Uint64

	mu         sync.Mutex
	originOnce bool
	origin     time.Time
	accounts   map[string]*accountPacing // keyed by account_id
}

func newStackPacing(now func() time.Time, refusals *atomic.Uint64) *stackPacing {
	if refusals == nil {
		refusals = &atomic.Uint64{}
	}
	return &stackPacing{
		now:      now,
		refusals: refusals,
		accounts: map[string]*accountPacing{},
	}
}

// nowLocked returns (monotonic elapsed ms since origin, wall Unix ms).
//
// With time.Now in production, both p.origin and now carry Go's monotonic clock reading so
// now.Sub(p.origin) ignores wall-clock steps (NTP jumps). With a wall-only fake clock in tests,
// now.Sub(p.origin) tracks the fake clock delta cleanly.
func (p *stackPacing) nowLocked() (relMS int64, wallMS int64) {
	now := p.now()
	wallMS = now.UnixMilli()
	if p.monoNow != nil {
		return p.monoNow(), wallMS
	}
	if !p.originOnce {
		p.origin = now
		p.originOnce = true
	}
	return now.Sub(p.origin).Milliseconds(), wallMS
}

func maxRequestWindowSpanMS(windows []stackAccountWindow) int64 {
	var maxSec uint64
	for _, w := range windows {
		if w.maxRequests > 0 && w.seconds > maxSec {
			maxSec = w.seconds
		}
	}
	return int64(maxSec) * 1000
}

func pacingCapMS(spanMS int64) int64 {
	if spanMS < pacingConcurrencyBackoffMS {
		return pacingConcurrencyBackoffMS
	}
	return spanMS
}

type pacingWindowHit struct {
	windowSeconds uint64
	limit         uint64
	count         uint64
	waitMS        int64
}

// evalPacingWindows evaluates every configured sliding request window against `timestamps` at `relNowMS`.
// Returns the longest wait (in [1, capMS]) and its winning window metadata, or ok=false when no window is
// saturated. Shared by `acquire` and `statusBatch` so Path A and Path B cannot diverge.
func evalPacingWindows(timestamps []int64, windows []stackAccountWindow, relNowMS, capMS int64) (pacingWindowHit, bool) {
	var hit pacingWindowHit
	var found bool
	for _, w := range windows {
		if w.maxRequests == 0 {
			continue
		}
		windowMS := int64(w.seconds) * 1000
		cutoff := relNowMS - windowMS
		idx := sort.Search(len(timestamps), func(i int) bool { return timestamps[i] > cutoff })
		count := uint64(len(timestamps) - idx)
		if count >= w.maxRequests {
			// Window opens once enough oldest entries slide past cutoff that fewer than maxRequests remain.
			releaseIdx := len(timestamps) - int(w.maxRequests)
			waitMS := timestamps[releaseIdx] + windowMS - relNowMS
			if waitMS < 1 {
				waitMS = 1
			}
			if waitMS > capMS {
				waitMS = capMS
			}
			if !found || waitMS > hit.waitMS {
				found = true
				hit = pacingWindowHit{
					windowSeconds: w.seconds,
					limit:         w.maxRequests,
					count:         count,
					waitMS:        waitMS,
				}
			}
		}
	}
	return hit, found
}

// tableChanged updates configured limits from a new account table without wiping in-flight
// counts or accepted call timestamps. Accounts removed from the table are pruned only once
// they have no in-flight calls and all retained timestamps have aged out.
func (p *stackPacing) tableChanged(accounts map[string]stackAccount) {
	byID := make(map[string]stackAccount, len(accounts))
	for _, acct := range accounts {
		byID[acct.id] = acct
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	relNowMS, _ := p.nowLocked()
	for id, acct := range byID {
		span := maxRequestWindowSpanMS(acct.windows)
		st := p.accounts[id]
		if st == nil {
			if acct.maxConcurrency == 0 && span == 0 {
				continue
			}
			st = &accountPacing{maxSpanMS: span}
			p.accounts[id] = st
		} else {
			st.maxSpanMS = span
			st.prune(relNowMS)
			if acct.maxConcurrency == 0 || (st.maxConcurrency > 0 && acct.maxConcurrency > st.maxConcurrency) {
				st.hasSat = false
			}
		}
		st.fromTable = true
		st.maxConcurrency = acct.maxConcurrency
		st.windows = slices.Clone(acct.windows)
	}
	for id, st := range p.accounts {
		if _, listed := byID[id]; listed {
			continue
		}
		st.fromTable = false
		st.hasSat = false
		st.counts.hasSat = false
		st.prune(relNowMS)
		if st.idle() {
			delete(p.accounts, id)
		}
	}
}

type pacingTicket struct {
	pacing   *stackPacing
	account  string
	count    bool // a token count's: it holds one of the account's count slots
	recorded bool
	ts       int64
	released bool
}

// acquire checks per-account max_concurrency and sliding request windows before dialing the vendor.
// On acceptance it atomically increments inFlight and records the dial timestamp when request windows
// are configured, returning a ticket whose release() must be deferred. On refusal it leaves counters
// unchanged, increments refusals, and returns the refusal details.
func (p *stackPacing) acquire(account stackAccount) (*pacingTicket, *pacingRefusal) {
	p.mu.Lock()
	defer p.mu.Unlock()
	relNowMS, wallNowMS := p.nowLocked()

	st := p.accounts[account.id]
	maxConc := account.maxConcurrency
	windows := account.windows
	if st != nil && st.fromTable {
		maxConc = st.maxConcurrency
		windows = st.windows
	}
	spanMS := maxRequestWindowSpanMS(windows)

	if st == nil {
		st = &accountPacing{maxSpanMS: spanMS}
		p.accounts[account.id] = st
	} else {
		if spanMS > st.maxSpanMS {
			st.maxSpanMS = spanMS
		}
		st.prune(relNowMS)
		if spanMS == 0 && len(st.timestamps) == 0 {
			st.maxSpanMS = 0
		}
	}

	capMS := pacingCapMS(spanMS)

	if maxConc > 0 && st.inFlight >= maxConc {
		st.recordSat(relNowMS)
		p.refusals.Add(1)
		return nil, &pacingRefusal{
			accountID: account.id,
			reason:    pacingReasonConcurrency,
			limit:     maxConc,
			count:     st.inFlight,
			untilMS:   wallNowMS + pacingConcurrencyBackoffMS,
			maxCapMS:  capMS,
		}
	}

	if hit, saturated := evalPacingWindows(st.timestamps, windows, relNowMS, capMS); saturated {
		p.refusals.Add(1)
		return nil, &pacingRefusal{
			accountID:     account.id,
			reason:        pacingReasonWindow,
			windowSeconds: hit.windowSeconds,
			limit:         hit.limit,
			count:         hit.count,
			untilMS:       wallNowMS + hit.waitMS,
			maxCapMS:      capMS,
		}
	}

	st.inFlight++
	recorded := false
	if spanMS > 0 {
		st.insertTimestamp(relNowMS)
		recorded = true
	}
	return &pacingTicket{
		pacing:   p,
		account:  account.id,
		recorded: recorded,
		ts:       relNowMS,
	}, nil
}

// slotsOf are the slots the ticket holds one of, and their cap.
func (t *pacingTicket) slotsOf(st *accountPacing) (*pacingSlots, uint64) {
	if t.count {
		return &st.counts, pacingCountSlots
	}
	return &st.pacingSlots, st.maxConcurrency
}

// acquireCount takes one of the account's slots for token counts, whatever its answers and windows are at. On refusal it
// leaves the slots unchanged, as acquire does.
func (p *stackPacing) acquireCount(account stackAccount) (*pacingTicket, *pacingRefusal) {
	p.mu.Lock()
	defer p.mu.Unlock()
	relNowMS, wallNowMS := p.nowLocked()
	st := p.accounts[account.id]
	if st == nil {
		st = &accountPacing{}
		p.accounts[account.id] = st
	}
	if st.counts.inFlight >= pacingCountSlots {
		st.counts.recordSat(relNowMS)
		p.refusals.Add(1)
		return nil, &pacingRefusal{
			accountID: account.id,
			reason:    pacingReasonCounts,
			limit:     pacingCountSlots,
			count:     st.counts.inFlight,
			untilMS:   wallNowMS + pacingConcurrencyBackoffMS,
			maxCapMS:  pacingConcurrencyBackoffMS,
		}
	}
	st.counts.inFlight++
	return &pacingTicket{pacing: p, account: account.id, count: true}, nil
}

func (t *pacingTicket) release() {
	if t == nil {
		return
	}
	p := t.pacing
	var hook func(string)
	func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		if t.released {
			return
		}
		t.released = true
		if st := p.accounts[t.account]; st != nil {
			relNowMS, _ := p.nowLocked()
			slots, limit := t.slotsOf(st)
			if limit > 0 && slots.inFlight >= limit {
				slots.recordSat(relNowMS)
			}
			slots.give()
			st.prune(relNowMS)
			if !st.fromTable && st.idle() {
				delete(p.accounts, t.account)
			}
		}
		hook = p.onTicketDone
	}()
	if hook != nil {
		hook(t.account)
	}
}

// rollback releases the concurrency slot and removes the dial timestamp when a call fails before
// reaching the vendor (req.begin refusal or pre-connect transport failure).
func (t *pacingTicket) rollback() {
	if t == nil {
		return
	}
	p := t.pacing
	var hook func(string)
	func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		if t.released {
			return
		}
		t.released = true
		if st := p.accounts[t.account]; st != nil {
			relNowMS, _ := p.nowLocked()
			slots, _ := t.slotsOf(st)
			slots.give()
			if t.recorded {
				for i := len(st.timestamps) - 1; i >= 0; i-- {
					if st.timestamps[i] == t.ts {
						copy(st.timestamps[i:], st.timestamps[i+1:])
						st.timestamps = st.timestamps[:len(st.timestamps)-1]
						st.shrinkTimestamps()
						break
					}
				}
			}
			st.prune(relNowMS)
			if !st.fromTable && st.idle() {
				delete(p.accounts, t.account)
			}
		}
		hook = p.onTicketDone
	}()
	if hook != nil {
		hook(t.account)
	}
}

// statusBatch checks pacing status for every requested account under a single leaf-lock acquisition.
// For each account blocked by max_concurrency (currently or within pacingConcurrencyGraceMS) or a
// sliding request window, waitByAccount records its relative wait in milliseconds (>= 1, capped at
// the account's longest configured window / concurrency backoff). Accounts not blocked are omitted.
// For token counts the count slots alone are read; for answers the counts in flight are never.
func (p *stackPacing) statusBatch(accountIDs []string, counts bool) map[string]int64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	relNowMS, _ := p.nowLocked()
	blocked := make(map[string]int64, len(accountIDs))
	for _, id := range accountIDs {
		st := p.accounts[id]
		if st == nil {
			continue
		}
		if counts {
			if st.counts.blocked(pacingCountSlots, relNowMS) {
				blocked[id] = pacingConcurrencyBackoffMS
			}
			continue
		}
		if !st.fromTable {
			continue
		}
		st.prune(relNowMS)
		capMS := pacingCapMS(maxRequestWindowSpanMS(st.windows))
		var waitMS int64
		if st.blocked(st.maxConcurrency, relNowMS) {
			waitMS = pacingConcurrencyBackoffMS
		}
		if hit, saturated := evalPacingWindows(st.timestamps, st.windows, relNowMS, capMS); saturated && hit.waitMS > waitMS {
			waitMS = hit.waitMS
		}
		if waitMS > 0 {
			blocked[id] = waitMS
		}
	}
	return blocked
}

type accountStatusSnapshot struct {
	coolingKind string
	coolingWait int64
	pacingWait  int64
	// known is whether the account table holds the id (freeAccounts only; the verdict does not read it).
	known bool
}

// evaluatePacingStatusBatch is the pure Path B all-active-accounts verdict core mirrored in
// `specs/lean/GraySpecs/PacingVerdict.lean`.
// Cooling is evaluated before pacing per account:
//   - "hold" / "other" keep the account blocked without contributing any retry_after_ms;
//   - "rate_limit" blocks the account for max(coolingWait, pacingWait) with kind "rate_limit";
//   - otherwise pacingWait > 0 blocks the account for pacingWait with kind "pacing";
//   - any unblocked account immediately yields Blocked=false.
//
// Across all accounts, returns the earliest (minimum) positive wait and its kind, or Blocked=false
// when no account has a positive pacing/rate-limit wait. Blocked=false says Held=true when every
// account is held ("hold"): no account is free, none has a wait and none is cooled otherwise, so the
// model comes back only when a hold ends (a passing test, a new credential), never by waiting.
func evaluatePacingStatusBatch(accounts []accountStatusSnapshot) wirePacingStatusResponse {
	if len(accounts) == 0 {
		return wirePacingStatusResponse{Blocked: false}
	}
	var earliestMS int64
	var earliestKind string
	allHeld := true
	for _, a := range accounts {
		if a.coolingKind != coolingKindHold {
			allHeld = false
		}
		if a.coolingKind != "" {
			if a.coolingKind == coolingKindRateLimit {
				waitMS := a.coolingWait
				if a.pacingWait > waitMS {
					waitMS = a.pacingWait
				}
				if waitMS > 0 && (earliestMS == 0 || waitMS < earliestMS) {
					earliestMS = waitMS
					earliestKind = coolingKindRateLimit
				}
			}
			continue
		}
		if a.pacingWait > 0 {
			if earliestMS == 0 || a.pacingWait < earliestMS {
				earliestMS = a.pacingWait
				earliestKind = coolingKindPacing
			}
			continue
		}
		return wirePacingStatusResponse{Blocked: false}
	}
	if earliestMS == 0 {
		return wirePacingStatusResponse{Blocked: false, Held: allHeld}
	}
	return wirePacingStatusResponse{
		Blocked:      true,
		Kind:         earliestKind,
		RetryAfterMS: earliestMS,
	}
}

type wirePacingStatusRequest struct {
	Accounts []string `json:"accounts"`
	Model    string   `json:"model"`
	// ClientClass, Protocol and RequestedModel, optional: the request the lane asks for, as its registration names it
	// (stack_clients.go). The lane asks of accounts that take the client alone.
	ClientClass    *string `json:"client_class"`
	Protocol       string  `json:"protocol"`
	RequestedModel string  `json:"requested_model"`
	// CountTokens, optional: the lane asks for a token count, which has slots of its own (acquireCount). Free then is the
	// accounts that could take a count, never the answers' places.
	CountTokens bool `json:"count_tokens"`
	// NameUnused, optional: the answer names the accounts of Free that refused a client and are unused since
	// (unusedSinceRefusal). Free alone does not say that the account is free to the relay's software: it takes an account's place
	// earlier than egress does and gives it back later.
	NameUnused bool `json:"name_unused"`
}

type wirePacingStatusResponse struct {
	Blocked      bool   `json:"blocked"`
	Kind         string `json:"kind,omitempty"`
	RetryAfterMS int64  `json:"retry_after_ms,omitempty"`
	// Held is true only with Blocked=false, when every account is held (coolingKindHold) for the model
	// or account-wide (evaluatePacingStatusBatch).
	Held bool `json:"held,omitempty"`
	// Free is how many of the asked accounts could take a call now: no enforced cooling entry, no pacing wait. The
	// lane reads it after a proxied vendor_reset (the hop's end, account_fault.healthy_accounts). Apart from the
	// verdict above, which PacingVerdict.lean mirrors, and always written.
	Free int `json:"free"`
}

// wirePacingStatusNamed is the answer to a question that set NameUnused.
type wirePacingStatusNamed struct {
	wirePacingStatusResponse
	// UnusedAccounts are in the order asked.
	UnusedAccounts []string `json:"unused_accounts"`
}

// freeAccounts is Free: the snapshots of accounts the table holds, with neither a cooling entry nor a pacing wait. An id
// the table does not hold could take no call, whatever its cooling says.
func freeAccounts(accounts []accountStatusSnapshot) int {
	free := 0
	for _, a := range accounts {
		if a.free() {
			free++
		}
	}
	return free
}

func (a accountStatusSnapshot) free() bool {
	return a.known && a.coolingKind == "" && a.pacingWait <= 0
}

// servePacingStatus handles POST /v1/stack/pacing/status on the unix control socket (Path B):
// when the relay container enforces windows or cached /cooling locally and answers 503 relay_declined
// without calling egress, the stack VM asks egress (never trusting container headers) whether every
// active account for (vendor, model) is currently blocked by pacing or rate-limit cooling.
// Lock discipline: stackPacing.mu and stackHealth.mu are acquired sequentially, never nested.
func (s *server) servePacingStatus(rec *responseRecorder, r *http.Request, entry *requestLog) {
	if r.Method != http.MethodPost {
		entry.Error = errMethodRefused
		writeRefusal(rec, errMethodRefused)
		return
	}
	body, readBytes, release, err := s.readRequestBody(r, stackPacingStatusMaxBytes)
	defer release()
	entry.RequestBytes = readBytes
	if code := bodyReadCode(err); code != "" {
		entry.Error = code
		writeRefusal(rec, code)
		return
	}
	var req wirePacingStatusRequest
	if checkStrictJSON(body) != nil || !decodeControl(body, &req) || req.Accounts == nil || len(req.Accounts) > stackPacingStatusMaxAccounts {
		entry.Error = errStackControlInvalid
		writeRefusal(rec, errStackControlInvalid)
		return
	}
	if req.Model != "" && !validModelID(req.Model) {
		entry.Error = errStackControlInvalid
		writeRefusal(rec, errStackControlInvalid)
		return
	}
	caller := stackCaller{class: stackClientUnknown, route: clientRoute{req.Protocol, req.RequestedModel}}
	if req.ClientClass != nil {
		caller.class = *req.ClientClass
	}
	if !validClientClass(caller.class) || (req.Protocol != "" && stackProtocolRoutes[req.Protocol] == nil) ||
		(req.RequestedModel != "" && !validModelID(req.RequestedModel)) {
		entry.Error = errStackControlInvalid
		writeRefusal(rec, errStackControlInvalid)
		return
	}
	for _, id := range req.Accounts {
		if id == "" || len(id) > maxStackIDBytes {
			entry.Error = errStackControlInvalid
			writeRefusal(rec, errStackControlInvalid)
			return
		}
	}

	writeResp := func(out any) {
		payload, marshalErr := json.Marshal(out)
		if marshalErr != nil {
			entry.Error = errInternal
			writeRefusal(rec, errInternal)
			return
		}
		rec.Header().Set("Content-Type", "application/json")
		rec.WriteHeader(http.StatusOK)
		_, _ = rec.Write(payload)
	}

	if len(req.Accounts) == 0 {
		writeResp(wirePacingStatusResponse{Blocked: false})
		return
	}

	// Step 1: check pre-dial pacing state under stackPacing.mu (released before checking stackHealth.mu).
	pacingWaits := s.stack.pacing.statusBatch(req.Accounts, req.CountTokens)
	nowMS := s.stack.now().UnixMilli()

	// Step 2: check cooling rules under stackHealth.mu BEFORE pacing for every account, matching Path A
	// (stack_relay.go checks coolingRefusal before pacing.acquire), then run the pure Path B verdict.
	snapshots := make([]accountStatusSnapshot, 0, len(req.Accounts))
	known := s.stack.accountIDs()
	for _, id := range req.Accounts {
		// An account let through though its proxy is down (stack_proxy_rest.go) is asked, but is no free account.
		snap := accountStatusSnapshot{pacingWait: pacingWaits[id], known: known[id] && !s.stack.health.proxyResting(id)}
		if entry := s.stack.coolingRefusal(id, req.Model, caller); entry != nil {
			snap.coolingKind = coolingRefusalKind(entry, false)
			if snap.coolingKind == coolingKindRateLimit {
				snap.coolingWait = coolingRetryAfterMS(entry, false, 0, nowMS)
			}
		}
		snapshots = append(snapshots, snap)
	}
	out := evaluatePacingStatusBatch(snapshots)
	out.Free = freeAccounts(snapshots)
	if !req.NameUnused {
		writeResp(out)
		return
	}
	named := wirePacingStatusNamed{wirePacingStatusResponse: out, UnusedAccounts: []string{}}
	for i, snap := range snapshots {
		if snap.free() && s.stack.health.unusedSinceRefusal(req.Accounts[i]) {
			named.UnusedAccounts = append(named.UnusedAccounts, req.Accounts[i])
		}
	}
	writeResp(named)
}
