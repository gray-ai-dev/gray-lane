package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// stack is the relay-stack part of egress (docs/confidential-lane-supply-implementation.md S14-S17): the
// account table and the registered requests the entry gives it over the unix socket, and the feed of every
// relay call it reports back. The checks of S18/S19 are values (S20a), so this file never parses a body.
type stack struct {
	check          stackRequestCheck
	checkDetailed  stackRequestDetailedCheck
	newDigester    func() stackEventDigester
	bodyDigest     stackBodyDigest
	maxRequests    int
	maxAnswerBytes int64
	// budget is -stack-max-bytes: every byte egress holds on the stack path (stack_budget.go).
	budget stackBudget
	// activeMirroredH2 counts admitted mirrored HTTP/2 calls using dynamic StreamBudget so
	// pre-dial admission reserves streamDataHeadroom for their in-flight dataBuffer bursts.
	activeMirroredH2 atomic.Int64
	// dialQueueWait and dialQueueMax bound pre-dial stackBudget queuing (tests override them).
	dialQueueWait time.Duration
	dialQueueMax  int
	// relayConns counts the relay connections the budget holds; relayConnClosed, nil in production, lets a
	// test wait for a connection's bytes to come back instead of waiting on the wall clock.
	relayConns        atomic.Int64
	connLimitRefusals atomic.Uint64
	// pressure is the self-regulating live-memory pressure guard configured from -memory-limit
	// (stack_budget.go); memPressureRefusals counts relay connections and H2 tunnel streams refused under pressure.
	pressure            memoryPressureGuard
	memPressureRefusals atomic.Uint64
	relayConnClosed     func()
	// now and afterFunc are time.Now and time.AfterFunc in production; a test replaces them to expire a
	// registration deterministically instead of waiting on the wall clock.
	now       func() time.Time
	afterFunc func(time.Duration, func()) *time.Timer

	// health is the accounts' live state and cooling (S37-S40).
	health *stackHealth
	// dropIdle closes one account's idle vendor connections (the mirror pool's); nil where nothing pools them.
	dropIdle func(account string)
	// pacing enforces per-account max_concurrency and sliding request windows pre-dial across the VM.
	pacing *stackPacing
	// silent watches for accounts that leave large calls without an answer; it refuses nothing (stack_silent.go).
	silent silentWatch
	// highRiskBetas tracks monotonic per-(account, closed beta rule) hits for P1-280 allow-mode observe/enforce.
	highRiskBetas *highRiskBetaTracker
	// excludeBetas tracks monotonic per-(account, header, closed value) hits for P1-280 exclude-mode observe/enforce.
	excludeBetas *excludeBetaTracker
	// testsRunning counts the account tests in flight (S44: at most stackTestsMax).
	testsRunning atomic.Int32
	// lease is the KMS lease's end the lane last pushed (stack_lease.go): past it, no account of the relay is used.
	lease leaseBound

	mu       sync.Mutex
	accounts map[string]stackAccount // by credential_sha256
	// accountsVersion and accountsPush are the highest (config version, push sequence) a table was accepted
	// under (S15), compared in that order; accountsSet is false until the first table, so any pair is accepted then.
	accountsVersion uint64
	accountsPush    uint64
	accountsSet     bool
	requests        map[string]*stackRequest
}

func newStack(cfg config, check stackRequestCheck, newDigester func() stackEventDigester, bodyDigest stackBodyDigest) *stack {
	st := &stack{
		check:          check,
		newDigester:    newDigester,
		bodyDigest:     bodyDigest,
		maxRequests:    cfg.stackMaxRequests,
		maxAnswerBytes: cfg.stackMaxAnswerBytes,
		dialQueueWait:  stackDialQueueWait,
		dialQueueMax:   stackDialQueueMax,
		now:            time.Now,
		afterFunc:      time.AfterFunc,
		accounts:       map[string]stackAccount{},
		requests:       map[string]*stackRequest{},
	}
	// The health clock, pacing clock and lease bound read st.now / st.afterFunc at each call, so a test's clock replaces all of them.
	st.health = newStackHealth(func() time.Time { return st.now() })
	st.health.afterFunc = func(d time.Duration, f func()) *time.Timer { return st.afterFunc(d, f) }
	st.pacing = newStackPacing(func() time.Time { return st.now() }, &st.health.pacingRefused)
	st.highRiskBetas = newHighRiskBetaTracker()
	st.excludeBetas = newExcludeBetaTracker()
	st.lease.now = func() time.Time { return st.now() }
	st.lease.afterFunc = func(wait time.Duration, fire func()) *time.Timer { return st.afterFunc(wait, fire) }
	st.budget.max.Store(cfg.stackMaxBytes)
	st.pressure.init(cfg.memoryLimit, func() time.Time { return st.now() })
	return st
}

// memoryPressured reports whether live process memory has reached the self-regulating
// -memory-limit pressure ceiling (78% of -memory-limit; always false when -memory-limit is 0).
func (st *stack) memoryPressured() bool {
	if st == nil {
		return false
	}
	return st.pressure.pressured()
}

// dialLimit is the stackBudget ceiling for pre-dial relay call admission, holding back
// streamDataHeadroom for already-active mirrored HTTP/2 streams.
func (st *stack) dialLimit() int64 {
	return st.dialLimitForActive(st.activeMirroredH2.Load())
}

// dialLimitMirroredH2 is the stackBudget ceiling when admitting an additional mirrored HTTP/2
// stream with dynamic StreamBudget, ensuring even the first stream reserves dataBuffer headroom.
func (st *stack) dialLimitMirroredH2() int64 {
	return st.dialLimitForActive(st.activeMirroredH2.Load() + 1)
}

func (st *stack) dialLimitForActive(activeMirroredH2 int64) int64 {
	maxBytes := st.budget.max.Load()
	takeMax := maxBytes - stackBudgetReserve(maxBytes)
	headroom := streamDataHeadroom(maxBytes, activeMirroredH2)
	if headroom >= takeMax {
		return 0
	}
	return takeMax - headroom
}

func (st *stack) dialWait() time.Duration {
	if st.dialQueueWait <= 0 {
		return 0
	}
	return st.dialQueueWait
}

func (st *stack) dialWaitUntil(expiresAt time.Time) time.Duration {
	wait := st.dialWait()
	if wait <= 0 || expiresAt.IsZero() {
		return wait
	}
	rem := expiresAt.Sub(st.now())
	if rem <= 0 {
		return 0
	}
	return min(wait, rem)
}

// stackAccount is one row of the S15 account table: the account a credential names and the proxy its calls
// dial (nil: direct), and its credential type (S38; "" when the row names none, and then the call's header form
// names it).
type stackAccount struct {
	id             string
	vendor         string
	credentialType string
	credGen        uint64
	proxyID        *string
	spec           *egressSpec
	// models are the upstream models the panel gives the account, nil when the row names none (stack_proxy_rest.go).
	models         []string
	maxConcurrency uint64
	windows        []stackAccountWindow
	// clients is the account's client limit, and routeClients those of the routes that have their own (stack_clients.go).
	clients      clientLimit
	routeClients map[clientRoute]clientLimit
}

// stackCommittedCheck holds the immutable, bounded S18 verification result of an accepted call on a rid so
// req.received (up to 32 MiB) can be dropped once a 2xx vendor response head arrives while still allowing an
// identical-body call on the same rid (same SHA-256) to pass S18 without keeping received pinned. It holds
// zero pointers into received or forwarded body buffers.
type stackCommittedCheck struct {
	bodySHA256    string
	accepted      stackAcceptance
	bodyMeta      *stackBodyChangesMeta
	appendedTexts []stackAppendedText
	model         *stackAttemptModel
}

// stackRequest is one registered rid (S15). The registration's metadata never changes; received, its budget
// share, the call count, the attempts in flight and the feed are guarded by mu.
type stackRequest struct {
	rid      string
	protocol string
	// vendor, query and headers fix the call (S32): the account's vendor, the client's raw query, and the
	// client's own headers the entry passed by lower-case name (values joined with ", "; stack_client_headers.go),
	// which the vendor's header set starts from.
	vendor   string
	query    string
	headers  map[string]string
	received []byte
	rewrite  json.RawMessage
	// model is the rewrite spec's upstream model (S38's model scope; "" when it names none a scope can use).
	model       string
	attemptsMax int
	// caller is the client class and the route the account limits are read by (stack_clients.go).
	caller    stackCaller
	expiresAt time.Time
	size      int64 // the registration's remaining share of the budget, guarded by mu after register
	// receivedBytes is received's share of size in budget; returned once by releaseReceivedLocked.
	receivedBytes int64
	budget        *stackBudget
	health        *stackHealth
	// forwarded: the registration asked for each accepted call's forwarded body in the feed (recordForwarded).
	forwarded bool
	// countTokens: true for an Anthropic /v1/messages/count_tokens registration, isolating it from /v1/messages.
	countTokens bool
	// ctx ends when the rid does (DELETE or expiry); every vendor call for the rid is cancelled with it.
	ctx    context.Context
	cancel context.CancelFunc
	timer  *time.Timer

	mu sync.Mutex
	// calls counts the calls naming the rid, against attempts_max; numbered is the last attempt number given.
	// A number is given with the call's first record, so the feed's numbers follow its order (S32): a call
	// whose body was slow can be accepted after a later one.
	calls int
	// clientRefusals counts the calls refused for their client, which calls leaves out.
	clientRefusals   int
	finishedChecks   int
	receivedReleased bool
	committed        *stackCommittedCheck
	numbered         int
	active           map[int]*stackAttempt
	feed             stackFeed
}

// stackAttempt is one accepted call in flight; bytes counts the vendor body bytes read so far, for an end
// record written by the expiry. status, vendorCode and class are the vendor answer's reading once it came (S34,
// S35: the `end` record's class and vendor_code), under the request's lock.
type stackAttempt struct {
	n          int
	account    string
	bytes      atomic.Int64
	status     int
	vendorCode string
	class      string
	// connReused is whether the call went out on a connection that had carried one before; nil until it got one. The
	// transport's goroutine writes it.
	connReused atomic.Pointer[bool]
}

// answered records the reading of an attempt's vendor answer: vendorCode and class "" for a 2xx.
func (req *stackRequest) answered(attempt *stackAttempt, status int, vendorCode, class string) {
	req.mu.Lock()
	defer req.mu.Unlock()
	attempt.status, attempt.vendorCode, attempt.class = status, vendorCode, class
}

// endOf is an attempt's `end` record for reason, with S34's class and S35's vendor code.
func (attempt *stackAttempt) endOf(reason string, streamFailed bool) feedEnd {
	end := feedEnd{T: "end", N: attempt.n, Reason: reason, Bytes: attempt.bytes.Load(),
		Class: stackEndClass(reason, attempt.status, streamFailed, attempt.class)}
	if attempt.vendorCode != "" {
		code := attempt.vendorCode
		end.VendorCode = &code
	}
	end.ConnReused = attempt.connReused.Load()
	return end
}

// stackFeed is the S17 record queue of one rid. It has one reader (the entry's GET): records it has taken are
// gone from memory, so a long stream costs only what the reader has not read yet, and that is held in the
// budget (bytes) until the reader has written it. After `done`, or once the reader left, appends are dropped.
type stackFeed struct {
	lines  []feedItem
	bytes  int64         // the queued lines' share of the budget (a debug copy's own bytes are its stackSpare's)
	wake   chan struct{} // closed and replaced on every append
	opened bool
	gone   bool
	closed bool
}

// feedItem is one queued record: its line, and for a debug copy (recordForwarded) the copy itself, which the reader
// writes in place of the line unless the budget took it back by then.
type feedItem struct {
	line  []byte
	spare *stackSpare
}

// setAccounts replaces the whole table (S15: on every config version) unless (version, push) is below the
// highest pair it accepted, which leaves the table (and lease) as they are and returns false: a slow push of an
// older version must not bring back an account a newer one removed or paused, and within one version an older push
// (a rotation's table) must not replace a later one (the exact table the relay was then handed). The same pair
// replaces it again. Calls already accepted keep the account they were accepted with.
//
// When hasUntil is true, the KMS lease bound is updated atomically under st.mu (lock order st.mu -> lease.mu)
// before st.mu is released, preventing a concurrent account lookup from wiping a newly renewed table. If the
// effective lease is already ended at now, the table is left empty immediately.
func (st *stack) setAccounts(version, push uint64, accounts map[string]stackAccount, until time.Time, hasUntil bool) bool {
	st.mu.Lock()
	if st.accountsSet && (version < st.accountsVersion || (version == st.accountsVersion && push < st.accountsPush)) {
		st.mu.Unlock()
		return false
	}
	if hasUntil {
		st.lease.setUntil(until)
	}
	if st.lease.ended(st.now()) {
		accounts = map[string]stackAccount{}
	}
	st.accounts = accounts
	st.accountsVersion = version
	st.accountsPush = push
	st.accountsSet = true
	// S40: a new credential clears the entries that say so, in the same step as the table, so no answer of the old
	// credential can set an entry between the two. Pacing updates configured limits while preserving active counters.
	effects := st.health.tableChanged(accounts)
	st.pacing.tableChanged(accounts)
	st.silent.keep(accounts)
	st.mu.Unlock()
	st.health.dispatchAuthEffects(effects)
	return true
}

// forgetAccountsLocked empties the account table once the KMS lease ended, and the rows the health keeps of it (the proxies'
// settings among them) with it. Called under st.mu; h.mu is a leaf lock.
func (st *stack) forgetAccountsLocked() {
	if len(st.accounts) == 0 {
		return
	}
	st.accounts = map[string]stackAccount{}
	st.health.forgetTable()
}

// leaseEnded reports whether the KMS lease has ended at now, emptying the account table under st.mu when it has.
func (st *stack) leaseEnded() bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.lease.ended(st.now()) {
		st.forgetAccountsLocked()
		return true
	}
	return false
}

// accountIDs is the set of account ids the table holds now (none once the KMS lease's end has passed).
func (st *stack) accountIDs() map[string]bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	ids := make(map[string]bool, len(st.accounts))
	if st.lease.ended(st.now()) {
		return ids
	}
	for _, a := range st.accounts {
		ids[a.id] = true
	}
	return ids
}

// account is the row a call's credential names; none once the KMS lease's end has passed (stack_lease.go), which also
// empties the table: every vendor call of the relay's, a registered rid's included, asks this first.
func (st *stack) account(credential string) (stackAccount, bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.lease.ended(st.now()) {
		st.forgetAccountsLocked()
		return stackAccount{}, false
	}
	account, ok := st.accounts[credential]
	return account, ok
}

// register adds a rid. It returns the refusal code, or "" when the rid is registered and its expiry armed.
func (st *stack) register(req *stackRequest) string {
	st.mu.Lock()
	defer st.mu.Unlock()
	if _, exists := st.requests[req.rid]; exists {
		return errStackRequestExists
	}
	if len(st.requests) >= st.maxRequests || !st.budget.take(req.size) {
		return errStackRequestsFull
	}
	req.budget = &st.budget
	req.health = st.health
	req.ctx, req.cancel = context.WithCancel(context.Background())
	req.active = map[int]*stackAttempt{}
	req.feed.wake = make(chan struct{})
	st.requests[req.rid] = req
	req.timer = st.afterFunc(req.expiresAt.Sub(st.now()), func() { st.end(req, true) })
	return ""
}

// lookup is a live registered rid, or nil. A rid past its expiry is not live even if its timer has not run.
func (st *stack) lookup(rid string) *stackRequest {
	st.mu.Lock()
	defer st.mu.Unlock()
	req := st.requests[rid]
	if req == nil || !st.now().Before(req.expiresAt) {
		return nil
	}
	return req
}

// remove ends a rid on DELETE; false when it is not registered.
func (st *stack) remove(rid string) bool {
	st.mu.Lock()
	req := st.requests[rid]
	st.mu.Unlock()
	if req == nil {
		return false
	}
	return st.end(req, false)
}

// end takes the rid out of the table and writes its last records, then cancels its vendor calls: an `end`
// for every attempt still in flight (reason "timeout" for an expiry, "entry_closed" for the entry's DELETE),
// then `done`. A feed reader that keeps reading after its DELETE therefore sees each `end` before `done`, and
// the attempts' own late records are dropped. The registration's bytes go back to the budget now, and a feed
// nobody opened is dropped (no reader can open it any more); each attempt gives its own bytes back when its
// cancelled call returns. It returns false when the rid had already ended (a DELETE racing the expiry, or the
// expiry of a rid registered again under the same id).
func (st *stack) end(req *stackRequest, expired bool) bool {
	st.mu.Lock()
	if st.requests[req.rid] != req {
		st.mu.Unlock()
		return false
	}
	delete(st.requests, req.rid)
	st.mu.Unlock()

	req.timer.Stop()
	reason := endEntryClosed
	if expired {
		reason = endTimeout
	}
	req.mu.Lock()
	give := req.size
	req.size = 0
	req.received = nil
	req.receivedBytes = 0
	req.receivedReleased = true
	req.committed = nil
	if give > 0 {
		st.budget.give(give)
	}
	for n := 1; n <= req.numbered; n++ {
		if attempt := req.active[n]; attempt != nil {
			req.putLocked(true, attempt.endOf(reason, false))
			req.health.attemptEnded(attempt.account)
		}
	}
	req.putLocked(true, feedDone{T: "done"})
	req.feed.closed = true
	if !req.feed.opened {
		req.dropLinesLocked()
	}
	// Always wake a blocked feed reader even if the forced `done` line could not fit in the full budget.
	close(req.feed.wake)
	req.feed.wake = make(chan struct{})
	req.active = map[int]*stackAttempt{}
	req.mu.Unlock()
	req.cancel()
	return true
}

// snapshotReceived returns the registration's received bytes while still held, or (nil, committed, true, closed)
// once released (after a 2xx vendor response head, after the final permitted check, or on rid end). The
// returned slice refers to an immutable backing array, so callers may read it without holding req.mu and
// clear their local reference once S18 finishes. closed is true once the rid ended (DELETE or expiry).
func (req *stackRequest) snapshotReceived() ([]byte, *stackCommittedCheck, bool, bool) {
	req.mu.Lock()
	defer req.mu.Unlock()
	return req.received, req.committed, req.receivedReleased, req.feed.closed
}

// releaseReceived drops req.received and returns its share of stackBudget once, recording committed when
// called from a 2xx vendor response head so an identical-body call on the same rid still matches.
func (req *stackRequest) releaseReceived(committed *stackCommittedCheck) {
	req.mu.Lock()
	if committed != nil && req.committed == nil && !req.feed.closed {
		req.committed = committed
	}
	give := req.releaseReceivedLocked()
	req.mu.Unlock()
	if give > 0 && req.budget != nil {
		req.budget.give(give)
	}
}

// finishCheck records that one counted call no longer needs req.received (it finished S18 or returned before
// S18). Once all attemptsMax permitted calls have passed this point, no future call can pass admitCall, so
// req.received is released immediately even before the final attempt dials the vendor.
func (req *stackRequest) finishCheck() {
	req.mu.Lock()
	req.finishedChecks++
	var give int64
	if req.finishedChecks >= req.attemptsMax {
		give = req.releaseReceivedLocked()
	}
	req.mu.Unlock()
	if give > 0 && req.budget != nil {
		req.budget.give(give)
	}
}

func (req *stackRequest) releaseReceivedLocked() int64 {
	req.receivedReleased = true
	req.received = nil
	give := req.receivedBytes
	req.receivedBytes = 0
	req.size -= give
	return give
}

// begin numbers an accepted call (§1: attempts are numbered 1, 2, … by egress), writes its `attempt` record and
// tracks it until finish. It returns nil and stack_request_unknown when the rid ended in between, nil and
// egress_limit when the budget cannot hold the record; the call is then refused with that code.
func (req *stackRequest) begin(record feedAttempt) (*stackAttempt, string) {
	req.mu.Lock()
	defer req.mu.Unlock()
	if req.feed.closed {
		return nil, errStackRequestUnknown
	}
	record.N = req.numbered + 1
	if !req.putLocked(false, record) {
		return nil, errEgressLimit
	}
	req.numbered = record.N
	attempt := &stackAttempt{n: record.N, account: record.AccountID}
	req.active[record.N] = attempt
	req.health.attemptStarted(attempt.account)
	return attempt, ""
}

// finish writes the attempt's last records in one step, so no expiry can come between them, and stops
// tracking the attempt: records (trailing digests, a body or error body) if the budget holds them, then its
// `end` for reason, which becomes egress_limit when they do not fit.
func (req *stackRequest) finish(n int, records []any, reason string, streamFailed bool) {
	req.mu.Lock()
	defer req.mu.Unlock()
	attempt, active := req.active[n]
	if !active {
		return
	}
	delete(req.active, n)
	if !req.putLocked(false, records...) {
		reason = endEgressLimit
	}
	req.putLocked(true, attempt.endOf(reason, streamFailed))
	req.health.attemptEnded(attempt.account)
}

// finishRefused is finish for an attempt whose call never reached the vendor: its one `refused` record.
func (req *stackRequest) finishRefused(n int, record feedRefused) {
	req.mu.Lock()
	defer req.mu.Unlock()
	attempt, active := req.active[n]
	if !active {
		return
	}
	delete(req.active, n)
	req.putLocked(true, record)
	req.health.attemptEnded(attempt.account)
}

// ended is whether the rid ended (DELETE or expiry): its feed takes no more records.
func (req *stackRequest) ended() bool {
	req.mu.Lock()
	defer req.mu.Unlock()
	return req.feed.closed
}

// record queues records for a call in flight (its response and digests) if the budget holds them; false when
// it does not or the rid ended, and nothing was queued.
func (req *stackRequest) record(records ...any) bool {
	req.mu.Lock()
	defer req.mu.Unlock()
	return req.putLocked(false, records...)
}

// recordForwarded queues an accepted call's body as egress forwards it to the vendor, the relay's changes included
// (docs/design/relay-debug-sharing.md): the lane in the relay's VM keeps it, with the rest of the request's records, as
// the request's debug record, which leaves the VM only for a request its customer authorized, sealed to the relay's
// gray-relay. Only for a registration that asked for it, right after the call's `attempt` record and before its
// vendor call, so before its `response`. Best effort: the copy holds only budget nothing else needs (stackSpare), and
// when it does not fit, or a holder takes its bytes back before the entry read it, the record says only that it was
// left out and how long the body was (a forced line of a few bytes); no call is refused or cut for it.
func (req *stackRequest) recordForwarded(n int, body []byte) {
	if !req.forwarded {
		return
	}
	req.mu.Lock()
	defer req.mu.Unlock()
	if req.feed.closed || req.feed.gone {
		return
	}
	omitted, err := json.Marshal(feedForwarded{T: "forwarded", N: n, Bytes: len(body), Omitted: true})
	if err != nil {
		return // a struct of strings and numbers
	}
	omitted = append(omitted, '\n')
	size := int64(cap(omitted))
	if !req.budget.force(size) {
		return
	}
	// The whole copy's line is sized from the body's length and reserved before it is encoded (forwardedLineSize).
	spare := req.budget.takeSpare(forwardedLineSize(n, len(body)), func(line []byte) []byte {
		return appendForwardedLine(line, n, body)
	})
	req.queueLocked([]feedItem{{line: omitted, spare: spare}}, size)
}

// The parts of a whole copy's line, `{"t":"forwarded","n":N,"b64":"…","bytes":L}` and a line feed: what json.Marshal
// writes for feedForwarded with B64 set, since standard base64 has no byte JSON escapes. An empty body has no b64
// member, as omitempty leaves it out.
const (
	forwardedLineHead  = `{"t":"forwarded","n":`
	forwardedLineB64   = `,"b64":"`
	forwardedLineB64To = `"`
	forwardedLineBytes = `,"bytes":`
	forwardedLineEnd   = "}\n"
)

// forwardedLineSize is the length of appendForwardedLine's line for call n and a body of bodyLen bytes.
func forwardedLineSize(n, bodyLen int) int64 {
	size := len(forwardedLineHead) + decimalLen(n) + len(forwardedLineBytes) + decimalLen(bodyLen) + len(forwardedLineEnd)
	if bodyLen > 0 {
		size += len(forwardedLineB64) + base64.StdEncoding.EncodedLen(bodyLen) + len(forwardedLineB64To)
	}
	return int64(size)
}

// appendForwardedLine appends the whole copy's line for call n to dst.
func appendForwardedLine(dst []byte, n int, body []byte) []byte {
	dst = strconv.AppendInt(append(dst, forwardedLineHead...), int64(n), 10)
	if len(body) > 0 {
		dst = base64.StdEncoding.AppendEncode(append(dst, forwardedLineB64...), body)
		dst = append(dst, forwardedLineB64To...)
	}
	dst = strconv.AppendInt(append(dst, forwardedLineBytes...), int64(len(body)), 10)
	return append(dst, forwardedLineEnd...)
}

// decimalLen is the length of a non-negative n in decimal.
func decimalLen(n int) int {
	size := 1
	for ; n >= 10; n /= 10 {
		size++
	}
	return size
}

// refused numbers a counted call and queues its refusal. It always reaches the entry: when the budget cannot
// hold its path (a JSON pointer as long as the body's names), it goes without the path. A closed feed takes
// no record, so the call gets no number.
func (req *stackRequest) refused(record feedRefused) {
	req.mu.Lock()
	defer req.mu.Unlock()
	if req.feed.closed {
		return
	}
	req.numbered++
	record.N = req.numbered
	if !req.putLocked(false, record) {
		record.Path = ""
		req.putLocked(true, record)
	}
}

// putLocked queues records for the entry, all or none, each line taken from the budget; forced lines (the
// terminal `end`, `done` and `refused`, and `client_refused`, each under a few hundred bytes and at most
// attempts_max + stackClientRefusalsMax + 1 per rid)
// are held whether or not they fit. It is false when unforced lines do not fit, and for an unforced call, with
// records or none, once the feed closed: what an answer says after its rid ended has no record, so the caller must not
// hand it to the relay, whose honest forwarding the entry would read as an event the vendor never sent. A feed whose
// reader left drops records, which is not a failure.
func (req *stackRequest) putLocked(forced bool, records ...any) bool {
	if req.feed.closed {
		return forced
	}
	if req.feed.gone || len(records) == 0 {
		return true
	}
	items := make([]feedItem, 0, len(records))
	var size int64
	for _, record := range records {
		line, err := json.Marshal(record)
		if err != nil {
			// Every record is a struct of strings, numbers and validated raw JSON; keep the feed total anyway.
			continue
		}
		line = append(line, '\n')
		items = append(items, feedItem{line: line})
		size += int64(cap(line))
	}
	if forced {
		if !req.budget.force(size) {
			return false
		}
	} else if !req.budget.take(size) {
		return false
	}
	req.queueLocked(items, size)
	return true
}

// queueLocked appends items whose lines' size is already in the budget, and wakes the reader.
func (req *stackRequest) queueLocked(items []feedItem, size int64) {
	req.feed.lines = append(req.feed.lines, items...)
	req.feed.bytes += size
	close(req.feed.wake)
	req.feed.wake = make(chan struct{})
}

// dropLinesLocked forgets the queued lines and gives their bytes back, the debug copies' too.
func (req *stackRequest) dropLinesLocked() {
	for _, item := range req.feed.lines {
		if item.spare != nil {
			req.budget.releaseSpare(item.spare)
		}
	}
	req.budget.give(req.feed.bytes)
	req.feed.lines, req.feed.bytes = nil, 0
}

// openFeed claims the one reader of the rid's feed: "" when it is the reader, stack_feed_busy when the reader
// was already claimed, stack_request_unknown when the rid ended before anyone opened it (its feed is gone).
func (req *stackRequest) openFeed() string {
	req.mu.Lock()
	defer req.mu.Unlock()
	switch {
	case req.feed.opened:
		return errStackFeedBusy
	case req.feed.closed:
		return errStackRequestUnknown
	}
	req.feed.opened = true
	return ""
}

// nextLines blocks until the feed has records or ends, then takes every record queued. last is true when the
// lines end with `done`. The lines' bytes stay in the budget until the reader gives them back after writing
// them (size; a debug copy's, writeFeedLines). A reader that leaves (ctx) makes the feed drop every later record.
func (req *stackRequest) nextLines(ctx context.Context) (lines []feedItem, size int64, last bool, err error) {
	for {
		req.mu.Lock()
		if len(req.feed.lines) > 0 || req.feed.closed {
			lines, req.feed.lines = req.feed.lines, nil
			size, req.feed.bytes = req.feed.bytes, 0
			last = req.feed.closed
			req.mu.Unlock()
			return lines, size, last, nil
		}
		wake := req.feed.wake
		req.mu.Unlock()
		select {
		case <-wake:
		case <-ctx.Done():
			req.leaveFeed()
			return nil, 0, false, ctx.Err()
		}
	}
}

// leaveFeed marks the reader gone: nobody can read later records, so none are kept.
func (req *stackRequest) leaveFeed() {
	req.mu.Lock()
	defer req.mu.Unlock()
	req.feed.gone = true
	req.dropLinesLocked()
}

// The S17 records, one struct per type so a zero value (seq 0, bytes 0) is always written.
const (
	endEOF         = "eof"
	endVendorReset = "vendor_reset"
	endRelayClosed = "relay_closed"
	endTimeout     = "timeout"
	endEntryClosed = "entry_closed"
	endEgressLimit = "egress_limit"
)

type feedAttempt struct {
	T             string          `json:"t"`
	N             int             `json:"n"`
	AccountID     string          `json:"account_id"`
	ProxyID       *string         `json:"proxy_id"`
	Method        string          `json:"method"`
	Path          string          `json:"path"`
	QuerySHA256   string          `json:"query_sha256"`
	HeadersSHA256 string          `json:"headers_sha256"`
	BodySHA256    string          `json:"body_sha256"`
	BodyJCSSHA256 string          `json:"body_jcs_sha256"`
	Ops           json.RawMessage `json:"ops"`
	Appended      json.RawMessage `json:"appended"`
	// Changed is the relay's own changes (stack_changes.go), absent when it made none.
	Changed json.RawMessage `json:"changed,omitempty"`
	// ChangesOverflow is present alongside Changed whenever Changed omitted values or dropped entries past
	// stackChangedMaxBytes, carrying exact per-side counts, omitted byte totals and pre-truncation SHA-256 digests.
	ChangesOverflow json.RawMessage `json:"changes_overflow,omitempty"`
	// AppendedTexts carries the verified UTF-8 preimages of every entry in Appended (absent when Appended is empty).
	AppendedTexts []stackAppendedText `json:"appended_texts,omitempty"`
	// Model records the customer's requested /model (nil when absent) and the forwarded upstream /model.
	Model *stackAttemptModel `json:"model,omitempty"`
	// TLSHello is stackTLSHelloRelay for a call made in a vendor tunnel: the vendor's TLS handshake had the shape
	// the relay's software showed egress (mirror_hello.go), not egress's own. Absent for every other call. The entry
	// writes it into the receipt's `request.forwarded`.
	TLSHello string `json:"tls_hello,omitempty"`
}

// stackTLSHelloRelay is the one value of an attempt record's `tls_hello`.
const stackTLSHelloRelay = "relay"

// feedRefused names the account the call resolved to before it was refused (the entry's
// attempt.started{account_id}, S26: a refused call has no `attempt` record); both ids are null only for
// stack_credential_unknown, where no account exists.
type feedRefused struct {
	T         string  `json:"t"`
	N         int     `json:"n"`
	AccountID *string `json:"account_id"`
	ProxyID   *string `json:"proxy_id"`
	Code      string  `json:"code"`
	Path      string  `json:"path,omitempty"`
	// Header names the refused header of stack_header_refused (S32; and of the reserved stack_identity_mismatch),
	// never its value.
	Header string `json:"header,omitempty"`
	// Class is S34's attempt class of the refusal (stackRefusalClass).
	Class string `json:"class"`
	// CoolingKind distinguishes pacing/rate-limit cooling from indefinite holds on stack_account_cooling refusals:
	// "pacing", "rate_limit", "hold", or "other". Omitted for non-cooling refusals.
	CoolingKind string `json:"cooling_kind,omitempty"`
	// RetryAfterMS is the relative wait in milliseconds (>= 1) until the pacing or rate-limit window opens.
	// Emitted only when CoolingKind is "pacing" or "rate_limit" so cross-VM clock skew cannot distort Retry-After.
	RetryAfterMS int64 `json:"retry_after_ms,omitempty"`
	// ToolClass names the closed URL-bearing kept-tool class ("mcp" or "web_fetch") when a stack_rewrite_refused
	// refusal under /tools involved adding or modifying a URL-bearing tool (docs/design/relay-ejection.md §1a).
	// Omitted for every other refusal so existing feed lines remain unchanged.
	ToolClass string `json:"tool_class,omitempty"`
	// ToolsURLSubfields is true when egress ran URL-bearing kept-tool classification on a /tools refusal
	// (relay_changes keptTools or compatKeptRefusal under /tools/). Propagated into stack.report so the console
	// fails closed (1-strike) on un-upgraded stacks that omit this capability flag.
	ToolsURLSubfields bool `json:"tools_url_subfields,omitempty"`
	// CheckFailed is true on a stack_rewrite_refused without a path that Gray's own S18 check caused
	// (stackCheckFailedOnGray): an input of the entry's failed it, or the check answered other than its
	// acceptance. The relay's body was never judged, so the refusal's class is classGrayEnded, not
	// classRelayRefused. The relay's 422 body and the code stay as they are; omitted for every other refusal.
	CheckFailed bool `json:"check_failed,omitempty"`
	// RestoredMedia is true on a stack_rewrite_refused without a path for media by address in an earlier turn the relay
	// put in place of previous_response_id (errStackRestoredMedia): the entry tells the customer so. Omitted otherwise.
	RestoredMedia bool `json:"restored_media,omitempty"`
}

// feedResponse's stream is egress's own reading of the vendor's answer (streamAnswer): whether it wrote, or
// would write for an uncoded answer, `event` records rather than one `body`. The entry decides stream or body
// from it, never from the container's headers (S21b).
type feedResponse struct {
	T       string            `json:"t"`
	N       int               `json:"n"`
	Status  int               `json:"status"`
	Stream  bool              `json:"stream"`
	Headers map[string]string `json:"headers"`
}

type feedEvent struct {
	T      string `json:"t"`
	N      int    `json:"n"`
	Seq    int    `json:"seq"`
	Digest string `json:"digest"`
}

type feedBody struct {
	T      string `json:"t"`
	N      int    `json:"n"`
	Digest string `json:"digest"`
	Bytes  int64  `json:"bytes"`
}

// feedForwarded is a call's body as egress forwarded it (recordForwarded): standard base64, or omitted with its size.
type feedForwarded struct {
	T       string `json:"t"`
	N       int    `json:"n"`
	B64     string `json:"b64,omitempty"`
	Bytes   int    `json:"bytes"`
	Omitted bool   `json:"omitted,omitempty"`
}

type feedErrorBody struct {
	T   string `json:"t"`
	N   int    `json:"n"`
	B64 string `json:"b64"`
}

// feedEnd's class is S34's (stackEndClass); vendor_code is S35's for an answer whose status is not 2xx, else null.
type feedEnd struct {
	T          string  `json:"t"`
	N          int     `json:"n"`
	Reason     string  `json:"reason"`
	Bytes      int64   `json:"bytes"`
	Class      string  `json:"class"`
	VendorCode *string `json:"vendor_code"`
	// ConnReused tells a vendor_reset of a connection that sat idle from one of a connection just made; absent when the
	// call ended before it had one.
	ConnReused *bool `json:"conn_reused,omitempty"`
}

type feedDone struct {
	T string `json:"t"`
}
