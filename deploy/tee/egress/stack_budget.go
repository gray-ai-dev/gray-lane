package main

import (
	"container/list"
	"context"
	"errors"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"runtime/metrics"
	"sync"
	"sync/atomic"
	"time"
)

// stackBudget is -stack-max-bytes (S17): one bound on every byte egress holds on the relay-stack path, so a
// relay or a vendor answer cannot grow egress, a Gray process, until it is killed. Each holder takes bytes
// before it holds them and gives them back when it lets them go:
//
//   - a registration: its decoded body, rewrite spec and protocol, until the rid ends;
//   - a relay connection: what net/http holds for it at most (relayConnBytes), until it closes;
//   - a relay call: egress's copy of its headers, forward's copy buffer, a direct call's HTTP/2 receive
//     window (relayDirectStreamWindow) or a mirrored HTTP/2 call's frame buffer (mirrorUpfrontBytes) and
//     its body as it is read, until the call returns; unread mirrored HTTP/2 response DATA chunks are
//     accounted dynamically via stdhttp2's StreamBudget;
//   - an attempt: the vendor's response headers, the held answer (a non-stream body or an error body, by
//     capacity, as bytes arrive) and the SSE digester's buffers (stackEventDigester.Held), until it ends;
//   - a feed: every record line queued for the entry, until the entry's GET has written it or the feed is
//     dropped.
//
// A debug copy of a forwarded body (stackRequest.recordForwarded) is held at a lower rank (stackSpare): only in
// bytes no other holder needs, and a take that does not fit takes them back first, oldest first, so an optional
// copy never makes a call fail that would have gone through without it.
//
// What stays outside it (copies inside one function call, kernel socket buffers, the runtime) is in README
// "Memory budget", with what bounds each.
type stackBudget struct {
	max  atomic.Int64 // read on every accept and call; set once by newStack (a test may lower it)
	used atomic.Int64
	peak atomic.Int64

	// spares are the debug copies held, oldest first, and spareBytes their bytes (within used). spareMu guards
	// them and every copy's state; it is taken after a request's mu, never before. spareBytesAtomic mirrors
	// spareBytes so notify() can estimate reclaimable bytes without taking spareMu.
	spareMu          sync.Mutex
	spares           list.List
	spareBytes       int64
	spareBytesAtomic atomic.Int64

	// Pre-dial admission waiters queued while stackBudget is under pressure. waitCount mirrors waitList.Len()
	// so give() takes a lock-free fast path when nobody is waiting. Lock order: waitMu is a leaf lock (never
	// acquires spareMu, req.mu, or stack.mu while held). newTimer overrides time.NewTimer in tests so wait
	// timeouts and stop-on-cancel/wakeup are driven deterministically with zero wall-clock sleeps.
	newTimer      func(time.Duration) (<-chan time.Time, func() bool)
	waitCount     atomic.Int32
	waitMu        sync.Mutex
	waitList      list.List
	waitersActive int
	waitersPeak   int
}

// budgetWaiter is one pre-dial relay call waiting for space within limit().
type budgetWaiter struct {
	need  int64
	limit func() int64
	ch    chan struct{}
	elem  *list.Element
}

const (
	// stackBudgetReserveMinMax is the threshold at which the full 1/64 reserve floor applies
	// (production default -max-body-bytes, 4 MiB). Smaller budgets (such as minimum 1 MiB configs
	// or tight unit-test budgets) use a smaller 1/512 fraction so callers with modest headroom fit.
	stackBudgetReserveMinMax       = int64(4 << 20)
	stackBudgetReserveCap          = int64(4 << 20)
	stackBudgetReserveDivisor      = 64
	stackBudgetReserveSmallDivisor = 512

	// stackMirroredH2StreamHeadroom is the dataBuffer headroom reserved per active mirrored
	// HTTP/2 stream when admitting new pre-dial relay calls, keeping already-dialed streams
	// from hitting mid-answer RST_STREAM(CANCEL) under burst traffic.
	stackMirroredH2StreamHeadroom = int64(64 << 10)
	// stackMirroredH2HeadroomCap caps the shared mirrored HTTP/2 burst headroom pool at 16 MiB
	// (1,024 x 16 KiB DATA chunks).
	stackMirroredH2HeadroomCap = int64(16 << 20)
	// stackMirroredH2HeadroomDivisor caps the shared headroom pool at 1/8 of -stack-max-bytes
	// so smaller budgets still keep 7/8 available for pre-dial call admission.
	stackMirroredH2HeadroomDivisor = 8

	// stackDialQueueWait bounds how long a new relay call waits pre-dial for stackBudget space
	// before failing closed with 503 egress_limit (zero vendor contact).
	stackDialQueueWait = 2 * time.Second
	// stackDialQueueMax caps concurrent goroutines parked in the pre-dial wait queue so a
	// request flood cannot pile up unbounded waiters.
	stackDialQueueMax = 128
)

// streamDataHeadroom returns the bytes held back from pre-dial relay call admission for active
// mirrored HTTP/2 streams' dynamic dataBuffer bursts. Returns 0 when activeMirroredH2 <= 0 so
// direct calls and idle stacks pay no headroom cost.
func streamDataHeadroom(maxBytes, activeMirroredH2 int64) int64 {
	if maxBytes <= 0 || activeMirroredH2 <= 0 {
		return 0
	}
	capBytes := min(maxBytes/stackMirroredH2HeadroomDivisor, stackMirroredH2HeadroomCap)
	if capBytes <= 0 {
		return 0
	}
	if activeMirroredH2 >= capBytes/stackMirroredH2StreamHeadroom+1 {
		return capBytes
	}
	return min(activeMirroredH2*stackMirroredH2StreamHeadroom, capBytes)
}

// stackBudgetReserve returns the headroom held back from normal take() calls inside maxBytes so
// forced terminal records (`end`, `done`, `refused`, omitted `forwarded`) stay strictly within
// -stack-max-bytes even when take() has saturated the rest of the budget.
func stackBudgetReserve(maxBytes int64) int64 {
	if maxBytes <= 0 {
		return 0
	}
	if maxBytes < stackBudgetReserveMinMax {
		return maxBytes / stackBudgetReserveSmallDivisor
	}
	return min(maxBytes/stackBudgetReserveDivisor, stackBudgetReserveCap)
}

// takeLimit is the maximum bytes normal take() and takeSpare() calls may occupy, leaving
// stackBudgetReserve(max) for forced terminal records.
func (b *stackBudget) takeLimit() int64 {
	maxBytes := b.max.Load()
	return maxBytes - stackBudgetReserve(maxBytes)
}

// take holds n more bytes if they fit within takeLimit(), taking back debug copies when only their
// bytes are in the way; false leaves the budget as it was (and every copy held).
func (b *stackBudget) take(n int64) bool {
	return b.takeWithin(n, b.takeLimit)
}

func (b *stackBudget) takeWithin(n int64, limit func() int64) bool {
	if b.tryTakeWithin(n, limit) {
		return true
	}
	if n < 0 {
		return false
	}
	b.spareMu.Lock()
	defer b.spareMu.Unlock()
	if b.used.Load()-b.spareBytes > limit()-n {
		return false
	}
	for {
		if b.tryTakeWithin(n, limit) {
			return true
		}
		oldest := b.spares.Front()
		if oldest == nil {
			return false
		}
		b.dropSpareLocked(oldest.Value.(*stackSpare))
	}
}

// tryTake holds n more bytes if they fit within takeLimit() as the budget stands.
func (b *stackBudget) tryTake(n int64) bool {
	return b.tryTakeWithin(n, b.takeLimit)
}

func (b *stackBudget) tryTakeWithin(n int64, limit func() int64) bool {
	if n < 0 {
		return false
	}
	if n == 0 {
		return true
	}
	for {
		used := b.used.Load()
		if used > limit()-n {
			return false
		}
		next := used + n
		if b.used.CompareAndSwap(used, next) {
			recordPeakInt64(&b.peak, next)
			return true
		}
	}
}

// stackSpare is one debug copy's feed line in the budget: held until the feed's reader claims it to write it, the
// feed drops it, or a take needs its bytes.
type stackSpare struct {
	line []byte
	size int64
	elem *list.Element // in the budget's spares while held; nil after
}

// takeSpare holds a debug copy's line of size bytes if it fits without taking anything back; nil when it does not.
// Only then is the line made: fill appends it to a buffer of exactly size bytes' capacity, so a copy that does not
// fit costs no allocation. fill runs under spareMu, so a take that needs the bytes back waits for the line instead of
// failing while they are held but not yet a spare.
func (b *stackBudget) takeSpare(size int64, fill func([]byte) []byte) *stackSpare {
	b.spareMu.Lock()
	defer b.spareMu.Unlock()
	if !b.tryTake(size) {
		return nil
	}
	line := fill(make([]byte, 0, size))
	spare := &stackSpare{line: line, size: size}
	spare.elem = b.spares.PushBack(spare)
	b.spareBytes += size
	b.spareBytesAtomic.Add(size)
	return spare
}

// claimSpare hands a held copy's line to the feed's reader, whose bytes it then gives back once written; nil when
// the budget took the copy back.
func (b *stackBudget) claimSpare(spare *stackSpare) ([]byte, int64) {
	b.spareMu.Lock()
	defer b.spareMu.Unlock()
	if spare.elem == nil {
		return nil, 0
	}
	line, size := spare.line, spare.size
	b.spares.Remove(spare.elem)
	b.spareBytes -= size
	b.spareBytesAtomic.Add(-size)
	spare.elem, spare.line = nil, nil
	return line, size
}

// releaseSpare gives back a copy nobody will write (a dropped feed); nothing when it is no longer held.
func (b *stackBudget) releaseSpare(spare *stackSpare) {
	b.spareMu.Lock()
	defer b.spareMu.Unlock()
	if spare.elem != nil {
		b.dropSpareLocked(spare)
	}
}

func (b *stackBudget) dropSpareLocked(spare *stackSpare) {
	b.spares.Remove(spare.elem)
	b.spareBytes -= spare.size
	b.spareBytesAtomic.Add(-spare.size)
	spare.elem, spare.line = nil, nil
	b.give(spare.size)
}

// force holds n bytes from the full budget (including the reserve held back from take(), and
// taking back debug copies if needed), for the small terminal records that must reach the entry
// (`end`, `done`, a refusal without its path, an omitted `forwarded`). Returns false if even the
// full budget cannot hold n, keeping used strictly within -stack-max-bytes.
func (b *stackBudget) force(n int64) bool {
	return b.takeWithin(n, b.max.Load)
}

func (b *stackBudget) give(n int64) {
	if n <= 0 {
		return
	}
	b.used.Add(-n)
	b.notify()
}

// notify wakes queued pre-dial waiters in FIFO order whose needs can now fit inside their
// admission limit, budgeting each wake against claimed bytes so a single release does not
// stampede every queued waiter.
func (b *stackBudget) notify() {
	if b.waitCount.Load() == 0 {
		return
	}
	b.waitMu.Lock()
	defer b.waitMu.Unlock()
	if b.waitList.Len() == 0 {
		b.waitCount.Store(0)
		return
	}
	effectiveUsed := max(int64(0), b.used.Load()-b.spareBytesAtomic.Load())
	var claimed int64
	for e := b.waitList.Front(); e != nil; {
		next := e.Next()
		w := e.Value.(*budgetWaiter)
		if effectiveUsed+claimed <= w.limit()-w.need {
			b.waitList.Remove(e)
			w.elem = nil
			claimed += w.need
			select {
			case w.ch <- struct{}{}:
			default:
			}
		}
		e = next
	}
	b.waitCount.Store(int32(b.waitList.Len()))
}

func (b *stackBudget) makeTimer(d time.Duration) (<-chan time.Time, func() bool) {
	if b.newTimer != nil {
		return b.newTimer(d)
	}
	t := time.NewTimer(d)
	return t.C, t.Stop
}

// takeWithWait takes n bytes within limit, queuing event-driven on give()/notify() up to maxWait
// when the budget is temporarily saturated. It fails closed immediately when maxWait <= 0,
// maxWaiters <= 0, ctx is already done, n exceeds takeLimit(), or maxWaiters callers are already
// queued.
func (b *stackBudget) takeWithWait(ctx context.Context, n int64, limit func() int64, maxWait time.Duration, maxWaiters int) bool {
	if limit == nil {
		limit = b.takeLimit
	}
	if b.takeWithin(n, limit) {
		return true
	}
	if n < 0 || maxWait <= 0 || maxWaiters <= 0 {
		return false
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil || n > b.takeLimit() {
		return false
	}
	w := &budgetWaiter{
		need:  n,
		limit: limit,
		ch:    make(chan struct{}, 1),
	}
	b.waitMu.Lock()
	if b.waitersActive >= maxWaiters {
		b.waitMu.Unlock()
		return false
	}
	b.waitersActive++
	if b.waitersActive > b.waitersPeak {
		b.waitersPeak = b.waitersActive
	}
	w.elem = b.waitList.PushBack(w)
	b.waitCount.Store(int32(b.waitList.Len()))
	b.waitMu.Unlock()

	timerC, stopTimer := b.makeTimer(maxWait)
	defer func() {
		b.waitMu.Lock()
		b.waitersActive--
		if w.elem != nil {
			b.waitList.Remove(w.elem)
			w.elem = nil
			b.waitCount.Store(int32(b.waitList.Len()))
		}
		hasMore := b.waitList.Len() > 0
		b.waitMu.Unlock()
		if hasMore {
			b.notify()
		}
		stopTimer()
	}()

	for {
		if ctx.Err() != nil {
			return false
		}
		if b.takeWithin(n, limit) {
			return true
		}
		select {
		case <-w.ch:
			if ctx.Err() != nil {
				return false
			}
			if b.takeWithin(n, limit) {
				return true
			}
			b.waitMu.Lock()
			if w.elem == nil {
				w.elem = b.waitList.PushFront(w)
				b.waitCount.Store(int32(b.waitList.Len()))
			}
			b.waitMu.Unlock()
		case <-timerC:
			return false
		case <-ctx.Done():
			return false
		}
	}
}

func (b *stackBudget) waitersSnapshot() (active, peak int64) {
	b.waitMu.Lock()
	active, peak = int64(b.waitersActive), int64(b.waitersPeak)
	b.waitMu.Unlock()
	return active, peak
}

// stackHold is one holder's share of the budget, so it can grow, shrink to what it still holds, and give
// everything back once. It belongs to one goroutine.
type stackHold struct {
	budget *stackBudget
	bytes  int64
}

func (h *stackHold) grow(n int64) bool {
	if n <= 0 {
		return true
	}
	if !h.budget.take(n) {
		return false
	}
	h.bytes += n
	return true
}

func (h *stackHold) growWithin(n int64, limit func() int64) bool {
	if n <= 0 {
		return true
	}
	if !h.budget.takeWithin(n, limit) {
		return false
	}
	h.bytes += n
	return true
}

func (h *stackHold) growWithWait(ctx context.Context, n int64, limit func() int64, maxWait time.Duration, maxWaiters int) bool {
	if n <= 0 {
		return true
	}
	if !h.budget.takeWithWait(ctx, n, limit, maxWait, maxWaiters) {
		return false
	}
	h.bytes += n
	return true
}

func (h *stackHold) shrink(n int64) {
	n = min(n, h.bytes)
	h.budget.give(n)
	h.bytes -= n
}

func (h *stackHold) free() { h.shrink(h.bytes) }

var errStackBudget = errors.New("egress stack budget exceeded")

// readHeldBody reads a relay call's body under both the stack budget and the
// global in-flight body budget: a declared length is taken whole before the
// read, a chunked body as its buffer grows (doubling, or exactly what is needed
// when doubling does not fit). The buffer's capacity is what both holds cover;
// a chunked body's read buffer (forwardBufferBytes, borrowed from forwardBufferPool)
// is inside the call's own relayCallBytes share and returned before forward runs.
// The errors are readRequestBody's, plus errStackBudget, errBodyBudgetExceeded and errLargeBodyCapExceeded.
func readHeldBody(r *http.Request, max int64, hold *stackHold, global *bodyHold) ([]byte, int64, error) {
	if r.Body == nil || r.ContentLength == 0 {
		return nil, 0, nil
	}
	if r.ContentLength > max {
		return nil, 0, errBodyTooLargeRequest
	}
	if r.ContentLength > 0 {
		if r.ContentLength > largeBodyThresholdBytes && !global.acquireLargeSlot() {
			return nil, 0, errLargeBodyCapExceeded
		}
		if !global.grow(r.ContentLength) {
			global.free()
			return nil, 0, errBodyBudgetExceeded
		}
		if !hold.grow(r.ContentLength) {
			global.free()
			return nil, 0, errStackBudget
		}
		body := make([]byte, r.ContentLength)
		n, err := io.ReadFull(r.Body, body)
		return body[:n], int64(n), err
	}
	var body []byte
	chunk, pooled := acquireForwardBuffer(false)
	defer releaseForwardBuffer(pooled)
	for {
		n, err := r.Body.Read(chunk)
		if int64(len(body)+n) > max {
			return body, int64(len(body) + n), errBodyTooLargeRequest
		}
		if n > 0 {
			if int64(len(body)+n) > largeBodyThresholdBytes && !global.acquireLargeSlot() {
				return body, int64(len(body)), errLargeBodyCapExceeded
			}
			var budgetErr error
			if body, budgetErr = growHeldBoth(body, n, max, hold, global); budgetErr != nil {
				return body, int64(len(body)), budgetErr
			}
			body = append(body, chunk[:n]...)
		}
		if errors.Is(err, io.EOF) {
			return body, int64(len(body)), nil
		}
		if err != nil {
			return body, int64(len(body)), err
		}
	}
}

// growHeldBoth is growBudgeted for a stack relay body, taking the added capacity from both the egress-wide body
// budget (global) and the stack budget (hold): errBodyBudgetExceeded or errStackBudget names the one that refused.
//
// The same bound as growBudgeted's (ruled 2026-12-15): while make and copy run the old backing array is live and not
// charged, at most 16 MiB per chunked read with doubling under the 32 MiB cap; it becomes unreachable once copy
// returns and the GC reclaims it under SetMemoryLimit. Charging old+new was rejected because it would refuse bodies
// that fit. TestChunkedGrowthUnchargedOldArrayBound pins the bound.
func growHeldBoth(held []byte, n int, limit int64, hold *stackHold, global *bodyHold) ([]byte, error) {
	need := int64(len(held) + n)
	if need <= int64(cap(held)) {
		return held, nil
	}
	oldCap := int64(cap(held))
	capLimit := max(limit, need)
	if global != nil && global.largeGate != nil && need <= largeBodyThresholdBytes && capLimit > largeBodyThresholdBytes {
		capLimit = largeBodyThresholdBytes
	}
	size := min(max(2*oldCap, need), capLimit)
	delta := size - oldCap
	tryGrow := func(d int64) error {
		if !global.grow(d) {
			return errBodyBudgetExceeded
		}
		if !hold.grow(d) {
			global.shrink(d)
			return errStackBudget
		}
		return nil
	}
	if err := tryGrow(delta); err != nil {
		size = need
		delta = size - oldCap
		if err2 := tryGrow(delta); err2 != nil {
			return held, err2
		}
	}
	grown := make([]byte, len(held), size)
	copy(grown, held)
	return grown, nil
}

// growHeld makes room for n more bytes in held, taking the added capacity from hold first: double the
// capacity (at most limit), or only what is needed when the doubled size does not fit the budget. The old
// array is garbage once copied.
func growHeld(held []byte, n int, limit int64, hold *stackHold) ([]byte, bool) {
	need := int64(len(held) + n)
	if need <= int64(cap(held)) {
		return held, true
	}
	size := min(max(2*int64(cap(held)), need), max(limit, need))
	if !hold.grow(size - int64(cap(held))) {
		size = need
		if !hold.grow(size - int64(cap(held))) {
			return held, false
		}
	}
	grown := make([]byte, len(held), size)
	copy(grown, held)
	return grown, true
}

// headerBytes is the size of a header block's names and values, the bytes a copy of it holds.
func headerBytes(h http.Header) int64 {
	var n int64
	for name, values := range h {
		for _, value := range values {
			n += int64(len(name) + len(value))
		}
	}
	return n
}

// headerValueCount is the number of individual header values in h.
func headerValueCount(h http.Header) int64 {
	var n int64
	for _, values := range h {
		n += int64(len(values))
	}
	return n
}

// relayMaxHeaderBytes is the relay listener's MaxHeaderBytes: the request line and header block of the largest
// call a vendor accepts. The three vendor hosts are behind Cloudflare (each answers with `server: cloudflare` and
// a `cf-ray`, checked 2026-10-29), whose limits are 16 KB for a URL and 128 KB for all request headers
// (developers.cloudflare.com/fundamentals/reference/connection-limits, "Request limits"), taken here as KiB; a
// larger call cannot reach a vendor. The unix socket keeps net/http's default (1 MiB): only the entry, Gray's
// own code, writes to it.
const relayMaxHeaderBytes = (16 + 128) << 10

// relayConnHeaderEntryBytes is net/textproto/reader.go's mapEntryOverhead per header value.
const relayConnHeaderEntryBytes = 200

// relayConnFixedBytes is the fixed per-connection / per-stream memory floor held by net/http and an
// active handler goroutine in Go 1.27.2 once request headers are parsed: 4 KiB bufio reader, 4 KiB
// bufio writer, http.conn/response/stream structs, and the handler goroutine stack (measured
// server-only in Go 1.27.2 at 22.3 KiB/req for HTTP/1.1 and 8.5 KiB/req for HTTP/2).
const relayConnFixedBytes = 24 << 10

// relayConnBytes is the most net/http holds for one relay-listener connection (Go 1.27.2): the request line and
// header block up to relayMaxHeaderBytes and the 4,096 bytes of slop its read limit allows
// (net/http/server.go initialReadLimitSize), the header map's entries at textproto's 200 bytes each
// (net/textproto/reader.go mapEntryOverhead) for at most DefaultMaxHeaderValueCount (500) values, and the
// connection's 4 KiB read and write buffers (server.go newBufioReader at bufio's default size,
// newBufioWriterSize(…, 4<<10)).
const relayConnBytes = relayMaxHeaderBytes + 4096 + http.DefaultMaxHeaderValueCount*relayConnHeaderEntryBytes + 4096 + 4<<10

// requestHeadActualBytes is the parsed memory footprint of r's request line, parsed URL fields,
// header names and values, and textproto's 200-byte per-entry map overhead. A nil request fails
// closed to relayConnBytes.
func requestHeadActualBytes(r *http.Request) int64 {
	if r == nil {
		return relayConnBytes
	}
	n := int64(len(r.Method)) + int64(len(r.RequestURI)) + int64(len(r.Host)) + int64(len(r.Proto))
	if r.URL != nil {
		n += int64(len(r.URL.Scheme)) + int64(len(r.URL.Host)) + int64(len(r.URL.Path)) + int64(len(r.URL.RawPath)) + int64(len(r.URL.RawQuery))
	}
	n += headerBytes(r.Header) + headerValueCount(r.Header)*relayConnHeaderEntryBytes
	return n
}

// relayConnActiveBytes is the budget share held by an active relay connection once net/http has
// parsed r: the fixed per-connection floor plus the actual parsed request head, clamped to
// [relayConnFixedBytes, relayConnBytes]. A nil request fails closed to relayConnBytes.
func relayConnActiveBytes(r *http.Request) int64 {
	if r == nil {
		return relayConnBytes
	}
	return min(relayConnFixedBytes+requestHeadActualBytes(r), int64(relayConnBytes))
}

// relayDirectStreamWindow is a direct (non-mirrored) relay call's HTTP/2 receive window: 64 KiB
// (RFC 9113's default initial window). Lowering this from 1 MiB cuts per-call upfront reservation in
// stackBudget 16× while still sustaining >1.2 MB/s per stream at 50 ms RTT. The transport opens the
// window again only as egress reads (transportResponseBody.Read) and refuses DATA beyond it, so a
// relay that reads slowly leaves at most 64 KiB of vendor data per call in net/http's HTTP/2 transport.
const relayDirectStreamWindow = 64 << 10

// relayHTTP2Config is the direct relay transport's HTTP/2 settings. Each call takes its stream window from the
// budget, so the streams of one connection never buffer more than the budget together; the connection window
// is the budget, so it never binds first and one slow stream cannot stall the connection's others.
func relayHTTP2Config(cfg config) *http.HTTP2Config {
	return &http.HTTP2Config{MaxReceiveBufferPerStream: relayDirectStreamWindow, MaxReceiveBufferPerConnection: int(cfg.stackMaxBytes)}
}

// serverStreamBudget adapts a server's stackBudget to stdhttp2's StreamBudget interface.
// Resolving srv.stack at call time allows main.go and tests to attach srv.stack after newServer
// without initialization-order hazards; when srv.stack is nil (direct non-stack mode), calls are unbounded.
type serverStreamBudget struct {
	srv *server
}

func (b serverStreamBudget) Take(n int64) bool {
	if n <= 0 {
		return true
	}
	if b.srv == nil {
		return true
	}
	if b.srv.stack != nil && !b.srv.stack.budget.take(n) {
		return false
	}
	next := b.srv.h2StreamBudgetUsed.Add(n)
	recordPeakInt64(&b.srv.h2StreamBudgetPeak, next)
	return true
}

func (b serverStreamBudget) Give(n int64) {
	if n <= 0 || b.srv == nil {
		return
	}
	b.srv.h2StreamBudgetUsed.Add(-n)
	if b.srv.stack != nil {
		b.srv.stack.budget.give(n)
	}
}

// relayCallBytes is what a relay call holds in the transport and in forward besides its headers and body:
// forward's worst-case copy buffer (forwardBufferBytes, 32 KiB for non-streamed answers and chunked body reads;
// SSE answers use forwardSSEBufferBytes once response headers arrive) and, on an HTTP/2 vendor connection, its
// stream's receive window (window; 0 on HTTP/1.1, whose backlog sits in the kernel's socket buffer, README "Memory budget").
func relayCallBytes(window int64) int64 {
	return forwardBufferBytes + window
}

const (
	// memoryPressureLimitPercent is the fraction of -memory-limit at which the self-regulating
	// relay-stack memory pressure guard engages (78%: ~224.6 MiB on the 288 MiB 4 MiB profile,
	// leaving ~34 MiB headroom below the 259 MiB VmHWM ceiling for in-flight bursts; ~399.4 MiB
	// on the 512 MiB 32 MiB profile).
	memoryPressureLimitPercent = 78
	// memoryPressureSampleTTL bounds how often the live memory sampler reads /proc/self/statm
	// and runtime/metrics on the hot accept/request path.
	memoryPressureSampleTTL = 10 * time.Millisecond
	// memoryPressureLogCooldown caps transition logs to at most 1 engaged line and 1 cleared
	// line per second; suppressed edges are counted and flushed on the next allowed log or
	// trailing-edge catch-up once the cooldown window reopens.
	memoryPressureLogCooldown = time.Second
)

// memoryPressureLimitBytes returns the byte threshold (78% of memoryLimit) where the
// self-regulating memory pressure guard engages, or 0 when memoryLimit <= 0 (disabled).
func memoryPressureLimitBytes(memoryLimit int64) int64 {
	if memoryLimit <= 0 {
		return 0
	}
	return (memoryLimit/100)*memoryPressureLimitPercent + (memoryLimit%100)*memoryPressureLimitPercent/100
}

// readGoRuntimeFootprintBytes returns Go's live (non-released) mapped memory in bytes via
// runtime/metrics without a stop-the-world pause: /memory/classes/total:bytes minus
// /memory/classes/heap/released:bytes (matching GOMEMLIMIT's live footprint so pages returned
// to the OS via MADV_DONTNEED do not permanently latch pressure).
func readGoRuntimeFootprintBytes() uint64 {
	samples := [2]metrics.Sample{
		{Name: "/memory/classes/total:bytes"},
		{Name: "/memory/classes/heap/released:bytes"},
	}
	metrics.Read(samples[:])
	var total, released uint64
	if samples[0].Value.Kind() == metrics.KindUint64 {
		total = samples[0].Value.Uint64()
	}
	if samples[1].Value.Kind() == metrics.KindUint64 {
		released = samples[1].Value.Uint64()
	}
	if total <= released {
		return 0
	}
	return total - released
}

// sampleProcessMemoryBytes returns the current live process footprint in bytes as the maximum
// of kernel RSS (/proc/self/statm, 0 where unavailable) and Go runtime live memory.
func sampleProcessMemoryBytes() int64 {
	mem := max(readProcStatmRSS(), readGoRuntimeFootprintBytes())
	if mem > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(mem)
}

// memoryPressureGuard tracks live process memory against a fraction of -memory-limit with a
// lock-free TTL cache so the hot relay accept and request paths avoid lock contention and
// repeated /proc/self/statm reads. When limitBytes == 0, the guard is disabled.
type memoryPressureGuard struct {
	limitBytes     atomic.Int64                 // 0 disables the guard
	sampleTTL      atomic.Int64                 // nanoseconds; <=0 disables TTL caching (sample every call)
	sampleMemBytes atomic.Pointer[func() int64] // nil defaults to sampleProcessMemoryBytes
	logger         atomic.Pointer[log.Logger]   // nil disables transition logs
	now            func() time.Time
	epoch          time.Time
	hasSample      atomic.Bool
	lastSampleNS   atomic.Int64
	lastMemBytes   atomic.Int64
	sampling       atomic.Bool

	// Transition-log rate-cap state, strictly separate from stackBudget (never nested with any
	// budget lock, and never held across logger.Print I/O).
	logMu            sync.Mutex
	curPressured     bool
	loggedPressured  bool
	hasLoggedEngaged bool
	lastEngagedLogNS int64
	hasLoggedCleared bool
	lastClearedLogNS int64
	suppressedCount  uint64
}

func (g *memoryPressureGuard) init(memoryLimit int64, now func() time.Time) {
	g.limitBytes.Store(memoryPressureLimitBytes(memoryLimit))
	g.sampleTTL.Store(int64(memoryPressureSampleTTL))
	g.now = now
	if now != nil {
		g.epoch = now()
	} else {
		g.epoch = time.Now()
	}
}

func (g *memoryPressureGuard) setLogger(logger *log.Logger) {
	g.logger.Store(logger)
}

func (g *memoryPressureGuard) setSampler(fn func() int64) {
	if fn == nil {
		g.sampleMemBytes.Store(nil)
		return
	}
	g.sampleMemBytes.Store(&fn)
}

func (g *memoryPressureGuard) sample() int64 {
	if fn := g.sampleMemBytes.Load(); fn != nil && *fn != nil {
		return (*fn)()
	}
	return sampleProcessMemoryBytes()
}

func (g *memoryPressureGuard) nowNS() int64 {
	if g.now != nil {
		return int64(g.now().Sub(g.epoch))
	}
	return int64(time.Since(g.epoch))
}

func (g *memoryPressureGuard) recordState(mem, limit, nowNS int64) bool {
	isPressured := mem >= limit

	var shouldLog bool
	var suppressed uint64

	g.logMu.Lock()
	transitioned := isPressured != g.curPressured
	g.curPressured = isPressured

	if transitioned || isPressured != g.loggedPressured {
		cooldown := int64(memoryPressureLogCooldown)
		var canLog bool
		if isPressured {
			canLog = !g.hasLoggedEngaged || nowNS < g.lastEngagedLogNS || nowNS-g.lastEngagedLogNS >= cooldown
		} else {
			canLog = !g.hasLoggedCleared || nowNS < g.lastClearedLogNS || nowNS-g.lastClearedLogNS >= cooldown
		}
		if canLog {
			shouldLog = true
			suppressed = g.suppressedCount
			g.suppressedCount = 0
			g.loggedPressured = isPressured
			if isPressured {
				g.hasLoggedEngaged = true
				g.lastEngagedLogNS = nowNS
			} else {
				g.hasLoggedCleared = true
				g.lastClearedLogNS = nowNS
			}
		} else if transitioned {
			g.suppressedCount++
		}
	}
	g.logMu.Unlock()

	if shouldLog {
		logMemoryPressureTransition(g.logger.Load(), g.now, isPressured, mem, limit, suppressed)
	}
	return isPressured
}

func (g *memoryPressureGuard) pressured() bool {
	if g == nil {
		return false
	}
	limit := g.limitBytes.Load()
	if limit <= 0 {
		return false
	}
	ttl := g.sampleTTL.Load()
	if ttl <= 0 {
		mem := g.sample()
		g.lastMemBytes.Store(mem)
		g.hasSample.Store(true)
		return g.recordState(mem, limit, g.nowNS())
	}
	nowNS := g.nowNS()
	if g.hasSample.Load() {
		last := g.lastSampleNS.Load()
		if nowNS >= last && nowNS-last < ttl {
			return g.lastMemBytes.Load() >= limit
		}
		if !g.sampling.CompareAndSwap(false, true) {
			return g.lastMemBytes.Load() >= limit
		}
		defer g.sampling.Store(false)
		mem := g.sample()
		g.lastMemBytes.Store(mem)
		g.lastSampleNS.Store(nowNS)
		return g.recordState(mem, limit, nowNS)
	}
	if !g.sampling.CompareAndSwap(false, true) {
		return g.recordState(g.sample(), limit, nowNS)
	}
	defer g.sampling.Store(false)
	mem := g.sample()
	g.lastMemBytes.Store(mem)
	g.lastSampleNS.Store(nowNS)
	g.hasSample.Store(true)
	return g.recordState(mem, limit, nowNS)
}

// connBudgetState is the lifecycle state of one HTTP/1.1 connection's dynamic budget reservation.
type connBudgetState uint8

const (
	connBudgetFull         connBudgetState = iota // idle or reading next request head; holds maxBytes
	connBudgetActive                              // inside active request handler; shrunk to active target
	connBudgetClosePending                        // response flushing, then must close; cannot reuse conn
	connBudgetHijacked                            // hijacked (vendor tunnel outer conn); shrunk to hijacked target
	connBudgetClosed                              // released all bytes; absorbing terminal state
)

// connBudget manages one HTTP/1.1 connection's share of stackBudget: it starts holding maxBytes
// (relayConnBytes) so net/http can bound an untrusted request head, shrinks to
// relayConnActiveBytes(r) while the parsed request runs, and grows back to maxBytes before the
// connection can accept another keep-alive request. Growth refusal fails closed by marking the
// connection close-pending so the in-flight response finishes flushing and StateIdle closes the
// socket before any further request bytes are read.
type connBudget struct {
	budget   *stackBudget
	pressure *memoryPressureGuard
	maxBytes int64

	mu     sync.Mutex
	state  connBudgetState
	shrunk int64 // bytes already returned to budget; held == maxBytes - shrunk
}

// beginRequest transitions Full -> Active and returns the excess reservation above
// relayConnActiveBytes(r) to stackBudget, unless the memory pressure guard is engaged (in which
// case it keeps full maxBytes reserved to stop widening dynamic concurrency). Returns false if
// the connection is already closing, closed, hijacked, or active (for example a pipelined request
// already buffered in bufio.Reader after fail-closed teardown).
func (cb *connBudget) beginRequest(r *http.Request) bool {
	if cb == nil || cb.budget == nil {
		return true
	}
	target := cb.maxBytes
	if cb.pressure == nil || !cb.pressure.pressured() {
		target = min(relayConnActiveBytes(r), cb.maxBytes)
	}
	cb.mu.Lock()
	if cb.state != connBudgetFull {
		cb.mu.Unlock()
		return false
	}
	give := cb.maxBytes - target
	cb.shrunk = give
	cb.state = connBudgetActive
	cb.mu.Unlock()
	if give > 0 {
		cb.budget.give(give)
	}
	return true
}

// endRequest finishes an active request. When closing is true (Connection: close or aborted
// handler), it marks the connection close-pending without attempting to regrow the reservation.
// Otherwise it attempts to grow back to maxBytes so the connection can safely read another
// keep-alive request head; if stackBudget refuses, it fails closed into connBudgetClosePending
// (keeping the active reservation while net/http flushes the current response). Returns true iff
// the connection is back in connBudgetFull and reusable.
func (cb *connBudget) endRequest(closing bool) bool {
	if cb == nil || cb.budget == nil {
		return !closing
	}
	cb.mu.Lock()
	if cb.state != connBudgetActive {
		cb.mu.Unlock()
		return false
	}
	if closing {
		cb.state = connBudgetClosePending
		cb.mu.Unlock()
		return false
	}
	need := cb.shrunk
	if need == 0 {
		cb.state = connBudgetFull
		cb.mu.Unlock()
		return true
	}
	cb.mu.Unlock()

	taken := cb.budget.take(need)

	cb.mu.Lock()
	if cb.state != connBudgetActive {
		// Raced with close(); return any bytes just taken so nothing leaks.
		cb.mu.Unlock()
		if taken {
			cb.budget.give(need)
		}
		return false
	}
	if !taken {
		cb.state = connBudgetClosePending
		cb.mu.Unlock()
		return false
	}
	cb.shrunk = 0
	cb.state = connBudgetFull
	cb.mu.Unlock()
	return true
}

// markHijacked transitions Full -> Hijacked and shrinks the reservation to target (clamped to
// [0, maxBytes]). Used by vendor tunnel CONNECT once Hijack succeeds and net/http will never parse
// another HTTP/1.1 request on the outer socket.
func (cb *connBudget) markHijacked(target int64) {
	if cb == nil || cb.budget == nil {
		return
	}
	target = max(int64(0), min(target, cb.maxBytes))
	cb.mu.Lock()
	if cb.state != connBudgetFull {
		cb.mu.Unlock()
		return
	}
	give := cb.maxBytes - target
	cb.shrunk = give
	cb.state = connBudgetHijacked
	cb.mu.Unlock()
	if give > 0 {
		cb.budget.give(give)
	}
}

// close transitions to connBudgetClosed and returns whatever bytes are still held, exactly once.
func (cb *connBudget) close() bool {
	if cb == nil || cb.budget == nil {
		return false
	}
	cb.mu.Lock()
	if cb.state == connBudgetClosed {
		cb.mu.Unlock()
		return false
	}
	rem := cb.maxBytes - cb.shrunk
	cb.shrunk = cb.maxBytes
	cb.state = connBudgetClosed
	cb.mu.Unlock()
	if rem > 0 {
		cb.budget.give(rem)
	}
	return true
}

func (cb *connBudget) mustClose() bool {
	if cb == nil || cb.budget == nil {
		return false
	}
	cb.mu.Lock()
	defer cb.mu.Unlock()
	return cb.state == connBudgetClosePending
}

func (cb *connBudget) held() int64 {
	if cb == nil || cb.budget == nil {
		return 0
	}
	cb.mu.Lock()
	defer cb.mu.Unlock()
	return cb.maxBytes - cb.shrunk
}

// withActiveConnBudget runs one HTTP/1.1 handler under cb's shrunk active reservation and grows it
// back (or marks close-pending fail-closed) when run exits. If cb is no longer in connBudgetFull
// (for example a pipelined request after fail-closed teardown), it aborts the handler without
// running run.
func withActiveConnBudget(cb *connBudget, r *http.Request, run func()) {
	if cb == nil {
		run()
		return
	}
	if !cb.beginRequest(r) {
		panic(http.ErrAbortHandler)
	}
	completed := false
	defer func() {
		cb.endRequest(r.Close || !completed)
	}()
	run()
	completed = true
}

type heldConnKey struct{}

func heldConnOf(ctx context.Context) *heldConn {
	if ctx == nil {
		return nil
	}
	hc, _ := ctx.Value(heldConnKey{}).(*heldConn)
	return hc
}

// configureRelayServer attaches heldConn to each request context via ConnContext and enforces
// fail-closed teardown on StateIdle when a connection's dynamic budget could not grow back to
// relayConnBytes after a response finished flushing.
func (st *stack) configureRelayServer(s *http.Server) {
	prevContext := s.ConnContext
	s.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		if prevContext != nil {
			ctx = prevContext(ctx, c)
		}
		if hc, ok := c.(*heldConn); ok {
			return context.WithValue(ctx, heldConnKey{}, hc)
		}
		return ctx
	}
	prevState := s.ConnState
	s.ConnState = func(c net.Conn, state http.ConnState) {
		if state == http.StateIdle {
			if hc, ok := c.(*heldConn); ok && hc.connBudget().mustClose() {
				_ = hc.Close()
			}
		}
		if prevState != nil {
			prevState(c, state)
		}
	}
}

// holdConnections takes relayConnBytes from the budget for each accepted relay connection until it closes. A
// connection the budget cannot hold is closed at once: to the relay it is a connection that failed before egress
// answered, which it may retry (S21a).
func (st *stack) holdConnections(l net.Listener) net.Listener {
	return &heldListener{Listener: l, stack: st}
}

type heldListener struct {
	net.Listener
	stack *stack
}

func (l *heldListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		pressured := l.stack.memoryPressured()
		if !pressured && l.stack.budget.take(relayConnBytes) {
			l.stack.relayConns.Add(1)
			return &heldConn{
				Conn:  conn,
				stack: l.stack,
				cb:    connBudget{budget: &l.stack.budget, pressure: &l.stack.pressure, maxBytes: relayConnBytes},
			}, nil
		}
		if pressured {
			l.stack.memPressureRefusals.Add(1)
		}
		l.stack.connLimitRefusals.Add(1)
		_ = conn.Close()
	}
}

// heldConn gives its bytes back when net/http closes it (net/http has put the connection's buffers back by
// then), before the close itself, so a peer that sees the connection end finds the bytes back. It keeps
// CloseWrite, which net/http uses to end a refused request without resetting the connection.
type heldConn struct {
	net.Conn
	stack *stack
	cb    connBudget
	once  sync.Once
}

func (c *heldConn) connBudget() *connBudget {
	if c == nil || c.cb.budget == nil {
		return nil
	}
	return &c.cb
}

func (c *heldConn) Close() error {
	c.once.Do(func() {
		if c.cb.budget != nil {
			c.cb.close()
		} else {
			c.stack.budget.give(relayConnBytes)
		}
		c.stack.relayConns.Add(-1)
		if closed := c.stack.relayConnClosed; closed != nil {
			closed()
		}
	})
	return c.Conn.Close()
}

func (c *heldConn) CloseWrite() error {
	if half, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return half.CloseWrite()
	}
	return nil
}
