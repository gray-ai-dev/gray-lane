package main

import (
	"encoding/json"
	"fmt"
	"log"
	"math"
	"net/http"
	"os"
	"runtime"
	"runtime/metrics"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

const (
	// egressHealthPath is the read-only process and budget health endpoint served on the unix socket in
	// entry mode and in relay stack mode (refused with egress_route_refused on the relay TCP listener).
	// Entry mode serves it since 2026-12-15: the entry's GET /readyz asks it whether egress is up and
	// whether its large-body slots are full (workers/gateway/src/lane/egress-watch.ts). The socket is the
	// lane's alone (0600, compose D63), and the document holds counters only, so this adds no data and no
	// reachable surface; its stack fields stay 0 without -relay-listen.
	egressHealthPath = "/v1/egress/health"

	// controlPollSlowMS is the duration threshold above which even a 2xx internal control poll is logged.
	controlPollSlowMS = 500

	egressRequestEvent               = "egress_request"
	egressTunnelPanicEvent           = "egress_tunnel_panic"
	egressMemoryPressureEngagedEvent = "egress_memory_pressure_engaged"
	egressMemoryPressureClearedEvent = "egress_memory_pressure_cleared"
)

// logTimestamp formats now as a sortable UTC RFC3339 millisecond string.
func logTimestamp(now time.Time) string {
	return now.UTC().Format("2006-01-02T15:04:05.000Z")
}

// requestLogLevel classifies a handled request into info, warn, or error.
func requestLogLevel(status int, errCode string) string {
	if status >= http.StatusInternalServerError || errCode == errInternal {
		return "error"
	}
	if status >= http.StatusBadRequest || errCode != "" {
		return "warn"
	}
	return "info"
}

// isQuietControlPoll reports whether a request is a routine internal control poll whose fast 2xx
// completions are suppressed from stderr to avoid 1 Hz poll noise.
func isQuietControlPoll(method, path string) bool {
	if method != http.MethodGet {
		return false
	}
	switch path {
	case stackHealthPath, stackCoolingPath, egressHealthPath:
		return true
	default:
		return false
	}
}

// shouldSuppressRequestLog returns true only for fast (<= 500 ms) error-free 2xx internal control polls.
func shouldSuppressRequestLog(method, path string, entry requestLog) bool {
	return isQuietControlPoll(method, path) &&
		entry.Status >= 200 && entry.Status < 300 &&
		entry.Error == "" &&
		entry.DurationMS <= controlPollSlowMS
}

// tunnelPanicLog is one structured error line emitted when a tunnel goroutine or tap panics.
// It carries only the Go type name of the recovered value (never the panic string/value itself,
// which could contain request bytes or credentials).
type tunnelPanicLog struct {
	TS        string `json:"ts"`
	Level     string `json:"level"`
	Event     string `json:"event"`
	Kind      string `json:"kind"`
	PanicType string `json:"panic_type"`
}

var defaultPanicLogger = log.New(os.Stderr, "", 0)

func logTunnelPanic(logger *log.Logger, now func() time.Time, kind string, recovered any) {
	if logger == nil {
		logger = defaultPanicLogger
	}
	clock := now
	if clock == nil {
		clock = time.Now
	}
	payload, err := json.Marshal(tunnelPanicLog{
		TS:        logTimestamp(clock()),
		Level:     "error",
		Event:     egressTunnelPanicEvent,
		Kind:      kind,
		PanicType: fmt.Sprintf("%T", recovered),
	})
	if err != nil {
		return
	}
	logger.Print(string(payload))
}

// memoryPressureLog is one structured line emitted when the -memory-limit pressure guard
// transitions between unpressured and pressured states. It carries only numeric process
// memory readings, thresholds, and suppressed transition counts (never request, route,
// credential, or account data).
type memoryPressureLog struct {
	TS                    string `json:"ts"`
	Level                 string `json:"level"`
	Event                 string `json:"event"`
	SampledBytes          int64  `json:"sampled_bytes"`
	ThresholdBytes        int64  `json:"threshold_bytes"`
	SuppressedTransitions uint64 `json:"suppressed_transitions"`
}

func logMemoryPressureTransition(logger *log.Logger, now func() time.Time, engaged bool, sampledBytes, thresholdBytes int64, suppressed uint64) {
	if logger == nil {
		return
	}
	clock := now
	if clock == nil {
		clock = time.Now
	}
	level := "info"
	event := egressMemoryPressureClearedEvent
	if engaged {
		level = "warn"
		event = egressMemoryPressureEngagedEvent
	}
	payload, err := json.Marshal(memoryPressureLog{
		TS:                    logTimestamp(clock()),
		Level:                 level,
		Event:                 event,
		SampledBytes:          sampledBytes,
		ThresholdBytes:        thresholdBytes,
		SuppressedTransitions: suppressed,
	})
	if err != nil {
		return
	}
	logger.Print(string(payload))
}

func recordPeakInt64(peak *atomic.Int64, value int64) {
	for {
		cur := peak.Load()
		if value <= cur {
			return
		}
		if peak.CompareAndSwap(cur, value) {
			return
		}
	}
}

// parseProcStatmRSS parses Linux /proc/self/statm ("size resident shared text lib data dt")
// and returns resident memory in bytes, or 0 on malformed/overflowing input.
func parseProcStatmRSS(raw []byte, pageSize int) uint64 {
	if pageSize <= 0 {
		return 0
	}
	fields := strings.Fields(string(raw))
	if len(fields) < 2 {
		return 0
	}
	pages, err := strconv.ParseUint(fields[1], 10, 64)
	if err != nil {
		return 0
	}
	ps := uint64(pageSize)
	if pages > math.MaxUint64/ps {
		return 0
	}
	return pages * ps
}

func readProcStatmRSS() uint64 {
	raw, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		return 0
	}
	return parseProcStatmRSS(raw, os.Getpagesize())
}

// readHeapMetrics reads live Go heap counters via runtime/metrics without a stop-the-world pause.
func readHeapMetrics() (allocBytes, inuseBytes, releasedBytes uint64) {
	samples := [3]metrics.Sample{
		{Name: "/memory/classes/heap/objects:bytes"},
		{Name: "/memory/classes/heap/unused:bytes"},
		{Name: "/memory/classes/heap/released:bytes"},
	}
	metrics.Read(samples[:])
	if samples[0].Value.Kind() == metrics.KindUint64 {
		allocBytes = samples[0].Value.Uint64()
	}
	var unusedBytes uint64
	if samples[1].Value.Kind() == metrics.KindUint64 {
		unusedBytes = samples[1].Value.Uint64()
	}
	if samples[2].Value.Kind() == metrics.KindUint64 {
		releasedBytes = samples[2].Value.Uint64()
	}
	inuseBytes = allocBytes + unusedBytes
	return allocBytes, inuseBytes, releasedBytes
}

// egressHealthDocument is the closed non-sensitive response of GET /v1/egress/health.
// Every field is a process counter or watermark; no request, route, credential, or account identifier is included.
type egressHealthDocument struct {
	StartedMS               int64  `json:"started_ms"`
	RSSBytes                uint64 `json:"rss_bytes"`
	HeapAllocBytes          uint64 `json:"heap_alloc_bytes"`
	HeapInuseBytes          uint64 `json:"heap_inuse_bytes"`
	HeapReleasedBytes       uint64 `json:"heap_released_bytes"`
	Goroutines              int    `json:"goroutines"`
	BodyBudgetUsedBytes     int64  `json:"body_budget_used_bytes"`
	BodyBudgetMaxBytes      int64  `json:"body_budget_max_bytes"`
	BodyBudgetPeakBytes     int64  `json:"body_budget_peak_bytes"`
	LargeBodyInflight       int64  `json:"large_body_inflight"`
	LargeBodyMax            int64  `json:"large_body_max"`
	LargeBodyPeak           int64  `json:"large_body_peak"`
	StackBudgetUsedBytes    int64  `json:"stack_budget_used_bytes"`
	StackBudgetMaxBytes     int64  `json:"stack_budget_max_bytes"`
	StackBudgetPeakBytes    int64  `json:"stack_budget_peak_bytes"`
	StackWaitersActive      int64  `json:"stack_waiters_active"`
	StackWaitersPeak        int64  `json:"stack_waiters_peak"`
	RelayConnsActive        int64  `json:"relay_conns_active"`
	H2StreamBudgetUsedBytes int64  `json:"h2_stream_budget_used_bytes"`
	H2StreamBudgetPeakBytes int64  `json:"h2_stream_budget_peak_bytes"`
	H2ActiveStreams         int64  `json:"h2_active_streams"`
	EgressLimitRefusals     uint64 `json:"egress_limit_refusals_total"`
	// MemPressureRefusals is a strict subset of EgressLimitRefusals: both Accept-path pressure
	// refusals (heldListener.Accept -> connLimitRefusals) and HTTP/2 vendor tunnel stream pressure
	// refusals (vendorTunnelCall -> errEgressLimit) increment both egress_limit_refusals_total and
	// mem_pressure_refusals_total. Callers must not sum the two counters.
	MemPressureRefusals uint64 `json:"mem_pressure_refusals_total"`
	// MemPressureEngaged is the live current state of the -memory-limit pressure guard, sampled
	// directly via stack.memoryPressured() on each GET /v1/egress/health request.
	MemPressureEngaged bool `json:"mem_pressure_engaged"`
}

func (s *server) egressHealth() egressHealthDocument {
	heapAlloc, heapInuse, heapReleased := readHeapMetrics()
	rssFn := s.readRSS
	if rssFn == nil {
		rssFn = readProcStatmRSS
	}
	doc := egressHealthDocument{
		StartedMS:               s.startedMS,
		RSSBytes:                rssFn(),
		HeapAllocBytes:          heapAlloc,
		HeapInuseBytes:          heapInuse,
		HeapReleasedBytes:       heapReleased,
		Goroutines:              runtime.NumGoroutine(),
		BodyBudgetUsedBytes:     s.bodyBudget.used.Load(),
		BodyBudgetMaxBytes:      s.bodyBudget.max.Load(),
		BodyBudgetPeakBytes:     s.bodyBudget.peak.Load(),
		LargeBodyInflight:       s.largeBodies.inFlight.Load(),
		LargeBodyMax:            s.largeBodies.max.Load(),
		LargeBodyPeak:           s.largeBodies.peak.Load(),
		H2StreamBudgetUsedBytes: s.h2StreamBudgetUsed.Load(),
		H2StreamBudgetPeakBytes: s.h2StreamBudgetPeak.Load(),
		EgressLimitRefusals:     s.egressLimitRefusals.Load(),
	}
	if s.stack != nil {
		doc.StackBudgetUsedBytes = s.stack.budget.used.Load()
		doc.StackBudgetMaxBytes = s.stack.budget.max.Load()
		doc.StackBudgetPeakBytes = s.stack.budget.peak.Load()
		doc.StackWaitersActive, doc.StackWaitersPeak = s.stack.budget.waitersSnapshot()
		doc.RelayConnsActive = s.stack.relayConns.Load()
		doc.H2ActiveStreams = s.stack.activeMirroredH2.Load()
		doc.EgressLimitRefusals += s.stack.connLimitRefusals.Load()
		doc.MemPressureRefusals = s.stack.memPressureRefusals.Load()
		doc.MemPressureEngaged = s.stack.memoryPressured()
	}
	return doc
}

// serveEgressHealth serves GET /v1/egress/health on the unix socket: read-only, no query or body.
func (s *server) serveEgressHealth(rec *responseRecorder, r *http.Request, entry *requestLog) {
	entry.Route = egressHealthPath
	if r.Method != http.MethodGet {
		entry.Error = errMethodRefused
		writeRefusal(rec, errMethodRefused)
		return
	}
	if r.URL == nil || r.URL.IsAbs() || r.URL.Scheme != "" || r.URL.Host != "" || r.URL.Opaque != "" || r.URL.Fragment != "" ||
		strings.ContainsAny(r.RequestURI, "?#") {
		entry.Error = errTargetRefused
		writeRefusal(rec, errTargetRefused)
		return
	}
	if r.ContentLength > 0 || len(r.TransferEncoding) > 0 {
		entry.Error = errMethodRefused
		writeRefusal(rec, errMethodRefused)
		return
	}
	writeControlJSON(rec, s.egressHealth())
}
