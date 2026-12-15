package main

import (
	"encoding/json"
	"strings"
	"sync"
)

// highRiskBetaTracker tracks monotonic per-(account, closed beta rule) counts for P1-280 Step 1 observe-first
// rollout and Step 2 enforcement. Its lock is a leaf lock, matching stackHealth.mu and stackPacing.mu.
//
// Unified Step 2 enforce gate for flipping defaultStackEnforceHighRiskBeta to true (config.go):
//
//  1. 72 consecutive hours of 0 unexpected production hits across BOTH
//     event="relay_high_risk_beta_observed" (mode="observe") AND
//     event="relay_exclude_beta_observed" (mode="observe"), measured after any observed relay updates
//     (any non-zero count must be reported by relay/account_id, header, and closed beta_id/value_id
//     before flipping); AND
//  2. >= 500 evaluated production stack requests (attempts_accepted >= 500) during that 72 h window; AND
//  3. gray-lane-verify 1.10.0 (or later, recognizing stack_high_risk_beta_refused in attemptRefusedSchema.code)
//     published at releases.gray.ai (lane-verify/<version>/) and as the ghcr.io/gray-ai-dev/gray-lane-verify image.
const (
	highRiskBetaMaxTrackedKeys   = 65536
	stackExcludeBetaObserveEvent = "relay_exclude_beta_observed"
)

type highRiskBetaKey struct {
	accountID string
	betaID    string
}

type highRiskBetaTracker struct {
	mu     sync.Mutex
	counts map[highRiskBetaKey]uint64
	total  uint64
}

func newHighRiskBetaTracker() *highRiskBetaTracker {
	return &highRiskBetaTracker{counts: map[highRiskBetaKey]uint64{}}
}

// record increments the monotonic counters for (accountID, betaID) and total across this relay VM.
// Both accountID (from the validated account table) and betaID (from the closed blocklist) are closed/opaque;
// the per-key map is bounded to highRiskBetaMaxTrackedKeys so churn cannot grow memory without bound.
func (t *highRiskBetaTracker) record(accountID, betaID string) (keyCount uint64, totalCount uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.total++
	key := highRiskBetaKey{accountID: accountID, betaID: betaID}
	if count, ok := t.counts[key]; ok {
		count++
		t.counts[key] = count
		return count, t.total
	}
	if len(t.counts) < highRiskBetaMaxTrackedKeys {
		t.counts[key] = 1
		return 1, t.total
	}
	return 1, t.total
}

// highRiskBetaLog is one structured log line emitted when a relay adds a closed high-risk anthropic-beta flag
// in default relay_changes: "allow" mode. It records ONLY closed identifiers (event, mode, header, beta_id,
// category), the opaque account_id, and monotonic counts — never raw user or relay header values.
type highRiskBetaLog struct {
	TS         string `json:"ts"`
	Level      string `json:"level"`
	Event      string `json:"event"`
	Mode       string `json:"mode"`
	AccountID  string `json:"account_id"`
	Header     string `json:"header"`
	BetaID     string `json:"beta_id"`
	Category   string `json:"category"`
	Count      uint64 `json:"count"`
	TotalCount uint64 `json:"total_count"`
}

func (s *server) logHighRiskBeta(mode, accountID string, rule highRiskBetaRule, count, total uint64) {
	payload, err := json.Marshal(highRiskBetaLog{
		TS:         logTimestamp(s.clockNow()),
		Level:      "warn",
		Event:      stackHighRiskBetaObserveEvent,
		Mode:       mode,
		AccountID:  accountID,
		Header:     stackHighRiskBetaHeader,
		BetaID:     rule.ID,
		Category:   rule.Category,
		Count:      count,
		TotalCount: total,
	})
	if err != nil {
		return
	}
	s.logger.Print(string(payload))
}

// Closed beta token lists for safe observe-mode classification under relay_changes: "exclude". Any token outside
// these closed sets (and outside the closed high-risk anthropic-beta families) is logged as value_id="unknown"
// with a 16-hex truncated SHA-256 hash so arbitrary untrusted header text or secrets never reach egress logs.
var (
	knownAnthropicBetaExact = setOf(
		stackOAuthBeta,
		"claude-code-20250219",
		"interleaved-thinking-2025-05-14",
		"fine-grained-tool-streaming-2025-05-14",
		"prompt-caching-2024-07-31",
		"structured-outputs-2025-11-13",
		"effort-2025-11-24",
		"advanced-tool-use-2025-11-20",
		"adaptive-thinking-2026-01-28",
	)
	knownAnthropicBetaFamilies = []string{
		"claude-code",
		"interleaved-thinking",
		"fine-grained-tool-streaming",
		"prompt-caching",
		"structured-outputs",
		"effort",
		"advanced-tool-use",
		"adaptive-thinking",
	}
	knownOpenAIBetaExact = setOf(
		"responses=experimental",
		"responses=v1",
		"responses=v2",
		"assistants=v1",
		"assistants=v2",
		"realtime=v1",
	)
)

// classifyExcludeBetaValue maps one relay-added beta token to a closed value_id (and a 16-hex salted SHA-256
// digest only when value_id is "unknown"). Raw untrusted header bytes never appear in the returned strings.
func classifyExcludeBetaValue(header, token string) (valueID, valueHash string) {
	lower := strings.ToLower(strings.Trim(token, " \t"))
	switch header {
	case "anthropic-beta":
		if rule, ok := matchHighRiskAnthropicBeta(lower); ok {
			return rule.ID, ""
		}
		if knownAnthropicBetaExact[lower] {
			return lower, ""
		}
		for _, family := range knownAnthropicBetaFamilies {
			if lower == family || strings.HasPrefix(lower, family+"-") {
				return family, ""
			}
		}
	case "openai-beta":
		if knownOpenAIBetaExact[lower] {
			return lower, ""
		}
	}
	return "unknown", sha256Hex([]byte(header + "\x00" + lower))[:16]
}

type excludeBetaKey struct {
	accountID string
	header    string
	valueID   string
}

type excludeBetaTracker struct {
	mu     sync.Mutex
	counts map[excludeBetaKey]uint64
	total  uint64
}

func newExcludeBetaTracker() *excludeBetaTracker {
	return &excludeBetaTracker{counts: map[excludeBetaKey]uint64{}}
}

func (t *excludeBetaTracker) record(accountID, header, valueID string) (keyCount uint64, totalCount uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.total++
	key := excludeBetaKey{accountID: accountID, header: header, valueID: valueID}
	if count, ok := t.counts[key]; ok {
		count++
		t.counts[key] = count
		return count, t.total
	}
	if len(t.counts) < highRiskBetaMaxTrackedKeys {
		t.counts[key] = 1
		return 1, t.total
	}
	return 1, t.total
}

// excludeBetaLog is one structured log line emitted when a relay adds a beta value or sends a client-absent
// behaviour beta header under relay_changes: "exclude". It records ONLY closed identifiers (event, mode, vendor,
// header, value_id, client_absent), an optional truncated hash for unknown tokens, the opaque account_id, and
// monotonic counts — never raw user or relay header values.
type excludeBetaLog struct {
	TS           string `json:"ts"`
	Level        string `json:"level"`
	Event        string `json:"event"`
	Mode         string `json:"mode"`
	AccountID    string `json:"account_id"`
	Vendor       string `json:"vendor"`
	Header       string `json:"header"`
	ValueID      string `json:"value_id"`
	ValueSHA256  string `json:"value_sha256,omitempty"`
	ClientAbsent bool   `json:"client_absent"`
	Count        uint64 `json:"count"`
	TotalCount   uint64 `json:"total_count"`
}

func (s *server) logExcludeBeta(mode, accountID, vendor, header, valueID, valueHash string, clientAbsent bool, count, total uint64) {
	payload, err := json.Marshal(excludeBetaLog{
		TS:           logTimestamp(s.clockNow()),
		Level:        "warn",
		Event:        stackExcludeBetaObserveEvent,
		Mode:         mode,
		AccountID:    accountID,
		Vendor:       vendor,
		Header:       header,
		ValueID:      valueID,
		ValueSHA256:  valueHash,
		ClientAbsent: clientAbsent,
		Count:        count,
		TotalCount:   total,
	})
	if err != nil {
		return
	}
	s.logger.Print(string(payload))
}
