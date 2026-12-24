package main

import (
	"encoding/json"
	"net/http"
	"strconv"
	"time"
)

// The fixed error vocabulary. A request log carries one of these strings, and
// an error response carries the same string in "error". Nothing in a response
// or a log line is derived from a header value, a path or the egress spec.
const (
	errRouteRefused   = "egress_route_refused"
	errMethodRefused  = "egress_method_refused"
	errTargetRefused  = "egress_target_refused"
	errHostRefused    = "egress_host_refused"
	errPathRefused    = "egress_path_refused"
	errSpecRefused    = "egress_spec_refused"
	errBodyTooLarge   = "egress_body_too_large"
	errBodyInvalid    = "egress_body_invalid"
	errProxyFailed    = "egress_proxy_failed"
	errTLSFailed      = "egress_tls_failed"
	errConnectFailed  = "egress_connect_failed"  // direct request, before GotConn (D72)
	errUpstreamFailed = "egress_upstream_failed" // after GotConn (D72)
	errInternal       = "egress_internal"

	// The relay-stack codes (S16 for relay calls, S15 for the control API). stack_rewrite_refused is the
	// only response that names anything from the request: the JSON pointer of the first difference S18
	// did not allow, never a value.
	errStackRequestUnknown      = "stack_request_unknown"
	errStackRequestCommitted    = "stack_request_committed"
	errStackCredentialUnknown   = "stack_credential_unknown"
	errStackAttemptsExceeded    = "stack_attempts_exceeded"
	errStackRewriteRefused      = "stack_rewrite_refused"
	errStackRouteRefused        = "stack_route_refused"
	errStackHeaderRefused       = "stack_header_refused"
	errStackHighRiskBetaRefused = "stack_high_risk_beta_refused"
	errStackControlInvalid      = "stack_control_invalid"
	errStackRequestExists       = "stack_request_exists"
	errStackRequestsFull        = "stack_requests_full"
	errStackFeedBusy            = "stack_feed_busy"
	errStackAccountsStale       = "stack_accounts_stale"
	// P2e-2 (persist first, stack_persist.go): an acknowledgement of a token family egress no longer holds as pending
	// and has not installed (a newer one replaced it, or a push dropped it).
	errStackOpsAckStale = "stack_ops_ack_stale"
	// Account health (S35-S44): a call refused for its account's cooling (S40), a cooling push below the highest
	// accepted (S40), and an account test while four run (S44). stack_cooling_full is log-only (S38).
	// stack_identity_mismatch (S32a's first form: a client-identity value other than the registered one) is retired
	// (owner, 2026-10-29: egress overwrites such a value) and kept reserved: egress never writes it, and readers
	// (@gray/attest, the classifier) still know it, so no code means two things.
	errStackAccountCooling   = "stack_account_cooling"
	errStackIdentityMismatch = "stack_identity_mismatch"
	errStackCoolingStale     = "stack_cooling_stale"
	errStackTestsBusy        = "stack_tests_busy"
	errStackCoolingFull      = "stack_cooling_full"
	// egress_limit (S17): the budget of -stack-max-bytes cannot hold the call. A refusal before the dial, and
	// the reason of an `end` that cut an answer; on a cut answer nothing reaches the relay, its connection is
	// closed. Also the in-flight body budget's refusal (-max-inflight-body-bytes, body_budget.go) on every path,
	// before the dial; on the entry's paths to a provider it carries ownAnswerHeader 0, which the entry answers as
	// Gray's capacity.
	errEgressLimit = "egress_limit"

	// The peer mode's codes (design §4.4). Every answer egress itself gives on a /peer/ path carries
	// x-gray-peer-sent: 1 only for peer_failed_after_send and for a peer_timeout that fired after a request byte
	// was written, 0 for every other. peer_attest_refused is attest mode's refusal of anything but its two GETs;
	// peer_control_invalid and peer_pins_stale are the pin table's (PUT /v1/peer/pins), as the account table's.
	errPeerUnpinned        = "peer_unpinned"
	errPeerConnectFailed   = "peer_connect_failed"
	errPeerTLSFailed       = "peer_tls_failed"
	errPeerPinMismatch     = "peer_pin_mismatch"
	errPeerFailedAfterSend = "peer_failed_after_send"
	errPeerTimeout         = "peer_timeout"
	errPeerAttestRefused   = "peer_attest_refused"
	errPeerControlInvalid  = "peer_control_invalid"
	errPeerPinsStale       = "peer_pins_stale"
	// A channel peer's dial codes (docs/design/relay-outbound-only.md §3.6, §3.7), all sent 0: peerlink has no
	// session for the (relay, keyset); the stack VM refused the stream (its lane did not take the local connection, or
	// it did not answer within peerlink's open bound); or every session was full (peerlink's per-session stream cap, or
	// the stack VM's accept backlog), which is capacity, not a fault of the hop.
	errPeerSessionMissing = "peer_session_missing"
	errPeerSessionRefused = "peer_session_refused"
	errPeerSessionFull    = "peer_session_full"

	// The endpoint routes' codes (endpoint_routes.go; docs/design/lane-provider-routes.md §4). route_unknown is an id
	// with no live row, a 502 like peer_unpinned: nothing was dialed, and a listener that serves /route/ cannot answer
	// it with a 4xx (the isolation check tells the two apart by it). route_control_invalid and routes_stale are the
	// table's (PUT /v1/routes), as the pin table's.
	errRouteUnknown        = "route_unknown"
	errRouteControlInvalid = "route_control_invalid"
	errRoutesStale         = "routes_stale"

	// Attested external upstream codes (attested_upstream.go). Every own answer on /attested/ carries
	// x-gray-peer-sent: 1 for attested_failed_after_send and attested_redirect_refused, 0 for every refusal
	// before a request byte can leave egress. Control-path codes carry no mark.
	errAttestedUnpinned        = "attested_unpinned"
	errAttestedConnectFailed   = "attested_connect_failed"
	errAttestedTLSFailed       = "attested_tls_failed"
	errAttestedPinMismatch     = "attested_pin_mismatch"
	errAttestedRedirectRefused = "attested_redirect_refused"
	errAttestedFailedAfterSend = "attested_failed_after_send"
	errAttestedAttestRefused   = "attested_attest_refused"
	errAttestedHeaderRefused   = "attested_header_refused"
	errAttestedControlInvalid  = "attested_control_invalid"
	errAttestedPinsStale       = "attested_pins_stale"

	// The fides-cvm/v1 gateway's refusals to open a tunnel (fides_tunnel.go), beside the attested codes: the provider key
	// is refused, the key is out of credit or over its rate, or no machine can be had. All sent 0.
	errFidesKeyRefused    = "fides_key_refused"
	errFidesKeyLimited    = "fides_key_limited"
	errFidesTunnelRefused = "fides_tunnel_refused"

	// errLoginPlaceholderNotWholeValue is the sign-in proxy's 422 refusal when a login placeholder does not
	// occupy an entire JSON string value, form value, or decoded query parameter value (for example, in a key,
	// host, path, or concatenated with a prefix or suffix). Distinct from errLoginPlaceholderRefused (unknown
	// placeholder, missing TOTP secret, or unsupported media type).
	errLoginPlaceholderNotWholeValue    = "login_placeholder_not_whole_value"
	loginPlaceholderNotWholeValueDetail = "a placeholder must be the entire JSON string, form value, or decoded query parameter value, not part of a key, host, path, or concatenated string"

	// These two are log-only: the response headers are already on the wire when
	// they occur, so the status stays the upstream status and only the fixed log
	// code records that the stream ended early.
	errResponseRead = "response_read"
	errClientWrite  = "client_write"
)

// errorBody is the complete JSON body of every locally generated error. Stage
// is present only for egress_proxy_failed, Path only for stack_rewrite_refused,
// Header (a name, never a value) only for stack_header_refused or
// login_header_refused, and Detail (fixed words of egress's own, never request
// bytes) for stack_hello_refused and login_placeholder_not_whole_value.
type errorBody struct {
	Error  string `json:"error"`
	Stage  string `json:"stage,omitempty"`
	Path   string `json:"path,omitempty"`
	Header string `json:"header,omitempty"`
	// Detail is fixed guidance of egress's own (stack_hello_refused, login_placeholder_not_whole_value).
	Detail string `json:"detail,omitempty"`
}

func writeError(w http.ResponseWriter, status int, body errorBody) {
	payload, err := json.Marshal(body)
	if err != nil {
		// encoding/json cannot fail on this struct; keep the handler total anyway.
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
	w.WriteHeader(status)
	_, _ = w.Write(payload)
}

// egressLimitRetryAfterSeconds is the Retry-After value (whole seconds) emitted on 503 egress_limit
// capacity refusals (in-flight body byte budget, large-body concurrency cap, or stack budget).
const egressLimitRetryAfterSeconds = "2"

func writeRefusal(w http.ResponseWriter, code string) {
	if code == errEgressLimit {
		w.Header().Set("Retry-After", egressLimitRetryAfterSeconds)
	}
	writeError(w, refusalStatus(code), errorBody{Error: code})
}

// The sign-in channel's own codes (stack_login.go) keep their statuses there; refusalStatus answers them too, so no
// code means two things.

// refusalStatus is the one status of each refusal code; a code never answers with two statuses.
func refusalStatus(code string) int {
	if status, ok := loginRefusalStatus(code); ok {
		return status
	}
	if status, ok := signInRefusalStatus(code); ok {
		return status
	}
	switch code {
	case errBodyTooLarge:
		return http.StatusRequestEntityTooLarge
	case errInternal:
		return http.StatusInternalServerError
	case errStackRequestUnknown, errStackCredentialUnknown:
		return http.StatusForbidden
	case errStackAttemptsExceeded, errStackAccountCooling:
		return http.StatusTooManyRequests
	case errStackRewriteRefused, errStackRouteRefused, errStackHeaderRefused, errStackHighRiskBetaRefused, errStackIdentityMismatch, errStackHelloRefused:
		return http.StatusUnprocessableEntity
	case errStackRequestExists, errStackRequestCommitted, errStackFeedBusy, errStackAccountsStale, errStackCoolingStale, errPeerPinsStale, errStackOpsAckStale,
		errRoutesStale, errAttestedPinsStale:
		return http.StatusConflict
	case errStackRequestsFull, errEgressLimit, errStackTestsBusy, errStackTunnelReady, errStackRelayNotReady, errPeerSessionFull:
		return http.StatusServiceUnavailable
	// The hop's own failures are 502 like a vendor connection's: the peer was not reached, or failed.
	case errPeerUnpinned, errPeerConnectFailed, errPeerTLSFailed, errPeerPinMismatch, errPeerFailedAfterSend, errPeerTimeout,
		errPeerSessionMissing, errPeerSessionRefused, errRouteUnknown,
		errAttestedUnpinned, errAttestedConnectFailed, errAttestedTLSFailed, errAttestedPinMismatch,
		errAttestedRedirectRefused, errAttestedFailedAfterSend,
		errFidesKeyRefused, errFidesKeyLimited, errFidesTunnelRefused:
		return http.StatusBadGateway
	default:
		return http.StatusBadRequest
	}
}

// writeHeaderRefusal is S32's 422 (stack_header_refused; stack_identity_mismatch is reserved): the refused header's
// name and nothing else from the request.
func writeHeaderRefusal(w http.ResponseWriter, code, name string) {
	writeError(w, http.StatusUnprocessableEntity, errorBody{Error: code, Header: name})
}

// writeBetaRefusal is P1-280's 422 (stack_high_risk_beta_refused): the refused header name and an actionable
// detail naming only the closed high-risk beta rule ID and category (never raw user or relay header values).
func writeBetaRefusal(w http.ResponseWriter, name, detail string) {
	writeError(w, http.StatusUnprocessableEntity, errorBody{Error: errStackHighRiskBetaRefused, Header: name, Detail: detail})
}

// coolingRefusalBody is S40's 429: whose cooling refused the call, and until when (null for a hold). Reason is set on the
// one that ends a call at its first-byte limit alone.
type coolingRefusalBody struct {
	Error   string `json:"error"`
	Scope   string `json:"scope"`
	UntilMS *int64 `json:"until_ms"`
	Reason  string `json:"reason,omitempty"`
}

// writeCoolingRefusal is S40's 429 stack_account_cooling, with Retry-After in whole seconds (rounded up) for a cool
// and none for a hold.
func writeCoolingRefusal(w http.ResponseWriter, e *coolingEntry, now time.Time) {
	scope := "account"
	if e.model != "" {
		scope = "model"
	}
	writeCoolingBody(w, coolingRefusalBody{Error: errStackAccountCooling, Scope: scope, UntilMS: e.until()}, now)
}

// writeFirstByteRefusal is the relay's answer for a call the first-byte limit ended: the code a relay's software moves to
// another account on, where the 502 of a broken call tells it not to retry. It is no cooling: nothing rests, GET
// /v1/stack/cooling lists nothing and no record says cooling. scope and until_ms only keep software that follows them
// from choosing the same account for the same model again at once.
func writeFirstByteRefusal(w http.ResponseWriter, now time.Time) {
	until := now.Add(stackFirstByteAway).UnixMilli()
	writeCoolingBody(w, coolingRefusalBody{Error: errStackAccountCooling, Scope: "model", UntilMS: &until, Reason: "first_byte_timeout"}, now)
}

func writeCoolingBody(w http.ResponseWriter, body coolingRefusalBody, now time.Time) {
	payload, err := json.Marshal(body)
	if err != nil {
		return
	}
	if body.UntilMS != nil {
		wait := (*body.UntilMS - now.UnixMilli() + 999) / 1000
		w.Header().Set("Retry-After", strconv.FormatInt(max(wait, 1), 10))
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
	w.WriteHeader(http.StatusTooManyRequests)
	_, _ = w.Write(payload)
}

// writeRewriteRefusal is S16's 422: the failing JSON pointer and nothing else from the request.
func writeRewriteRefusal(w http.ResponseWriter, path string) {
	writeError(w, http.StatusUnprocessableEntity, errorBody{Error: errStackRewriteRefused, Path: path})
}

type mappedError struct {
	code  string
	stage string
}

func writeMappedError(w http.ResponseWriter, mapped mappedError) {
	writeError(w, http.StatusBadGateway, errorBody{Error: mapped.code, Stage: mapped.stage})
}
