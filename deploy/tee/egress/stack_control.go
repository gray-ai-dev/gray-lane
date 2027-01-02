package main

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The S15 control API, served on the unix socket only (S14): the entry registers the account table and each
// request, reads each request's feed and ends it. Every refusal is a fixed code; nothing from a body is echoed.
const (
	stackControlPrefix = "/v1/stack/"
	stackAccountsPath  = "/v1/stack/accounts"
	// stackVersionHeader carries the config version of an account table (S15), stackPushHeader the entry's push
	// sequence (per boot, growing with every push): both a u64 in decimal text.
	stackVersionHeader = "X-Gray-Stack-Version"
	stackPushHeader    = "X-Gray-Stack-Push"
	stackRequestsPath  = "/v1/stack/requests/"
	// stackControlRoute is the control API's `route` in the request log.
	stackControlRoute = "/v1/stack"
	// stackRegistrationSlack bounds a registration's members besides the body: a RewriteSpec is a model id,
	// a cap, a few sets and removals and at most four appends (S18), a few hundred bytes, so this only stops a
	// broken caller.
	stackRegistrationSlack = 64 << 10
	// stackBinaryContentType selects binary length-prefixed framing on PUT /v1/stack/requests/<rid>:
	//   [4-byte big-endian uint32 metaLen][metaLen bytes strict UTF-8 JSON metadata][raw received bytes]
	// The metadata carries the exact same fields as JSON registration except received_b64 is absent/forbidden.
	// This avoids the 1.33x base64 expansion on wire/bodyBudget and base64 encode/decode overhead on 32 MiB bodies.
	stackBinaryContentType = "application/octet-stream"
	// stackBinaryMetaMax bounds the JSON metadata prefix of a binary registration.
	stackBinaryMetaMax = 256 << 10
	// stackBinaryZeroCopyMaxSlack bounds the non-payload bytes (header + metadata + the doubling's spare
	// capacity) a chunked binary registration may retain in its frame's backing array without trim-cloning
	// (readChunkedBinaryRegistration). A Content-Length registration never has any: its payload is read into
	// a buffer of its own (readBinaryRegistration).
	stackBinaryZeroCopyMaxSlack = 8 << 10
	// maxStackIDBytes bounds an account or proxy id; both are the control plane's opaque ids (§9 E), and both
	// go into every attempt record.
	maxStackIDBytes = 128
)

func (s *server) serveControl(rec *responseRecorder, r *http.Request, entry *requestLog) {
	entry.Route = stackControlRoute
	refuse := func(code string) {
		entry.Error = code
		writeRefusal(rec, code)
	}
	// The same request-target rules as a vendor call, and no query: the entry never sends one.
	if r.Method == http.MethodConnect {
		refuse(errMethodRefused)
		return
	}
	if r.URL == nil || r.URL.IsAbs() || r.URL.Scheme != "" || r.URL.Host != "" || r.URL.Opaque != "" || r.URL.Fragment != "" ||
		strings.ContainsAny(r.RequestURI, "?#") {
		refuse(errTargetRefused)
		return
	}
	path := rawPathOf(r)
	switch path {
	case stackProxyCheckPath:
		s.serveProxyCheck(rec, r, entry)
		return
	case stackHealthPath:
		s.serveHealth(rec, r, entry)
		return
	case stackCoolingPath:
		s.serveCooling(rec, r, entry)
		return
	case stackAccountTestsPath:
		s.serveAccountTest(rec, r, entry)
		return
	case stackPacingStatusPath:
		s.servePacingStatus(rec, r, entry)
		return
	}
	if path == stackAccountsPath {
		if r.Method != http.MethodPut {
			refuse(errMethodRefused)
			return
		}
		s.putAccounts(rec, r, entry)
		return
	}
	rest, ok := strings.CutPrefix(path, stackRequestsPath)
	if !ok {
		refuse(errRouteRefused)
		return
	}
	rid, tail, hasTail := strings.Cut(rest, "/")
	switch {
	case hasTail && tail != "events":
		refuse(errRouteRefused)
	case !validRID(rid):
		refuse(errStackControlInvalid)
	case hasTail && r.Method == http.MethodGet:
		s.streamFeed(rec, r, rid, entry)
	case !hasTail && r.Method == http.MethodPut:
		s.putRequest(rec, r, rid, entry)
	case !hasTail && r.Method == http.MethodDelete:
		if !s.stack.remove(rid) {
			refuse(errStackRequestUnknown)
			return
		}
		rec.WriteHeader(http.StatusNoContent)
	default:
		refuse(errMethodRefused)
	}
}

// validRID is §1's request id: 128 random bits in lower hex.
func validRID(rid string) bool {
	return len(rid) == 32 && isLowerHex(rid)
}

func isLowerHex(s string) bool {
	for i := 0; i < len(s); i++ {
		if (s[i] < '0' || s[i] > '9') && (s[i] < 'a' || s[i] > 'f') {
			return false
		}
	}
	return true
}

// wireAccountWindow is one optional pacing window on an S15 account row.
// max_requests and max_tokens default to 0 (no cap) when omitted.
type wireAccountWindow struct {
	Seconds     *uint64 `json:"seconds"`
	MaxRequests *uint64 `json:"max_requests"`
	MaxTokens   *uint64 `json:"max_tokens"`
}

// wireAccount is one S15 account row as the entry sends it. proxy_id names the proxy for the feed's
// `attempt` record (S17) and is present exactly when proxy is. credential_type (S38) is optional: when given, a
// call whose header form names another type matches no account; absent, the call's form names it. A row names no
// client identity (S32a's `identity` is retired, 2026-11-18): the vendor gets the client's own headers.
// max_concurrency (0 = unset/no limit) and windows (omitted/empty = no window cap) are optional pacing limits
// enforced pre-dial across the VM.
type wireAccount struct {
	AccountID        *string             `json:"account_id"`
	Vendor           *string             `json:"vendor"`
	CredentialSHA256 *string             `json:"credential_sha256"`
	CredentialType   *string             `json:"credential_type"`
	CredentialGen    *uint64             `json:"credential_gen"`
	Proxy            json.RawMessage     `json:"proxy"`
	ProxyID          *string             `json:"proxy_id"`
	MaxConcurrency   *uint64             `json:"max_concurrency"`
	Windows          []wireAccountWindow `json:"windows"`
	// Models are the account's upstream models, by which egress knows who else could take a call. Compared only, so
	// any text is taken.
	Models []string `json:"models"`
	// AcceptedClients are the clients the account takes, null or absent for every one, and RouteAcceptedClients the
	// routes with another limit (stack_clients.go).
	AcceptedClients      *[]string         `json:"accepted_clients"`
	RouteAcceptedClients []wireClientRoute `json:"route_accepted_clients"`
}

// stackVendors are the account vendors of §8 and the route each one calls.
var stackVendors = withCompat(map[string]string{
	"anthropic":     "/anthropic",
	"openai":        "/openai",
	"chatgpt_codex": "/chatgpt",
}, false, func(v openAICompatibleVendor) string { return compatRouteName(v.id) })

func (s *server) putAccounts(rec *responseRecorder, r *http.Request, entry *requestLog) {
	body, readBytes, release, err := s.readRequestBody(r, s.cfg.maxBodyBytes)
	defer release()
	entry.RequestBytes = readBytes
	if code := bodyReadCode(err); code != "" {
		entry.Error = code
		writeRefusal(rec, code)
		return
	}
	refuse := func() {
		entry.Error = errStackControlInvalid
		writeRefusal(rec, errStackControlInvalid)
	}
	version, versionOK := stackU64Header(r.Header, stackVersionHeader)
	push, pushOK := stackU64Header(r.Header, stackPushHeader)
	until, hasUntil, untilOK := s.leaseUntilOf(r.Header)
	if !versionOK || !pushOK || !untilOK {
		refuse()
		return
	}
	// A JSON null decodes to a nil slice; only an array (possibly empty) is a table. checkStrictJSON bounds depth
	// and number magnitude; decodeControl uses encoding/json/v2 for exact member names and duplicate rejection.
	var rows []wireAccount
	if checkStrictJSON(body) != nil || !decodeControl(body, &rows) || rows == nil {
		refuse()
		return
	}
	accounts := make(map[string]stackAccount, len(rows))
	ids := make(map[string]bool, len(rows))
	for _, row := range rows {
		account, ok := parseAccount(row)
		if !ok || ids[account.id] {
			refuse()
			return
		}
		// One credential names one account: a duplicate would make the account (and proxy) ambiguous.
		if _, duplicate := accounts[*row.CredentialSHA256]; duplicate {
			refuse()
			return
		}
		ids[account.id] = true
		accounts[*row.CredentialSHA256] = account
	}
	if !s.stack.setAccounts(version, push, accounts, until, hasUntil) {
		entry.Error = errStackAccountsStale
		writeRefusal(rec, errStackAccountsStale)
		return
	}
	rec.WriteHeader(http.StatusNoContent)
}

// stackU64Header is a table's version or push sequence: exactly one header `name`, a u64 in decimal text without a
// sign, a leading zero or anything around it.
func stackU64Header(h http.Header, name string) (uint64, bool) {
	values := h.Values(name)
	if len(values) != 1 || values[0] == "" || len(values[0]) > 20 || (len(values[0]) > 1 && values[0][0] == '0') {
		return 0, false
	}
	for i := 0; i < len(values[0]); i++ {
		if values[0][i] < '0' || values[0][i] > '9' {
			return 0, false
		}
	}
	version, err := strconv.ParseUint(values[0], 10, 64)
	return version, err == nil
}

func parseAccount(row wireAccount) (stackAccount, bool) {
	if row.AccountID == nil || !validStackID(*row.AccountID) || row.Vendor == nil || row.CredentialSHA256 == nil {
		return stackAccount{}, false
	}
	if _, known := stackVendors[*row.Vendor]; !known {
		return stackAccount{}, false
	}
	if len(*row.CredentialSHA256) != 64 || !isLowerHex(*row.CredentialSHA256) {
		return stackAccount{}, false
	}
	account := stackAccount{id: *row.AccountID, vendor: *row.Vendor, models: row.Models}
	if !account.parseClientLimits(row) {
		return stackAccount{}, false
	}
	if row.CredentialType != nil {
		if !inList(stackCredentialTypes[account.vendor], *row.CredentialType) {
			return stackAccount{}, false
		}
		account.credentialType = *row.CredentialType
	}
	if row.CredentialGen != nil {
		if *row.CredentialGen == 0 {
			return stackAccount{}, false
		}
		account.credGen = *row.CredentialGen
	}
	if (row.Proxy == nil) != (row.ProxyID == nil) {
		return stackAccount{}, false
	}
	if row.Proxy != nil {
		// The proxy is today's x-gray-egress object (S15), so it goes through the one E2 parser the header
		// uses: the same caps, the same refusals, and an explicit null refused.
		spec, err := parseEgressSpec([]string{string(row.Proxy)})
		if err != nil || !validStackID(*row.ProxyID) {
			return stackAccount{}, false
		}
		account.spec = spec
		account.proxyID = row.ProxyID
	}
	if row.MaxConcurrency != nil {
		account.maxConcurrency = *row.MaxConcurrency
	}
	if len(row.Windows) > stackPacingMaxWindows {
		return stackAccount{}, false
	}
	if len(row.Windows) > 0 {
		windows := make([]stackAccountWindow, 0, len(row.Windows))
		for _, w := range row.Windows {
			if w.Seconds == nil || *w.Seconds < 1 || *w.Seconds > stackPacingMaxWindowSeconds {
				return stackAccount{}, false
			}
			var maxReq, maxTok uint64
			if w.MaxRequests != nil {
				if *w.MaxRequests > stackPacingMaxRequests {
					return stackAccount{}, false
				}
				maxReq = *w.MaxRequests
			}
			if w.MaxTokens != nil {
				maxTok = *w.MaxTokens
			}
			windows = append(windows, stackAccountWindow{
				seconds:     *w.Seconds,
				maxRequests: maxReq,
				maxTokens:   maxTok,
			})
		}
		account.windows = windows
	}
	return account, true
}

// validStackID is an opaque control-plane id: 1-128 bytes of printable ASCII without space.
func validStackID(id string) bool {
	return id != "" && len(id) <= maxStackIDBytes && validCredential(id)
}

// wireRegistrationMeta holds the fields shared by JSON and binary PUT /v1/stack/requests/<rid>
// registrations. protocol is one of stackProtocolRoutes' names; expires_at is Unix seconds (as the
// bundles' expires_at). Binary mode decodes directly into this struct with DisallowUnknownFields so
// any received_b64 member (including null) is refused.
//
// S32 adds three members, all required: query (the client's raw query, no leading `?`, "" for none), headers (the
// client's own headers the entry passed, by lower-case name, values joined with ", ", {} for none: the closed rule of
// stack_client_headers.go, its behaviour headers among them) and vendor (the route's account vendor). S32a's
// conversation, the token egress derived session ids from, is retired with the identities (2026-11-18): egress makes no
// id of its own, and a registration that names one is refused as any unknown member is.
type wireRegistrationMeta struct {
	Protocol    *string            `json:"protocol"`
	Rewrite     json.RawMessage    `json:"rewrite"`
	AttemptsMax *int               `json:"attempts_max"`
	ExpiresAt   *int64             `json:"expires_at"`
	Query       *string            `json:"query"`
	Headers     *map[string]string `json:"headers"`
	Vendor      *string            `json:"vendor"`
	// Forwarded, optional (docs/design/relay-debug-sharing.md): true asks for each accepted call's body as the vendor
	// got it, in a `forwarded` record after its `attempt` (stackRequest.recordForwarded); absent or false, none.
	Forwarded *bool `json:"forwarded"`
	// CountTokens, optional: true registers an Anthropic token-counting call (/anthropic/v1/messages/count_tokens),
	// mutually exclusive with generation calls on /anthropic/v1/messages.
	CountTokens bool `json:"count_tokens,omitempty"`
	// ClientClass and RequestedModel, optional: the client the entry read from the customer's request and the model the
	// customer named, by which the accounts' client limits are read (stack_clients.go). Absent, the client is unknown.
	ClientClass    *string `json:"client_class"`
	RequestedModel *string `json:"requested_model"`
}

// zeroCopyJSON aliases the slice json.Unmarshal passes into UnmarshalJSON (a subslice of the
// caller's body buffer). Values are valid only while that body stays live and unmodified, so any
// field that outlives the decode (such as wireRegistrationMeta.Rewrite) must be cloned.
type zeroCopyJSON []byte

func (z *zeroCopyJSON) UnmarshalJSON(data []byte) error {
	*z = data
	return nil
}

// decodeWireRegistrationJSON decodes a legacy JSON PUT /v1/stack/requests/<rid> payload directly
// from body with zero extra full-body buffers: json.Unmarshal slices body in place (avoiding
// json.NewDecoder's growing read buffer) and unescaped received_b64 is decoded straight from its
// subslice of body into a bodyBudget-reserved output buffer (no intermediate 5.34 MiB Go string).
// If received_b64 contains JSON escapes, the unescaped string's upper bound is reserved in
// decodeHold before allocating it.
func decodeWireRegistrationJSON(body []byte, jsonMaxBodyBytes, maxBodyBytes int64, decodeHold *bodyHold) (wireRegistrationMeta, []byte, string) {
	var meta wireRegistrationMeta
	var fields map[string]zeroCopyJSON
	if err := json.Unmarshal(body, &fields); err != nil || fields == nil {
		return meta, nil, errStackControlInvalid
	}
	var rawB64 zeroCopyJSON
	var hasB64 bool
	for key, raw := range fields {
		switch key {
		case "protocol":
			if err := json.Unmarshal(raw, &meta.Protocol); err != nil {
				return meta, nil, errStackControlInvalid
			}
		case "rewrite":
			// Clone the small rewrite JSON so req.rewrite never pins the multi-MiB body buffer.
			meta.Rewrite = bytes.Clone(raw)
		case "attempts_max":
			if err := json.Unmarshal(raw, &meta.AttemptsMax); err != nil {
				return meta, nil, errStackControlInvalid
			}
		case "expires_at":
			if err := json.Unmarshal(raw, &meta.ExpiresAt); err != nil {
				return meta, nil, errStackControlInvalid
			}
		case "query":
			if err := json.Unmarshal(raw, &meta.Query); err != nil {
				return meta, nil, errStackControlInvalid
			}
		case "headers":
			if err := json.Unmarshal(raw, &meta.Headers); err != nil {
				return meta, nil, errStackControlInvalid
			}
		case "vendor":
			if err := json.Unmarshal(raw, &meta.Vendor); err != nil {
				return meta, nil, errStackControlInvalid
			}
		case "forwarded":
			if err := json.Unmarshal(raw, &meta.Forwarded); err != nil {
				return meta, nil, errStackControlInvalid
			}
		case "count_tokens":
			if err := json.Unmarshal(raw, &meta.CountTokens); err != nil {
				return meta, nil, errStackControlInvalid
			}
		case "client_class":
			if err := json.Unmarshal(raw, &meta.ClientClass); err != nil {
				return meta, nil, errStackControlInvalid
			}
		case "requested_model":
			if err := json.Unmarshal(raw, &meta.RequestedModel); err != nil {
				return meta, nil, errStackControlInvalid
			}
		case "received_b64":
			rawB64 = raw
			hasB64 = true
		default:
			return meta, nil, errStackControlInvalid
		}
	}
	if !hasB64 || len(rawB64) < 2 || rawB64[0] != '"' || rawB64[len(rawB64)-1] != '"' {
		return meta, nil, errStackControlInvalid
	}
	inner := rawB64[1 : len(rawB64)-1]
	maxEncoded := base64.StdEncoding.EncodedLen(int(jsonMaxBodyBytes))
	if bytes.IndexByte(inner, '\\') < 0 {
		// Fast path: standard base64 has no JSON escapes, so decode directly from body's subslice
		// without allocating an intermediate base64 string.
		if len(inner) > maxEncoded {
			return meta, nil, errBodyTooLarge
		}
		decodedUpper := int64(base64.StdEncoding.DecodedLen(len(inner)))
		if !decodeHold.grow(decodedUpper) {
			return meta, nil, errEgressLimit
		}
		decoded := make([]byte, decodedUpper)
		n, err := base64.StdEncoding.Strict().Decode(decoded, inner)
		if err != nil || int64(n) > maxBodyBytes {
			return meta, nil, errStackControlInvalid
		}
		if int64(n) > jsonMaxBodyBytes {
			return meta, nil, errBodyTooLarge
		}
		return meta, decoded[:n], ""
	}
	// Slow path: JSON-escaped received_b64 (e.g. "\/"). Reserve the unescaped string upper bound
	// from decodeHold before allocating it so every concurrent copy stays inside -max-inflight-body-bytes.
	unescapedUpper := int64(len(inner))
	if !decodeHold.grow(unescapedUpper) {
		return meta, nil, errEgressLimit
	}
	var unescaped string
	if err := json.Unmarshal(rawB64, &unescaped); err != nil {
		return meta, nil, errStackControlInvalid
	}
	if len(unescaped) > maxEncoded {
		return meta, nil, errBodyTooLarge
	}
	decodedUpper := int64(base64.StdEncoding.DecodedLen(len(unescaped)))
	if !decodeHold.grow(decodedUpper) {
		return meta, nil, errEgressLimit
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(unescaped)
	unescaped = ""
	decodeHold.shrink(unescapedUpper)
	if err != nil || int64(len(decoded)) > maxBodyBytes {
		return meta, nil, errStackControlInvalid
	}
	if int64(len(decoded)) > jsonMaxBodyBytes {
		return meta, nil, errBodyTooLarge
	}
	return meta, decoded, ""
}

// registrationContentType classifies PUT /v1/stack/requests/<rid>'s Content-Type:
//   - absent or application/json (optional charset=utf-8): legacy JSON (received_b64) framing;
//   - application/octet-stream (no parameters): binary length-prefixed framing;
//   - anything else (multiple headers, malformed, unknown type or unexpected params): refused.
func registrationContentType(h http.Header) (binaryMode bool, ok bool) {
	values := h.Values("Content-Type")
	if len(values) == 0 {
		return false, true
	}
	if len(values) != 1 {
		return false, false
	}
	mediaType, params, err := mime.ParseMediaType(values[0])
	if err != nil {
		return false, false
	}
	switch mediaType {
	case stackBinaryContentType:
		return true, len(params) == 0
	case "application/json":
		for name, val := range params {
			if name != "charset" || !strings.EqualFold(val, "utf-8") {
				return false, false
			}
		}
		return false, true
	default:
		return false, false
	}
}

// readBinaryRegistration reads a binary registration ([4-byte big-endian metaLen][metadata][received]) under the
// in-flight body budget. It returns the metadata, the received bytes, what the stack budget charges for received's
// backing array, the bytes read, a release that gives the body budget back (never nil, defer it at once) and a
// refusal code ("" when the frame is whole).
//
// With a Content-Length (the entry always sends one, stack.ts encodeStackBinaryRegistration) the prefix and metadata
// are read first and received straight into a buffer of its exact size: the payload is in memory once, and the body
// budget holds every byte read. The whole frame used to be read into one buffer and received cloned out of it when
// more than stackBinaryZeroCopyMaxSlack of other bytes sat in it (metadata past ~8 KiB, as many passthrough headers
// make): a second copy of up to -max-body-bytes, outside every budget and live beside the frame until register, so
// four of them could pass -memory-limit. A chunked frame cannot be split by size before it is read; see
// readChunkedBinaryRegistration.
func (s *server) readBinaryRegistration(r *http.Request) (meta, received []byte, receivedBytes, readBytes int64, release func(), code string) {
	limit := int64(4) + stackBinaryMetaMax + s.cfg.maxBodyBytes
	if r.ContentLength < 0 {
		return s.readChunkedBinaryRegistration(r, limit)
	}
	if r.ContentLength > limit {
		return nil, nil, 0, 0, noopRelease, errBodyTooLarge
	}
	if r.Body == nil || r.ContentLength < 4 {
		return nil, nil, 0, 0, noopRelease, errStackControlInvalid
	}
	hold := &bodyHold{budget: &s.bodyBudget, largeGate: &s.largeBodies}
	if r.ContentLength > largeBodyThresholdBytes && !hold.acquireLargeSlot() {
		return nil, nil, 0, 0, noopRelease, errEgressLimit
	}
	if !hold.grow(r.ContentLength) {
		hold.free()
		return nil, nil, 0, 0, noopRelease, errEgressLimit
	}
	release = sync.OnceFunc(hold.free)
	readPart := func(n int64) ([]byte, string) {
		part := make([]byte, n)
		got, err := io.ReadFull(r.Body, part)
		readBytes += int64(got)
		return part, bodyReadCode(err)
	}
	prefix, code := readPart(4)
	if code != "" {
		return nil, nil, 0, readBytes, release, code
	}
	metaLen := int64(binary.BigEndian.Uint32(prefix))
	if metaLen == 0 || metaLen > stackBinaryMetaMax || r.ContentLength-4 < metaLen {
		return nil, nil, 0, readBytes, release, errStackControlInvalid
	}
	payloadLen := r.ContentLength - 4 - metaLen
	if payloadLen > s.cfg.maxBodyBytes {
		return nil, nil, 0, readBytes, release, errBodyTooLarge
	}
	if meta, code = readPart(metaLen); code != "" {
		return nil, nil, 0, readBytes, release, code
	}
	if received, code = readPart(payloadLen); code != "" {
		return nil, nil, 0, readBytes, release, code
	}
	return meta, received, payloadLen, readBytes, release, ""
}

// readChunkedBinaryRegistration is readBinaryRegistration for a body without a Content-Length: the frame is read
// whole (its buffer grows by doubling), then split. Received stays in the frame's buffer when at most
// stackBinaryZeroCopyMaxSlack of it is other bytes (empty received drops every pointer into it). Otherwise the
// metadata and received are trimmed out by a clone the body budget is charged for before it is made (503 egress_limit
// when it does not fit, never an allocation outside the budget), and the frame's share goes back as soon as the clone
// holds the bytes.
func (s *server) readChunkedBinaryRegistration(r *http.Request, limit int64) (meta, received []byte, receivedBytes, readBytes int64, release func(), code string) {
	body, readBytes, bodyRelease, err := s.readRequestBody(r, limit)
	if code := bodyReadCode(err); code != "" {
		bodyRelease()
		return nil, nil, 0, readBytes, noopRelease, code
	}
	if len(body) < 4 {
		return nil, nil, 0, readBytes, bodyRelease, errStackControlInvalid
	}
	metaLen := int64(binary.BigEndian.Uint32(body[:4]))
	if metaLen == 0 || metaLen > stackBinaryMetaMax || int64(len(body)-4) < metaLen {
		return nil, nil, 0, readBytes, bodyRelease, errStackControlInvalid
	}
	meta, received = body[4:4+metaLen], body[4+metaLen:]
	if int64(len(received)) > s.cfg.maxBodyBytes {
		return nil, nil, 0, readBytes, bodyRelease, errBodyTooLarge
	}
	switch {
	case len(received) == 0:
		return meta, []byte{}, 0, readBytes, bodyRelease, ""
	case cap(body)-len(received) <= stackBinaryZeroCopyMaxSlack:
		return meta, received[:len(received):len(received)], int64(cap(body)), readBytes, bodyRelease, ""
	}
	cloneHold := &bodyHold{budget: &s.bodyBudget}
	if !cloneHold.grow(metaLen + int64(len(received))) {
		bodyRelease()
		return nil, nil, 0, readBytes, noopRelease, errEgressLimit
	}
	meta, received = bytes.Clone(meta), bytes.Clone(received)
	bodyRelease()
	return meta, received, int64(cap(received)), readBytes, sync.OnceFunc(cloneHold.free), ""
}

func (s *server) putRequest(rec *responseRecorder, r *http.Request, rid string, entry *requestLog) {
	refuse := func(code string) {
		entry.Error = code
		writeRefusal(rec, code)
	}
	binaryMode, ctOK := registrationContentType(r.Header)
	if !ctOK {
		refuse(errStackControlInvalid)
		return
	}
	var (
		meta          wireRegistrationMeta
		received      []byte
		receivedBytes int64
	)
	if binaryMode {
		metaBytes, payload, payloadBytes, readBytes, release, code := s.readBinaryRegistration(r)
		defer release()
		entry.RequestBytes = readBytes
		if code != "" {
			refuse(code)
			return
		}
		if checkStrictJSON(metaBytes) != nil || !decodeControl(metaBytes, &meta) {
			refuse(errStackControlInvalid)
			return
		}
		received, receivedBytes = payload, payloadBytes
	} else {
		// Legacy JSON (received_b64) framing is capped at 4 MiB decoded even when -max-body-bytes is
		// higher: encoding/json + base64 decode of a 32 MiB JSON registration allocates ~245 MiB
		// transiently. Callers sending > 4 MiB bodies must use binary application/octet-stream framing.
		// Pass a nil largeGate: decoded payloads are capped at <= 4 MiB (which never consume a
		// large-body slot per body_budget.go), so 4/3x base64 wire expansion (3.01-4.00 MiB ->
		// 4.01-5.34 MiB) must not claim -large-body-max-concurrent slots; bodyBudget still bounds both
		// the wire buffer and decodeHold below.
		jsonMaxBodyBytes := min(s.cfg.maxBodyBytes, largeBodyThresholdBytes)
		limit := int64(base64.StdEncoding.EncodedLen(int(jsonMaxBodyBytes))) + stackRegistrationSlack
		body, readBytes, release, err := s.readRequestBodyWithGate(r, limit, nil)
		defer release()
		entry.RequestBytes = readBytes
		if code := bodyReadCode(err); code != "" {
			refuse(code)
			return
		}
		decodeHold := &bodyHold{budget: &s.bodyBudget}
		defer decodeHold.free()
		var decodeCode string
		meta, received, decodeCode = decodeWireRegistrationJSON(body, jsonMaxBodyBytes, s.cfg.maxBodyBytes, decodeHold)
		// Drop the wire JSON buffer and free its bodyBudget share immediately after decode so
		// body (~5.34 MiB) is collectible before admitRegistration/register while decodeHold keeps
		// the decoded payload (~4 MiB) accounted until putRequest returns.
		body = nil
		release()
		if decodeCode != "" {
			refuse(decodeCode)
			return
		}
		receivedBytes = int64(len(received))
	}
	if meta.Protocol == nil || meta.Rewrite == nil || meta.AttemptsMax == nil ||
		meta.ExpiresAt == nil || meta.Query == nil || meta.Headers == nil || meta.Vendor == nil {
		refuse(errStackControlInvalid)
		return
	}
	// The protocol must have a route for the vendor (S16, S32); a rid no call could use is refused here, not on
	// every call.
	protocol, vendor := *meta.Protocol, *meta.Vendor
	if _, routed := stackProtocolRoutes[protocol][vendor]; !routed || string(bytes.TrimSpace(meta.Rewrite)) == "null" || *meta.AttemptsMax < 1 ||
		!validQueryText(*meta.Query) || !validClientHeaders(protocol, *meta.Headers) {
		refuse(errStackControlInvalid)
		return
	}
	if meta.CountTokens && (protocol != protocolAnthropicMessages || vendor != "anthropic" || !countTokensRewriteValid(meta.Rewrite)) {
		refuse(errStackControlInvalid)
		return
	}
	caller := stackCaller{class: stackClientUnknown, route: clientRoute{protocol: protocol}}
	named := 0 // the bytes of the two
	if meta.ClientClass != nil {
		caller.class = *meta.ClientClass
		named += len(caller.class)
	}
	if meta.RequestedModel != nil {
		caller.route.model = *meta.RequestedModel
		named += len(caller.route.model)
	}
	if !validClientClass(caller.class) || (meta.RequestedModel != nil && !validModelID(caller.route.model)) {
		refuse(errStackControlInvalid)
		return
	}
	size := receivedBytes + int64(len(meta.Rewrite)+len(protocol)+len(*meta.Query)+named)
	for name, value := range *meta.Headers {
		size += int64(len(name) + len(value))
	}
	// TTL = the request's deadline (S15), at most stackMaxTTL away. The entry may round its deadline up to a
	// whole second, so the bound is taken from the current second rounded up.
	now := s.stack.now()
	ceiling := now.Unix()
	if now.Nanosecond() > 0 {
		ceiling++
	}
	expiresAt := time.Unix(*meta.ExpiresAt, 0)
	if !expiresAt.After(now) || *meta.ExpiresAt > ceiling+int64(stackMaxTTL/time.Second) {
		refuse(errStackControlInvalid)
		return
	}
	// The first customer request ends the learning of handshake shapes, before the container can hold it
	// (mirror_profiles.go).
	if code := s.admitRegistration(r.Context()); code != "" {
		refuse(code)
		return
	}
	code := s.stack.register(&stackRequest{
		rid:           rid,
		protocol:      protocol,
		vendor:        vendor,
		query:         *meta.Query,
		headers:       *meta.Headers,
		received:      received,
		rewrite:       meta.Rewrite,
		model:         rewriteModel(meta.Rewrite),
		attemptsMax:   *meta.AttemptsMax,
		caller:        caller,
		expiresAt:     expiresAt,
		size:          size,
		receivedBytes: receivedBytes,
		forwarded:     meta.Forwarded != nil && *meta.Forwarded,
		countTokens:   meta.CountTokens,
	})
	if code != "" {
		refuse(code)
		return
	}
	rec.WriteHeader(http.StatusNoContent)
}

// countTokensRewriteValid enforces that a count_tokens registration carries no output cap and no non-empty set
// list: token counting has no generation cap and no forced stream/store fields.
func countTokensRewriteValid(rewrite json.RawMessage) bool {
	if checkStrictJSON(rewrite) != nil {
		return false
	}
	root, ok := objectOf(jsontext.Value(bytes.TrimSpace(rewrite)))
	if !ok {
		return false
	}
	if _, hasCap := root.members["cap"]; hasCap {
		return false
	}
	if setVal, hasSet := root.members["set"]; hasSet {
		entries, ok := elementsOf(setVal)
		if !ok || len(entries) != 0 {
			return false
		}
	}
	return true
}

// rewriteModel is a RewriteSpec's upstream model, `model.to` (S18), when it is one an entry can be scoped to;
// "" otherwise. The spec itself is judged by the S18 check on every call.
func rewriteModel(rewrite json.RawMessage) string {
	var spec struct {
		Model *struct {
			To *string `json:"to"`
		} `json:"model"`
	}
	if json.Unmarshal(rewrite, &spec) != nil || spec.Model == nil || spec.Model.To == nil || !validModelID(*spec.Model.To) {
		return ""
	}
	return *spec.Model.To
}

// validQueryText is a raw query as a request-target carries it: no space, control byte or `#`.
func validQueryText(query string) bool {
	for i := 0; i < len(query); i++ {
		if query[i] <= 0x20 || query[i] == 0x7f || query[i] == '#' {
			return false
		}
	}
	return true
}

// decodeControl decodes one JSON value with no unknown member and nothing after it. The entry is Gray's own
// code; this strictness turns a drifted field name into a refusal instead of a silently absent value.
func decodeControl(body []byte, into any) bool {
	return jsonv2.Unmarshal(body, into, jsonv2.RejectUnknownMembers(true)) == nil
}

// streamFeed is GET …/events: the rid's records as NDJSON, each batch flushed as it is taken, until `done`.
func (s *server) streamFeed(rec *responseRecorder, r *http.Request, rid string, entry *requestLog) {
	req := s.stack.lookup(rid)
	if req == nil {
		entry.Error = errStackRequestUnknown
		writeRefusal(rec, errStackRequestUnknown)
		return
	}
	if code := req.openFeed(); code != "" {
		entry.Error = code
		writeRefusal(rec, code)
		return
	}
	rec.Header().Set("Content-Type", "application/x-ndjson")
	rec.WriteHeader(http.StatusOK)
	controller := http.NewResponseController(rec)
	if err := controller.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
		s.feedReaderGone(req)
		entry.Error = errClientWrite
		return
	}
	for {
		lines, size, last, err := req.nextLines(r.Context())
		if err != nil {
			s.feedReaderGone(req)
			entry.Error = errClientWrite
			return
		}
		written := writeFeedLines(rec, controller, req.budget, lines)
		// The lines held their bytes in the budget until they were written (or failed to be).
		req.budget.give(size)
		if !written {
			s.feedReaderGone(req)
			entry.Error = errClientWrite
			return
		}
		if last {
			return
		}
	}
}

// feedReaderGone ends a rid whose feed reader left before `done` (S32), as a DELETE does: its attempts in flight
// end (entry_closed), its vendor calls are cancelled, and a later call is unknown. Nobody can read a record any
// more, so none is kept, and no call can happen that no receipt would show.
func (s *server) feedReaderGone(req *stackRequest) {
	req.leaveFeed()
	s.stack.end(req, false)
}

// writeFeedLines writes a batch of records. A debug copy is claimed only as its turn comes, so until then the budget
// can still take it back (its `omitted` line goes instead); its bytes come back once written, or at once when an
// earlier write failed.
func writeFeedLines(rec *responseRecorder, controller *http.ResponseController, budget *stackBudget, lines []feedItem) bool {
	written := true
	for _, item := range lines {
		line, held := item.line, int64(0)
		if item.spare != nil {
			if full, size := budget.claimSpare(item.spare); full != nil {
				line, held = full, size
			}
		}
		if written {
			_, err := rec.Write(line)
			written = err == nil
		}
		budget.give(held)
	}
	if !written {
		return false
	}
	err := controller.Flush()
	return err == nil || errors.Is(err, http.ErrNotSupported)
}
