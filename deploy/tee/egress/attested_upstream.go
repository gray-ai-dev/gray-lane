package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Attested external upstreams (C8s verifiable-privacy provider path): an entry's egress dials an external
// attested inference cluster over WebPKI TLS 1.3 pinned to the exact serving leaf certificate DER SHA-256
// verified from the cluster's attestation bundle. It is active only with -attested-upstreams (entry-only;
// refused beside -relay-listen), and the relay listener refuses its paths by name regardless of the flag.
//
//   - PUT /v1/attested/pins replaces the whole pin table, versioned by (X-Gray-Attested-Version, X-Gray-Attested-Push).
//     Each row names {id, host, path_prefix, leaf_sha256, route_digest, allowlist_digest?, not_after}.
//     Connection pools are keyed per pin: any change to host, leaf_sha256, route_digest or allowlist_digest
//     creates a fresh transport and closes the replaced transport's idle connections.
//   - GET /attested/attest/<host>/<path> fetches one of the five content-free C8s attestation endpoints
//     over an unpooled WebPKI TLS 1.3 connection with no caller headers and no request body, returning the
//     observed serving leaf DER SHA-256 in X-Gray-Attested-Leaf.
//   - /attested/<id>/<path> forwards a request to <id>'s live pin over its leaf-pinned TLS 1.3 transport,
//     overwriting X-C8s-Expect-Route (and X-C8s-Expect-Allowlist when pinned), refusing redirects (3xx) fail
//     closed, and stamping the verified leaf DER SHA-256 in X-Gray-Attested-Leaf on every relayed answer.
const (
	attestedControlPrefix = "/v1/attested/"
	attestedPinsPath      = "/v1/attested/pins"
	attestedPrefix        = "/attested/"
	attestedAttestPrefix  = "/attested/attest/"

	attestedVersionHeader = "X-Gray-Attested-Version"
	attestedPushHeader    = "X-Gray-Attested-Push"

	// attestedLeafHeader is written exclusively by egress on every relayed /attested/ and /attested/attest/
	// response with the 64-lower-hex SHA-256 of the serving leaf certificate DER seen on that TLS connection.
	// Egress strips it from both caller requests and upstream responses so neither side can forge it.
	attestedLeafHeader = "X-Gray-Attested-Leaf"

	// C8s expectation headers enforced by egress on every pinned /attested/<id>/<path> request.
	c8sExpectRouteHeader     = "X-C8s-Expect-Route"
	c8sExpectAllowlistHeader = "X-C8s-Expect-Allowlist"

	// Cache-scope isolation header explicitly validated and forwarded only on pinned /attested/<id>/<path>
	// inference requests (never on /attested/attest/*). Response echo header passes from upstream to entry
	// on inference responses and is stripped on /attested/attest/* responses.
	cacheScopeHeader       = "X-Gray-Cache-Scope"
	cacheScopeSha256Header = "X-Gray-Cache-Scope-Sha256"

	// Fixed request-log route names: no id, host, path, query or digest reaches a log line.
	attestedControlLogName = "/v1/attested/pins"
	attestedAttestLogName  = "/attested/attest"
	attestedRouteLogName   = "/attested"

	attestedMaxPins = 1024
	// attestedPinMaxTTL bounds pin not_after to at most one hour ahead, matching peer and endpoint routes.
	// Clock and skew assumption: egress judges pin expiry against a single wall-clock source
	// (attestedTable.now, time.Now in production) with zero extra grace skew in egress at both lookup and
	// TLS handshake (VerifyConnection). Any certificate NotBefore / ca-evidence clock-skew allowance is
	// computed by the entry verifier before computing not_after; once now >= not_after, egress fails closed.
	attestedPinMaxTTL = time.Hour
	// attestedMaxIdlePerPin bounds idle keep-alive connections per pinned upstream transport.
	attestedMaxIdlePerPin = 8
	// attestedAttestMaxResponseBytes matches C8S_LIMITS.MAX_LOG_PAGE_BYTES (8 MiB, one page of the log) so an unverified attest
	// endpoint cannot stream unbounded bytes into egress or the entry.
	attestedAttestMaxResponseBytes = int64(8 << 20)
	// attestedMaxConcurrentAttests caps simultaneous unpooled attest-mode fetches.
	attestedMaxConcurrentAttests = int64(64)
)

var (
	errAttestedLeafMismatch = errors.New("attested upstream TLS leaf certificate does not match pinned SHA-256")
	errAttestedNoLeaf       = errors.New("attested upstream presented no TLS leaf certificate")
	errAttestedReplay       = errors.New("part of the attested request already went out: it is not sent again")
	errAttestedPinExpired   = errors.New("attested upstream pin expired before TLS handshake completed")
)

// isAttestedPath matches every path belonging to the attested-upstream mode, so the relay listener
// refuses them by name before any other check.
func isAttestedPath(path string) bool {
	return path == "/attested" || path == "/v1/attested" ||
		strings.HasPrefix(path, attestedPrefix) || strings.HasPrefix(path, attestedControlPrefix)
}

// attestedPin is one immutable row of the pin table. A pin replacement carries over the existing transport
// only when host, leaf, routeDigest and allowlistDigest are all identical; any change allocates a fresh
// transport and closes the replaced transport's idle connections.
type attestedPin struct {
	id              string
	host            string
	pathPrefix      string
	leaf            [sha256.Size]byte
	routeDigest     string
	allowlistDigest string // empty when omitted from the pin
	notAfter        time.Time
	transport       *http.Transport
	client          *http.Client
}

// attestedTable holds the versioned pin table and bounded attest-mode concurrency counter.
type attestedTable struct {
	srv *server
	now func() time.Time

	attestInFlight atomic.Int64

	mu      sync.Mutex
	pins    map[string]*attestedPin
	version uint64
	push    uint64
	set     bool
}

func newAttestedTable(srv *server) *attestedTable {
	return &attestedTable{srv: srv, now: time.Now, pins: map[string]*attestedPin{}}
}

func (t *attestedTable) tryAcquireAttest() bool {
	for {
		cur := t.attestInFlight.Load()
		if cur >= attestedMaxConcurrentAttests {
			return false
		}
		if t.attestInFlight.CompareAndSwap(cur, cur+1) {
			return true
		}
	}
}

func (t *attestedTable) releaseAttest() {
	t.attestInFlight.Add(-1)
}

func (t *attestedTable) replace(version, push uint64, pins []*attestedPin) bool {
	t.mu.Lock()
	if t.set && (version < t.version || (version == t.version && push < t.push)) {
		t.mu.Unlock()
		return false
	}
	old := t.pins
	next := make(map[string]*attestedPin, len(pins))
	for _, pin := range pins {
		if kept := old[pin.id]; kept != nil &&
			kept.host == pin.host &&
			kept.leaf == pin.leaf &&
			kept.routeDigest == pin.routeDigest &&
			kept.allowlistDigest == pin.allowlistDigest &&
			kept.notAfter.Equal(pin.notAfter) {
			pin.transport, pin.client = kept.transport, kept.client
			delete(old, pin.id)
		} else {
			leaf := pin.leaf
			pin.transport = t.srv.newAttestedTransport(&leaf, pin.notAfter)
			pin.client = attestedClient(pin.transport)
		}
		next[pin.id] = pin
	}
	t.pins, t.version, t.push, t.set = next, version, push, true
	t.mu.Unlock()
	for _, gone := range old {
		gone.transport.CloseIdleConnections()
	}
	return true
}

func (t *attestedTable) lookup(id string) *attestedPin {
	t.mu.Lock()
	pin := t.pins[id]
	if pin == nil || t.now().Before(pin.notAfter) {
		t.mu.Unlock()
		return pin
	}
	delete(t.pins, id)
	t.mu.Unlock()
	pin.transport.CloseIdleConnections()
	return nil
}

func (t *attestedTable) closeIdleConnections() {
	t.mu.Lock()
	transports := make([]*http.Transport, 0, len(t.pins))
	for _, pin := range t.pins {
		transports = append(transports, pin.transport)
	}
	t.mu.Unlock()
	for _, transport := range transports {
		transport.CloseIdleConnections()
	}
}

// attestedClient never follows a redirect: redirects are also refused fail closed in forwardAttested.
func attestedClient(transport *http.Transport) *http.Client {
	return &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// attestedUpstreamTLSConfig builds the TLS 1.3 configuration for attested external upstreams. Standard
// WebPKI chain and hostname verification always runs against s.roots; VerifyConnection runs strictly on top
// of standard verification to record and (when pinned) enforce the exact serving leaf DER SHA-256 and pin
// expiry. No ClientSessionCache is configured and SessionTicketsDisabled is true so connections never resume
// prior TLS sessions.
func (s *server) attestedUpstreamTLSConfig(host string, verify func(tls.ConnectionState) error) *tls.Config {
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		ServerName:             host,
		RootCAs:                s.roots,
		NextProtos:             []string{"http/1.1"},
		SessionTicketsDisabled: true,
		VerifyConnection:       verify,
	}
}

// newAttestedTransport returns an HTTP/1.1-only transport whose DialTLSContext dials through routeRowDial
// (enforcing dial_guard.go in production and -e2e-direct in e2e builds) and runs full WebPKI TLS 1.3 plus
// exact leaf DER pinning and handshake-time expiry enforcement when expectedLeaf is non-nil. HTTP/1.1
// guarantees httptrace.GotConn hands back our *attestedConn directly so every request has exact
// byte-written tracking and leaf reporting.
func (s *server) newAttestedTransport(expectedLeaf *[sha256.Size]byte, notAfter time.Time) *http.Transport {
	return &http.Transport{
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return s.dialAttested(ctx, network, addr, expectedLeaf, notAfter)
		},
		Proxy:                 nil,
		DisableCompression:    true,
		ResponseHeaderTimeout: s.cfg.responseHeaderTimeout,
		IdleConnTimeout:       s.cfg.idleConnTimeout,
		MaxIdleConns:          attestedMaxIdlePerPin,
		MaxIdleConnsPerHost:   attestedMaxIdlePerPin,
		TLSNextProto:          make(map[string]func(string, *tls.Conn) http.RoundTripper),
	}
}

type attestedDialError struct {
	code string
	err  error
}

func (e *attestedDialError) Error() string { return e.code + ": " + e.err.Error() }
func (e *attestedDialError) Unwrap() error { return e.err }

func (s *server) dialAttested(ctx context.Context, network, addr string, expectedLeaf *[sha256.Size]byte, notAfter time.Time) (net.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, &attestedDialError{code: errAttestedConnectFailed, err: err}
	}
	dialCtx, dialCancel := context.WithTimeout(ctx, s.cfg.dialTimeout)
	defer dialCancel()
	raw, err := routeRowDial(s.cfg, s.dial)(dialCtx, network, addr)
	if err != nil {
		return nil, &attestedDialError{code: errAttestedConnectFailed, err: err}
	}
	var observed [sha256.Size]byte
	tlsConn := tls.Client(raw, s.attestedUpstreamTLSConfig(host, func(state tls.ConnectionState) error {
		if !notAfter.IsZero() && s.attested != nil && !s.attested.now().Before(notAfter) {
			return errAttestedPinExpired
		}
		if len(state.PeerCertificates) == 0 {
			return errAttestedNoLeaf
		}
		observed = sha256.Sum256(state.PeerCertificates[0].Raw)
		if expectedLeaf != nil && subtle.ConstantTimeCompare(observed[:], expectedLeaf[:]) != 1 {
			return errAttestedLeafMismatch
		}
		return nil
	}))
	hsCtx, hsCancel := context.WithTimeout(ctx, s.cfg.tlsHandshakeTimeout)
	defer hsCancel()
	if err := tlsConn.HandshakeContext(hsCtx); err != nil {
		_ = raw.Close()
		code := errAttestedTLSFailed
		switch {
		case errors.Is(err, errAttestedPinExpired):
			code = errAttestedUnpinned
		case errors.Is(err, errAttestedLeafMismatch):
			code = errAttestedPinMismatch
		case hsCtx.Err() != nil && ctx.Err() == nil && !isTLSError(err):
			code = errAttestedConnectFailed
		}
		return nil, &attestedDialError{code: code, err: err}
	}
	return &attestedConn{Conn: tlsConn, leaf: observed}, nil
}

type attestedConn struct {
	net.Conn
	leaf    [sha256.Size]byte
	written atomic.Int64
	// stamp is the header that names leaf on the answer: attestedLeafHeader unless set (fides_tunnel.go).
	stamp string
}

func (c *attestedConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.written.Add(int64(n))
	return n, err
}

type attestedTrace struct {
	// answered: the first byte of an answer came.
	answered atomic.Bool

	mu    sync.Mutex
	conns []*attestedConn
	bases []int64
}

func (t *attestedTrace) clientTrace() *httptrace.ClientTrace {
	return &httptrace.ClientTrace{
		GotFirstResponseByte: func() { t.answered.Store(true) },
		GotConn: func(info httptrace.GotConnInfo) {
			conn, ok := info.Conn.(*attestedConn)
			if !ok {
				return
			}
			t.mu.Lock()
			defer t.mu.Unlock()
			t.conns = append(t.conns, conn)
			t.bases = append(t.bases, conn.written.Load())
		},
	}
}

func (t *attestedTrace) sent() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	for i, conn := range t.conns {
		if conn.written.Load() > t.bases[i] {
			return true
		}
	}
	return false
}

func (t *attestedTrace) lastConn() *attestedConn {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.conns) == 0 {
		return nil
	}
	return t.conns[len(t.conns)-1]
}

func writeAttestedRefusal(w http.ResponseWriter, code string, sent bool) {
	value := "0"
	if sent {
		value = "1"
	}
	w.Header().Set(ownAnswerHeader, value)
	writeRefusal(w, code)
}

// isValidCacheScopeToken returns true iff v is exactly 22 unpadded base64url ASCII characters ([A-Za-z0-9_-]{22}).
func isValidCacheScopeToken(v string) bool {
	if len(v) != 22 {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			continue
		}
		return false
	}
	return true
}

// extractValidatedCacheScope validates any X-Gray-Cache-Scope caller header on pinned inference routes
// before stripAttestedCallerHeaders runs. Absent returns ("", true). Rejects underscore-smuggled names,
// repeated headers, or tokens failing [A-Za-z0-9_-]{22} fail-closed with ("", false).
func extractValidatedCacheScope(header http.Header) (string, bool) {
	var found string
	seen := 0
	for name, values := range header {
		norm := strings.ReplaceAll(strings.ToLower(name), "_", "-")
		if norm != "x-gray-cache-scope" {
			continue
		}
		if strings.Contains(name, "_") {
			return "", false
		}
		for _, v := range values {
			seen++
			if seen > 1 {
				return "", false
			}
			found = v
		}
	}
	if seen == 0 {
		return "", true
	}
	if !isValidCacheScopeToken(found) {
		return "", false
	}
	return found, true
}

// stripAttestedCallerHeaders deletes every caller-supplied header whose name, lowercased with '_'
// normalized to '-', begins with "x-c8s-" or "x-gray-". This prevents header-smuggling via underscore
// variants (such as X_c8s_expect_route or X_gray_cache_scope_sha256) and guarantees no unvalidated
// internal X-Gray-* header leaves the CVM toward an external attested upstream.
func stripAttestedCallerHeaders(header http.Header) {
	for name := range header {
		norm := strings.ReplaceAll(strings.ToLower(name), "_", "-")
		if strings.HasPrefix(norm, "x-c8s-") || strings.HasPrefix(norm, "x-gray-") {
			delete(header, name)
		}
	}
}

// serveAttested dispatches /attested/attest/<host>/<path> (unpooled attest fetch) and /attested/<id>/<path>
// (pinned inference forwarding).
func (s *server) serveAttested(rec *responseRecorder, r *http.Request, entry *requestLog) {
	rec.own = true
	path := rawPathOf(r)
	if rest, ok := strings.CutPrefix(path, attestedAttestPrefix); ok {
		entry.Route = attestedAttestLogName
		s.serveAttestedAttest(rec, r, rest, entry)
		return
	}
	entry.Route = attestedRouteLogName
	refuse := func(code string) {
		entry.Error = code
		writeAttestedRefusal(rec, code, false)
	}
	if code := peerTargetCode(r); code != "" {
		refuse(code)
		return
	}
	id, tail, ok := strings.Cut(strings.TrimPrefix(path, attestedPrefix), "/")
	if !ok || !validRouteID(id) {
		refuse(errRouteRefused)
		return
	}
	if !allowedMethod(r.Method) {
		refuse(errMethodRefused)
		return
	}
	remainder := "/" + tail
	if strings.HasPrefix(remainder, "//") || hasDotSegment(remainder) || hasEncodedSeparator(remainder) {
		refuse(errPathRefused)
		return
	}
	if len(r.Header.Values(egressHeader)) != 0 {
		refuse(errSpecRefused)
		return
	}
	pin := s.attested.lookup(id)
	if pin == nil {
		refuse(errAttestedUnpinned)
		return
	}
	if !strings.HasPrefix(remainder, pin.pathPrefix) {
		refuse(errPathRefused)
		return
	}

	body, readBytes, release, err := s.readRequestBody(r, s.cfg.maxBodyBytes)
	defer release()
	entry.RequestBytes = readBytes
	if code := bodyReadCode(err); code != "" {
		refuse(code)
		return
	}

	// Re-check pin after reading body: the pin may have expired or rotated while reading.
	pin = s.attested.lookup(id)
	if pin == nil {
		refuse(errAttestedUnpinned)
		return
	}
	if !strings.HasPrefix(remainder, pin.pathPrefix) {
		refuse(errPathRefused)
		return
	}

	header := outboundHeader(r.Header)
	scopeToken, scopeOK := extractValidatedCacheScope(header)
	if !scopeOK {
		refuse(errAttestedHeaderRefused)
		return
	}
	stripAttestedCallerHeaders(header)
	if scopeToken != "" {
		header.Set(cacheScopeHeader, scopeToken)
	}
	header.Set(c8sExpectRouteHeader, "sha256:"+pin.routeDigest)
	if pin.allowlistDigest != "" {
		header.Set(c8sExpectAllowlistHeader, "sha256:"+pin.allowlistDigest)
	}

	target := &url.URL{
		Scheme:     "https",
		Host:       pin.host,
		Opaque:     remainder,
		RawQuery:   r.URL.RawQuery,
		ForceQuery: r.URL.ForceQuery,
	}
	fwdBody := body
	body = nil
	s.forwardAttested(rec, r, entry, pin.client, r.Method, target, header, fwdBody, release, false)
}

// serveAttestedAttest fetches one of the five public C8s attestation endpoints over an unpooled WebPKI
// TLS 1.3 connection. Caller headers and request bodies are forbidden so no customer data or credentials
// can leave egress prior to attestation verification.
func (s *server) serveAttestedAttest(rec *responseRecorder, r *http.Request, rest string, entry *requestLog) {
	refuse := func(code string) {
		entry.Error = code
		writeAttestedRefusal(rec, code, false)
	}
	if code := peerTargetCode(r); code != "" {
		refuse(code)
		return
	}
	host, inner, ok := strings.Cut(rest, "/")
	path := "/" + inner
	query := r.URL.RawQuery
	if !ok || !validRouteHost(host, s.cfg.routeDenySuffixes) ||
		r.Method != http.MethodGet ||
		r.ContentLength != 0 ||
		len(r.TransferEncoding) != 0 ||
		strings.HasPrefix(path, "//") ||
		hasDotSegment(path) ||
		hasEncodedSeparator(path) ||
		!validC8sAttestTarget(path, query, r.URL.ForceQuery) {
		refuse(errAttestedAttestRefused)
		return
	}
	if !s.attested.tryAcquireAttest() {
		refuse(errEgressLimit)
		return
	}
	defer s.attested.releaseAttest()

	transport := s.newAttestedTransport(nil, time.Time{})
	transport.DisableKeepAlives = true
	defer transport.CloseIdleConnections()

	target := &url.URL{
		Scheme:   "https",
		Host:     host,
		Opaque:   path,
		RawQuery: query,
	}
	s.forwardAttested(rec, r, entry, attestedClient(transport), http.MethodGet, target, http.Header{}, nil, nil, true)
}

// validC8sAttestTarget enforces the closed allowlist of public C8s attestation endpoints and queries.
func validC8sAttestTarget(path, rawQuery string, forceQuery bool) bool {
	switch path {
	case "/.well-known/c8s/attest-lb":
		return validBase64URLNonceQuery(rawQuery)
	case "/.well-known/c8s/ca-evidence", "/.well-known/c8s/routes", "/allowlist":
		return rawQuery == "" && !forceQuery
	case "/.well-known/c8s/log":
		if rawQuery == "" {
			return !forceQuery
		}
		return validC8sLogQuery(rawQuery)
	default:
		return false
	}
}

// validBase64URLNonceQuery accepts exactly `nonce=<43 base64url chars>` (32-byte nonce, no padding).
func validBase64URLNonceQuery(query string) bool {
	nonce, ok := strings.CutPrefix(query, "nonce=")
	if !ok || len(nonce) != 43 {
		return false
	}
	for i := 0; i < len(nonce); i++ {
		c := nonce[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

// validC8sLogQuery accepts exactly `from=<seq>`, a decimal of at most 19 digits: the first entry a log page should hold.
func validC8sLogQuery(query string) bool {
	seq, ok := strings.CutPrefix(query, "from=")
	if !ok || len(seq) == 0 || len(seq) > 19 {
		return false
	}
	for i := 0; i < len(seq); i++ {
		if seq[i] < '0' || seq[i] > '9' {
			return false
		}
	}
	return true
}

func (s *server) forwardAttested(
	rec *responseRecorder,
	r *http.Request,
	entry *requestLog,
	client *http.Client,
	method string,
	target *url.URL,
	header http.Header,
	body []byte,
	letGo func(),
	attestMode bool,
) {
	trace := &attestedTrace{}
	ctx := httptrace.WithClientTrace(r.Context(), trace.clientTrace())

	var reqBody io.Reader
	if len(body) > 0 && letGo == nil {
		reqBody = bytes.NewReader(body)
	}
	outReq, err := http.NewRequestWithContext(ctx, method, "https://"+target.Host, reqBody)
	if err != nil {
		entry.Error = errInternal
		writeAttestedRefusal(rec, errInternal, false)
		return
	}
	outReq.URL = target
	outReq.Header = header
	if _, present := outReq.Header["User-Agent"]; !present {
		outReq.Header["User-Agent"] = []string{""}
	}
	outReq.Host = target.Host

	var sent *sentBody
	if len(body) == 0 {
		outReq.Body = http.NoBody
		outReq.ContentLength = 0
	} else if letGo != nil {
		sent = newSentBody(body, letGo)
		sent.attach(outReq)
		// net/http sends again by itself, on another connection, when a pooled one ends early; with an Idempotency-Key
		// header also after bytes went out. Only a request of which nothing went may do that: anything else is a new
		// request, which the entry judges by a proof of its own. (After an answer began, only the client's look at a
		// redirect asks for the body; CheckRedirect ends that.)
		again := outReq.GetBody
		outReq.GetBody = func() (io.ReadCloser, error) {
			if trace.sent() && !trace.answered.Load() {
				return nil, errAttestedReplay
			}
			return again()
		}
		body = nil
	}

	rec.sent = true
	resp, err := client.Do(outReq)
	if sent != nil {
		sent.responded()
		sent = nil
	}
	if err != nil {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		if r.Context().Err() != nil {
			entry.Error = errClientWrite
			return
		}
		code, wasSent := attestedFailure(err, trace)
		entry.Error = code
		writeAttestedRefusal(rec, code, wasSent)
		return
	}
	defer func() { _ = resp.Body.Close() }()

	// Fail closed on any 3xx redirect: never follow redirects and never forward redirect targets.
	if resp.StatusCode >= 300 && resp.StatusCode <= 399 {
		entry.Error = errAttestedRedirectRefused
		writeAttestedRefusal(rec, errAttestedRedirectRefused, true)
		return
	}

	for _, name := range []string{egressHeader, ownAnswerHeader, attestedLeafHeader, attestedSpkiHeader} {
		resp.Header.Del(name)
	}
	if attestMode {
		for name := range resp.Header {
			norm := strings.ReplaceAll(strings.ToLower(name), "_", "-")
			if norm == "x-gray-cache-scope" || strings.HasPrefix(norm, "x-gray-cache-scope-") {
				resp.Header.Del(name)
			}
		}
	}
	stripHopByHop(resp.Header)

	if attestMode && resp.ContentLength > attestedAttestMaxResponseBytes {
		entry.Error = errAttestedFailedAfterSend
		writeAttestedRefusal(rec, errAttestedFailedAfterSend, true)
		return
	}

	conn := trace.lastConn()
	if conn == nil {
		entry.Error = errInternal
		writeAttestedRefusal(rec, errInternal, trace.sent())
		return
	}

	rec.relayed = true
	copyHeader(rec.Header(), resp.Header)
	stamp := attestedLeafHeader
	if conn.stamp != "" {
		stamp = conn.stamp
	}
	rec.Header().Set(stamp, hex.EncodeToString(conn.leaf[:]))
	rec.WriteHeader(resp.StatusCode)

	controller := http.NewResponseController(rec)
	if flushErr := controller.Flush(); flushErr != nil && !errors.Is(flushErr, http.ErrNotSupported) {
		entry.Error = errClientWrite
		return
	}

	buffer, pooled := acquireForwardBuffer(eventStream(resp.Header))
	defer releaseForwardBuffer(pooled)
	var written int64
	for {
		n, readErr := resp.Body.Read(buffer)
		if n > 0 {
			if attestMode && written+int64(n) > attestedAttestMaxResponseBytes {
				entry.Error = errAttestedFailedAfterSend
				panic(http.ErrAbortHandler)
			}
			if _, writeErr := rec.Write(buffer[:n]); writeErr != nil {
				entry.Error = errClientWrite
				return
			}
			if flushErr := controller.Flush(); flushErr != nil && !errors.Is(flushErr, http.ErrNotSupported) {
				entry.Error = errClientWrite
				return
			}
			written += int64(n)
		}
		if declaredLengthWritten(resp, written) {
			return
		}
		if errors.Is(readErr, io.EOF) && ctx.Err() == nil {
			return
		}
		if readErr != nil {
			if r.Context().Err() != nil {
				entry.Error = errClientWrite
				return
			}
			entry.Error = errAttestedFailedAfterSend
			panic(http.ErrAbortHandler)
		}
	}
}

func attestedFailure(err error, trace *attestedTrace) (string, bool) {
	if trace.sent() {
		return errAttestedFailedAfterSend, true
	}
	var dialErr *attestedDialError
	if errors.As(err, &dialErr) {
		return dialErr.code, false
	}
	if isTLSError(err) {
		return errAttestedTLSFailed, false
	}
	return errAttestedConnectFailed, false
}

// serveAttestedControl handles PUT /v1/attested/pins.
func (s *server) serveAttestedControl(rec *responseRecorder, r *http.Request, entry *requestLog) {
	entry.Route = attestedControlLogName
	refuse := func(code string) {
		entry.Error = code
		writeRefusal(rec, code)
	}
	switch {
	case r.Method == http.MethodConnect:
		refuse(errMethodRefused)
	case r.URL == nil || r.URL.IsAbs() || r.URL.Scheme != "" || r.URL.Host != "" || r.URL.Opaque != "" || r.URL.Fragment != "" ||
		strings.ContainsAny(r.RequestURI, "?#"):
		refuse(errTargetRefused)
	case rawPathOf(r) != attestedPinsPath:
		refuse(errRouteRefused)
	case r.Method != http.MethodPut:
		refuse(errMethodRefused)
	default:
		s.putAttestedPins(rec, r, entry)
	}
}

type wireAttestedPin struct {
	ID              *string `json:"id"`
	Host            *string `json:"host"`
	PathPrefix      *string `json:"path_prefix"`
	LeafSHA256      *string `json:"leaf_sha256"`
	RouteDigest     *string `json:"route_digest"`
	AllowlistDigest *string `json:"allowlist_digest,omitempty"`
	NotAfter        *uint64 `json:"not_after"`
}

func (s *server) putAttestedPins(rec *responseRecorder, r *http.Request, entry *requestLog) {
	body, readBytes, release, err := s.readRequestBody(r, s.cfg.maxBodyBytes)
	defer release()
	entry.RequestBytes = readBytes
	if code := bodyReadCode(err); code != "" {
		entry.Error = code
		writeRefusal(rec, code)
		return
	}
	refuse := func(code string) {
		entry.Error = code
		writeRefusal(rec, code)
	}
	version, versionOK := stackU64Header(r.Header, attestedVersionHeader)
	push, pushOK := stackU64Header(r.Header, attestedPushHeader)
	var rows []wireAttestedPin
	if !versionOK || !pushOK || checkStrictJSON(body) != nil || !decodeControl(body, &rows) || rows == nil || len(rows) > attestedMaxPins {
		refuse(errAttestedControlInvalid)
		return
	}
	now := s.attested.now()
	ceiling := now.Unix() + int64(attestedPinMaxTTL/time.Second)
	if now.Nanosecond() > 0 {
		ceiling++
	}
	pins := make([]*attestedPin, 0, len(rows))
	seen := make(map[string]bool, len(rows))
	for _, row := range rows {
		pin, ok := parseAttestedPin(row, ceiling, s.cfg.routeDenySuffixes)
		if !ok || seen[pin.id] {
			refuse(errAttestedControlInvalid)
			return
		}
		seen[pin.id] = true
		pins = append(pins, pin)
	}
	if !s.attested.replace(version, push, pins) {
		refuse(errAttestedPinsStale)
		return
	}
	rec.WriteHeader(http.StatusNoContent)
}

func parseAttestedPin(row wireAttestedPin, ceiling int64, deny []string) (*attestedPin, bool) {
	if row.ID == nil || row.Host == nil || row.PathPrefix == nil || row.LeafSHA256 == nil || row.RouteDigest == nil || row.NotAfter == nil {
		return nil, false
	}
	if !validRouteID(*row.ID) ||
		!validRouteHost(*row.Host, deny) ||
		!validRoutePathPrefix(*row.PathPrefix) ||
		len(*row.LeafSHA256) != 64 || !isLowerHex(*row.LeafSHA256) ||
		len(*row.RouteDigest) != 64 || !isLowerHex(*row.RouteDigest) ||
		*row.NotAfter > uint64(ceiling) {
		return nil, false
	}
	var allowlistDigest string
	if row.AllowlistDigest != nil {
		if len(*row.AllowlistDigest) != 64 || !isLowerHex(*row.AllowlistDigest) {
			return nil, false
		}
		allowlistDigest = *row.AllowlistDigest
	}
	pin := &attestedPin{
		id:              *row.ID,
		host:            *row.Host,
		pathPrefix:      *row.PathPrefix,
		routeDigest:     *row.RouteDigest,
		allowlistDigest: allowlistDigest,
		notAfter:        time.Unix(int64(*row.NotAfter), 0),
	}
	if _, err := hex.Decode(pin.leaf[:], []byte(*row.LeafSHA256)); err != nil {
		return nil, false
	}
	return pin, true
}
