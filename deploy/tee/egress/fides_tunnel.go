package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Attested upstreams of the fides-cvm/v1 protocol. A public gateway picks one of the provider's TDX machines and
// relays bytes to it; TLS 1.3 ends in the machine, under a self-signed key its attestation names. Active only with
// -fides-upstreams (an entry's; refused beside -relay-listen).
//
//   - PUT /v1/fides/pins replaces the pin table, versioned as the attested pin table is. A row names
//     {id, host, model, nodes: [{spki_sha256, not_after}]}: the gateway picks the machine, so a row pins every one the
//     entry has verified.
//   - GET /fides/attest/<host>/allowlist fetches the owner-signed allowlist from the gateway.
//   - GET /fides/attest/<host>/evidence?nonce=<64 hex> opens a tunnel to a machine nobody has verified yet, asks it for
//     evidence, and names the TLS key it showed in X-Gray-Attested-Spki. Nothing of the caller's reaches the machine.
//   - POST /fides/<id>/v1/chat/completions sends a request to a pinned machine.
//
// Where the caller's Authorization goes: to the gateway, under WebPKI TLS, to open a tunnel. It never goes into one.
// Where a request's content goes: into a tunnel whose machine key is pinned and unexpired, and nowhere else.
//
// Opening a tunnel costs a TCP and two TLS handshakes, and its ticket is good for one request within two minutes. So
// each request that takes or opens a tunnel has one more opened behind it: a steady caller finds one ready.
const (
	fidesControlPrefix = "/v1/fides/"
	fidesPinsPath      = "/v1/fides/pins"
	fidesPrefix        = "/fides/"
	fidesAttestPrefix  = "/fides/attest/"
	fidesChatPath      = "/v1/chat/completions"

	// attestedSpkiHeader is written only by egress: the 64 lower-hex SHA-256 of the SubjectPublicKeyInfo of the machine
	// that answered.
	attestedSpkiHeader = "X-Gray-Attested-Spki"
	// fidesModelHeader names the model an evidence fetch asks the gateway for a machine of.
	fidesModelHeader = "X-Gray-Fides-Model"

	fidesControlLogName = "/v1/fides/pins"
	fidesAttestLogName  = "/fides/attest"
	fidesRouteLogName   = "/fides"

	fidesTunnelProtocol = "fides-tunnel/1"
	fidesTicketHeader   = "Fides-Ticket"
	// fidesNodeName is the machine's name inside the tunnel. Its certificate is self-signed, so nothing verifies it.
	fidesNodeName = "gpu.fides.internal"

	fidesMaxNodes       = 32
	fidesMaxModelBytes  = 256
	fidesMaxTicketBytes = 4096
	fidesMaxHeadBytes   = 16 << 10

	// fidesMaxReady bounds the open tunnels waiting for a request, per upstream and key.
	fidesMaxReady = 8
	// fidesMaxReadyTotal bounds them, and the ones being opened to wait, over all upstreams.
	fidesMaxReadyTotal = 64
	// fidesReadyFor is how long an unused tunnel is kept: below the ticket's life, measured at about 120 s (2026-12-23:
	// good at 110 s, refused at 130 s).
	fidesReadyFor = 90 * time.Second
)

func isFidesPath(path string) bool {
	return path == "/fides" || path == "/v1/fides" || strings.HasPrefix(path, fidesPrefix) || strings.HasPrefix(path, fidesControlPrefix)
}

type fidesPin struct {
	id    string
	host  string
	model string
	nodes map[[sha256.Size]byte]time.Time
}

// fidesPoolKey is what a waiting tunnel can be used for. The key is kept as its hash.
type fidesPoolKey struct {
	id, host, model string
	auth            [sha256.Size]byte
}

// fidesTunnel is an open TLS session with a machine, and the gateway's ticket for one request on it.
type fidesTunnel struct {
	conn   *attestedConn
	ticket string
	opened time.Time
	// watched ends when the read that watches the waiting session returns; idle says it returned only because claim
	// stopped it (a timeout), so nothing came on the session and it is still open and in step.
	watched chan struct{}
	idle    bool
}

type fidesTable struct {
	srv *server
	now func() time.Time

	attestInFlight atomic.Int64

	mu      sync.Mutex
	pins    map[string]*fidesPin
	version uint64
	push    uint64
	set     bool
	ready   map[fidesPoolKey][]*fidesTunnel
	// waiting counts the tunnels in ready and those being opened for it.
	waiting int
	sweeper *time.Timer
}

func newFidesTable(srv *server) *fidesTable {
	return &fidesTable{srv: srv, now: time.Now, pins: map[string]*fidesPin{}, ready: map[fidesPoolKey][]*fidesTunnel{}}
}

func (t *fidesTable) lookup(id string) *fidesPin {
	t.mu.Lock()
	defer t.mu.Unlock()
	pin := t.pins[id]
	if pin == nil {
		return nil
	}
	now := t.now()
	for _, notAfter := range pin.nodes {
		if now.Before(notAfter) {
			return pin
		}
	}
	return nil
}

// admits reports whether id's row pins spki now, for the same host and model.
func (t *fidesTable) admits(key fidesPoolKey, spki [sha256.Size]byte) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.admitsLocked(key, spki)
}

func (t *fidesTable) admitsLocked(key fidesPoolKey, spki [sha256.Size]byte) bool {
	pin := t.pins[key.id]
	if pin == nil || pin.host != key.host || pin.model != key.model {
		return false
	}
	notAfter, pinned := pin.nodes[spki]
	return pinned && t.now().Before(notAfter)
}

func (t *fidesTable) replace(version, push uint64, pins map[string]*fidesPin) bool {
	t.mu.Lock()
	if t.set && (version < t.version || (version == t.version && push < t.push)) {
		t.mu.Unlock()
		return false
	}
	t.pins, t.version, t.push, t.set = pins, version, push, true
	dropped := t.dropUnusableLocked()
	t.mu.Unlock()
	closeFidesTunnels(dropped)
	return true
}

// dropUnusableLocked takes out every waiting tunnel that is too old or whose machine is no longer pinned.
func (t *fidesTable) dropUnusableLocked() []*fidesTunnel {
	var dropped []*fidesTunnel
	now := t.now()
	for key, tunnels := range t.ready {
		kept := tunnels[:0:0]
		for _, tunnel := range tunnels {
			if now.Sub(tunnel.opened) < fidesReadyFor && t.admitsLocked(key, tunnel.conn.leaf) {
				kept = append(kept, tunnel)
			} else {
				dropped = append(dropped, tunnel)
			}
		}
		if len(kept) == 0 {
			delete(t.ready, key)
		} else {
			t.ready[key] = kept
		}
	}
	t.waiting -= len(dropped)
	return dropped
}

func closeFidesTunnels(tunnels []*fidesTunnel) {
	for _, tunnel := range tunnels {
		_ = tunnel.conn.Close()
	}
}

// take returns the newest waiting tunnel that is still pinned and still open, or nil.
func (t *fidesTable) take(key fidesPoolKey) *fidesTunnel {
	for {
		t.mu.Lock()
		dropped := t.dropUnusableLocked()
		var tunnel *fidesTunnel
		if tunnels := t.ready[key]; len(tunnels) > 0 {
			tunnel = tunnels[len(tunnels)-1]
			t.ready[key] = tunnels[:len(tunnels)-1]
			t.waiting--
		}
		t.mu.Unlock()
		closeFidesTunnels(dropped)
		if tunnel == nil {
			return nil
		}
		if tunnel.claim() {
			return tunnel
		}
		_ = tunnel.conn.Close()
	}
}

// watch reads the waiting session until something comes on it. Nothing is due, so whatever comes (the machine's or the
// gateway's close, a reset, a stray byte) ends it: the tunnel leaves the table at once, and a request never takes it.
// A probe read under a short deadline cannot see this reliably: when the deadline has passed before the read starts (a
// busy host), Go reports the timeout without reading the socket, and a closed session passes for an open one.
func (t *fidesTable) watch(key fidesPoolKey, tunnel *fidesTunnel) {
	n, err := tunnel.conn.Read(make([]byte, 1))
	// Only the deadline claim sets: a dead TCP connection's ETIMEDOUT is a timeout too, and means the session ended.
	tunnel.idle = n == 0 && errors.Is(err, os.ErrDeadlineExceeded)
	close(tunnel.watched)
	if tunnel.idle {
		return
	}
	t.mu.Lock()
	tunnels := t.ready[key]
	found := false
	for i, waiting := range tunnels {
		if waiting == tunnel {
			t.ready[key] = append(tunnels[:i:i], tunnels[i+1:]...)
			if len(t.ready[key]) == 0 {
				delete(t.ready, key)
			}
			t.waiting--
			found = true
			break
		}
	}
	t.mu.Unlock()
	if found {
		_ = tunnel.conn.Close()
	}
}

// claim stops the watching read and says whether the session is still open and in step. Only a timeout, from the
// deadline set here, means nothing came on it.
func (f *fidesTunnel) claim() bool {
	if f.conn.SetReadDeadline(time.Unix(1, 0)) != nil {
		return false
	}
	<-f.watched
	return f.idle && f.conn.SetReadDeadline(time.Time{}) == nil
}

// openAnother opens a tunnel for the next request, unless enough are waiting. It runs in the background.
func (t *fidesTable) openAnother(key fidesPoolKey, auth string) {
	t.mu.Lock()
	if len(t.ready[key]) >= fidesMaxReady || t.waiting >= fidesMaxReadyTotal {
		t.mu.Unlock()
		return
	}
	t.waiting++
	t.mu.Unlock()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), t.srv.cfg.dialTimeout+2*t.srv.cfg.tlsHandshakeTimeout)
		defer cancel()
		tunnel, err := t.srv.openFidesTunnel(ctx, key.host, key.model, auth, func(spki [sha256.Size]byte) bool { return t.admits(key, spki) })
		t.mu.Lock()
		if err != nil || len(t.ready[key]) >= fidesMaxReady || !t.admitsLocked(key, tunnel.conn.leaf) {
			t.waiting--
			t.mu.Unlock()
			if err == nil {
				_ = tunnel.conn.Close()
			}
			return
		}
		tunnel.watched = make(chan struct{})
		t.ready[key] = append(t.ready[key], tunnel)
		go t.watch(key, tunnel)
		if t.sweeper == nil {
			t.sweeper = time.AfterFunc(fidesReadyFor, t.sweep)
		}
		t.mu.Unlock()
	}()
}

// sweep closes tunnels nobody came for, and runs again while any wait.
func (t *fidesTable) sweep() {
	t.mu.Lock()
	dropped := t.dropUnusableLocked()
	t.sweeper = nil
	if len(t.ready) > 0 {
		t.sweeper = time.AfterFunc(fidesReadyFor/3, t.sweep)
	}
	t.mu.Unlock()
	closeFidesTunnels(dropped)
}

func (t *fidesTable) closeIdleConnections() {
	t.mu.Lock()
	var all []*fidesTunnel
	for _, tunnels := range t.ready {
		all = append(all, tunnels...)
	}
	t.waiting -= len(all)
	t.ready = map[fidesPoolKey][]*fidesTunnel{}
	t.mu.Unlock()
	closeFidesTunnels(all)
}

// fidesHeadConn is the gateway connection once its answer is read: what the reader took past the head comes first.
type fidesHeadConn struct {
	net.Conn
	reader io.Reader
}

func (c *fidesHeadConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

// openFidesTunnel opens a tunnel for model through the gateway at host and ends TLS 1.3 at the machine behind it.
// admit decides on the machine's key during that handshake; when it refuses, the machine has received no application
// byte. The gateway's word on which machine it is (Fides-Executor-Spki) is not used.
func (s *server) openFidesTunnel(ctx context.Context, host, model, auth string, admit func([sha256.Size]byte) bool) (*fidesTunnel, error) {
	fail := func(code string, err error) (*fidesTunnel, error) {
		return nil, &attestedDialError{code: code, err: err}
	}
	dialCtx, dialCancel := context.WithTimeout(ctx, s.cfg.dialTimeout)
	defer dialCancel()
	raw, err := routeRowDial(s.cfg, s.dial)(dialCtx, "tcp", net.JoinHostPort(host, "443"))
	if err != nil {
		return fail(errAttestedConnectFailed, err)
	}
	opened := false
	defer func() {
		if !opened {
			_ = raw.Close()
		}
	}()
	// Whatever is under way on the connection ends with ctx.
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stop()

	outerCtx, outerCancel := context.WithTimeout(ctx, s.cfg.tlsHandshakeTimeout)
	defer outerCancel()
	outer := tls.Client(raw, s.attestedUpstreamTLSConfig(host, func(tls.ConnectionState) error { return nil }))
	if err := outer.HandshakeContext(outerCtx); err != nil {
		if outerCtx.Err() != nil && !isTLSError(err) {
			return fail(errAttestedConnectFailed, err)
		}
		return fail(errAttestedTLSFailed, err)
	}

	envelope, err := json.Marshal(struct {
		Mode  string `json:"mode"`
		Model string `json:"model"`
	}{"tee", model})
	if err != nil {
		return fail(errInternal, err)
	}
	request := &http.Request{
		Method: http.MethodPost,
		URL:    &url.URL{Scheme: "https", Host: host, Path: "/v1/tunnel"},
		Host:   host,
		Header: http.Header{
			"Authorization":  {auth},
			"Connection":     {"Upgrade"},
			"Upgrade":        {fidesTunnelProtocol},
			"Fides-Envelope": {base64.RawURLEncoding.EncodeToString(envelope)},
			"User-Agent":     {""},
		},
		Body: http.NoBody,
	}
	if err := outer.SetDeadline(time.Now().Add(s.cfg.tlsHandshakeTimeout)); err != nil {
		return fail(errAttestedConnectFailed, err)
	}
	if err := request.Write(outer); err != nil {
		return fail(errAttestedConnectFailed, err)
	}
	head := &io.LimitedReader{R: outer, N: fidesMaxHeadBytes}
	reader := bufio.NewReader(head)
	answer, err := http.ReadResponse(reader, request)
	if err != nil {
		return fail(errAttestedConnectFailed, err)
	}
	if answer.StatusCode != http.StatusSwitchingProtocols {
		return fail(fidesOpenRefusal(answer.StatusCode), errors.New("the gateway did not open a tunnel"))
	}
	ticket := answer.Header.Values(fidesTicketHeader)
	if !strings.EqualFold(answer.Header.Get("Upgrade"), fidesTunnelProtocol) || len(ticket) != 1 || !visibleASCII(ticket[0], fidesMaxTicketBytes) {
		return fail(errFidesTunnelRefused, errors.New("the gateway's upgrade answer is malformed"))
	}
	head.N = math.MaxInt64
	if err := outer.SetDeadline(time.Time{}); err != nil {
		return fail(errAttestedConnectFailed, err)
	}

	var observed [sha256.Size]byte
	refused := false
	inner := tls.Client(&fidesHeadConn{Conn: outer, reader: reader}, s.peerTLSConfig(fidesNodeName, func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 {
			return errAttestedNoLeaf
		}
		observed = sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo)
		if !admit(observed) {
			refused = true
			return errFidesNodeUnpinned
		}
		return nil
	}))
	innerCtx, innerCancel := context.WithTimeout(ctx, s.cfg.tlsHandshakeTimeout)
	defer innerCancel()
	if err := inner.HandshakeContext(innerCtx); err != nil {
		switch {
		case refused:
			return fail(errAttestedUnpinned, err)
		case innerCtx.Err() != nil:
			return fail(errAttestedConnectFailed, err)
		}
		return fail(errAttestedTLSFailed, err)
	}
	if !stop() {
		return fail(errAttestedConnectFailed, context.Cause(ctx))
	}
	opened = true
	return &fidesTunnel{conn: &attestedConn{Conn: inner, leaf: observed, stamp: attestedSpkiHeader}, ticket: ticket[0], opened: s.fides.now()}, nil
}

var (
	errFidesNodeUnpinned = errors.New("the machine's TLS key is not pinned")
	errFidesTicket       = errors.New("the machine refused the gateway's ticket")
)

// fidesOpenRefusal is the code for a gateway that answers something other than a tunnel. No request byte has left, so
// all three are safe to try elsewhere; they differ in whose fault it is.
func fidesOpenRefusal(status int) string {
	switch status {
	case http.StatusUnauthorized, http.StatusForbidden:
		return errFidesKeyRefused
	case http.StatusPaymentRequired, http.StatusTooManyRequests:
		return errFidesKeyLimited
	default:
		return errFidesTunnelRefused
	}
}

func visibleASCII(value string, limit int) bool {
	if value == "" || len(value) > limit {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] < 0x21 || value[i] > 0x7e {
			return false
		}
	}
	return true
}

// fidesAuth is the caller's one Authorization header, a bearer key.
func fidesAuth(header http.Header) (string, bool) {
	values := header.Values("Authorization")
	if len(values) != 1 {
		return "", false
	}
	key, ok := strings.CutPrefix(values[0], "Bearer ")
	return values[0], ok && visibleASCII(key, fidesMaxTicketBytes)
}

// fidesTransport sends one request on one tunnel.
type fidesTransport struct {
	srv *server
	// open returns the request's tunnel.
	open func(ctx context.Context) (*fidesTunnel, error)
}

func (f *fidesTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	tunnel, err := f.open(request.Context())
	if err != nil {
		return nil, err
	}
	var used atomic.Bool
	// One connection, one request: with keep-alives off net/http neither reuses the tunnel nor sends the request again.
	transport := &http.Transport{
		DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
			if used.Swap(true) {
				return nil, errors.New("a tunnel carries one request")
			}
			return tunnel.conn, nil
		},
		DisableKeepAlives:     true,
		DisableCompression:    true,
		ResponseHeaderTimeout: f.srv.cfg.responseHeaderTimeout,
		TLSNextProto:          make(map[string]func(string, *tls.Conn) http.RoundTripper),
	}
	out := request.Clone(request.Context())
	out.Host = fidesNodeName
	if tunnel.ticket != "" {
		out.Header.Set(fidesTicketHeader, tunnel.ticket)
	}
	response, err := transport.RoundTrip(out)
	if err != nil {
		_ = tunnel.conn.Close()
		return nil, err
	}
	// 403 on a tunnel is about the ticket, never about the provider key the entry holds: it must not read as one.
	if response.StatusCode == http.StatusForbidden {
		_ = response.Body.Close()
		return nil, errFidesTicket
	}
	return response, nil
}

// serveFides dispatches the attestation fetches and the pinned requests.
func (s *server) serveFides(rec *responseRecorder, r *http.Request, entry *requestLog) {
	rec.own = true
	path := rawPathOf(r)
	if rest, ok := strings.CutPrefix(path, fidesAttestPrefix); ok {
		entry.Route = fidesAttestLogName
		s.serveFidesAttest(rec, r, rest, entry)
		return
	}
	entry.Route = fidesRouteLogName
	refuse := func(code string) {
		entry.Error = code
		writeAttestedRefusal(rec, code, false)
	}
	if code := peerTargetCode(r); code != "" {
		refuse(code)
		return
	}
	id, tail, ok := strings.Cut(strings.TrimPrefix(path, fidesPrefix), "/")
	if !ok || !validRouteID(id) {
		refuse(errRouteRefused)
		return
	}
	if r.Method != http.MethodPost {
		refuse(errMethodRefused)
		return
	}
	if "/"+tail != fidesChatPath || r.URL.RawQuery != "" || r.URL.ForceQuery {
		refuse(errPathRefused)
		return
	}
	auth, ok := fidesAuth(r.Header)
	if !ok || len(r.Header.Values(egressHeader)) != 0 {
		refuse(errSpecRefused)
		return
	}
	if s.fides.lookup(id) == nil {
		refuse(errAttestedUnpinned)
		return
	}
	body, readBytes, release, err := s.readRequestBody(r, s.cfg.maxBodyBytes)
	defer release()
	entry.RequestBytes = readBytes
	if code := bodyReadCode(err); code != "" {
		refuse(code)
		return
	}
	// Again: the pin may have expired or changed while the body arrived.
	pin := s.fides.lookup(id)
	if pin == nil {
		refuse(errAttestedUnpinned)
		return
	}

	key := fidesPoolKey{id: id, host: pin.host, model: pin.model, auth: sha256.Sum256([]byte(auth))}
	transport := &fidesTransport{srv: s, open: func(ctx context.Context) (*fidesTunnel, error) {
		tunnel := s.fides.take(key)
		if tunnel == nil {
			var err error
			tunnel, err = s.openFidesTunnel(ctx, key.host, key.model, auth, func(spki [sha256.Size]byte) bool { return s.fides.admits(key, spki) })
			if err != nil {
				return nil, err
			}
		}
		s.fides.openAnother(key, auth)
		return tunnel, nil
	}}
	fwdBody := body
	body = nil
	s.forwardAttested(rec, r, entry, fidesClient(transport), http.MethodPost,
		&url.URL{Scheme: "https", Host: pin.host, Opaque: fidesChatPath}, fidesNodeHeader(r.Header), fwdBody, release, false)
}

// fidesNodeHeader is all a machine is told of the caller's headers.
func fidesNodeHeader(in http.Header) http.Header {
	out := http.Header{}
	for _, name := range []string{"Content-Type", "Accept"} {
		if values := in.Values(name); len(values) > 0 {
			out[name] = append([]string(nil), values...)
		}
	}
	return out
}

func fidesClient(transport http.RoundTripper) *http.Client {
	return &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// serveFidesAttest fetches the allowlist or a machine's evidence. The caller may name its key and a model, nothing else.
func (s *server) serveFidesAttest(rec *responseRecorder, r *http.Request, rest string, entry *requestLog) {
	refuse := func(code string) {
		entry.Error = code
		writeAttestedRefusal(rec, code, false)
	}
	if code := peerTargetCode(r); code != "" {
		refuse(code)
		return
	}
	host, what, ok := strings.Cut(rest, "/")
	auth, keyed := fidesAuth(r.Header)
	if !ok || !keyed || !validRouteHost(host, s.cfg.routeDenySuffixes) || r.Method != http.MethodGet || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		refuse(errAttestedAttestRefused)
		return
	}
	models := r.Header.Values(fidesModelHeader)
	query := r.URL.RawQuery
	switch what {
	case "allowlist":
		if query != "" || r.URL.ForceQuery || len(models) != 0 {
			refuse(errAttestedAttestRefused)
			return
		}
	case "evidence":
		nonce, named := strings.CutPrefix(query, "nonce=")
		if !named || len(nonce) != 64 || !isLowerHex(nonce) || len(models) != 1 || !visibleASCII(models[0], fidesMaxModelBytes) {
			refuse(errAttestedAttestRefused)
			return
		}
	default:
		refuse(errAttestedAttestRefused)
		return
	}
	if s.fides.attestInFlight.Add(1) > attestedMaxConcurrentAttests {
		s.fides.attestInFlight.Add(-1)
		refuse(errEgressLimit)
		return
	}
	defer s.fides.attestInFlight.Add(-1)

	if what == "allowlist" {
		transport := s.newAttestedTransport(nil, time.Time{})
		transport.DisableKeepAlives = true
		defer transport.CloseIdleConnections()
		s.forwardAttested(rec, r, entry, attestedClient(transport), http.MethodGet,
			&url.URL{Scheme: "https", Host: host, Opaque: "/v1/allowlist"}, http.Header{"Authorization": {auth}}, nil, nil, true)
		return
	}
	transport := &fidesTransport{srv: s, open: func(ctx context.Context) (*fidesTunnel, error) {
		tunnel, err := s.openFidesTunnel(ctx, host, models[0], auth, func([sha256.Size]byte) bool { return true })
		if err == nil {
			// An unverified machine is asked for its evidence only: the ticket stays here.
			tunnel.ticket = ""
		}
		return tunnel, err
	}}
	s.forwardAttested(rec, r, entry, fidesClient(transport), http.MethodGet,
		&url.URL{Scheme: "https", Host: host, Opaque: "/.well-known/fides-attestation", RawQuery: query}, http.Header{}, nil, nil, true)
}

type wireFidesPin struct {
	ID    *string          `json:"id"`
	Host  *string          `json:"host"`
	Model *string          `json:"model"`
	Nodes []*wireFidesNode `json:"nodes"`
}

type wireFidesNode struct {
	SpkiSHA256 *string `json:"spki_sha256"`
	NotAfter   *uint64 `json:"not_after"`
}

// serveFidesControl handles PUT /v1/fides/pins.
func (s *server) serveFidesControl(rec *responseRecorder, r *http.Request, entry *requestLog) {
	entry.Route = fidesControlLogName
	refuse := func(code string) {
		entry.Error = code
		writeRefusal(rec, code)
	}
	switch {
	case peerTargetCode(r) != "" || strings.ContainsAny(r.RequestURI, "?#"):
		refuse(errTargetRefused)
		return
	case rawPathOf(r) != fidesPinsPath:
		refuse(errRouteRefused)
		return
	case r.Method != http.MethodPut:
		refuse(errMethodRefused)
		return
	}
	body, readBytes, release, err := s.readRequestBody(r, s.cfg.maxBodyBytes)
	defer release()
	entry.RequestBytes = readBytes
	if code := bodyReadCode(err); code != "" {
		refuse(code)
		return
	}
	version, versionOK := stackU64Header(r.Header, attestedVersionHeader)
	push, pushOK := stackU64Header(r.Header, attestedPushHeader)
	var rows []wireFidesPin
	if !versionOK || !pushOK || checkStrictJSON(body) != nil || !decodeControl(body, &rows) || rows == nil || len(rows) > attestedMaxPins {
		refuse(errAttestedControlInvalid)
		return
	}
	ceiling := uint64(s.fides.now().Add(attestedPinMaxTTL).Unix() + 1)
	pins := make(map[string]*fidesPin, len(rows))
	for _, row := range rows {
		pin := parseFidesPin(row, ceiling, s.cfg.routeDenySuffixes)
		if pin == nil || pins[pin.id] != nil {
			refuse(errAttestedControlInvalid)
			return
		}
		pins[pin.id] = pin
	}
	if !s.fides.replace(version, push, pins) {
		refuse(errAttestedPinsStale)
		return
	}
	rec.WriteHeader(http.StatusNoContent)
}

func parseFidesPin(row wireFidesPin, ceiling uint64, deny []string) *fidesPin {
	// "attest" is the attestation fetches' path.
	if row.ID == nil || row.Host == nil || row.Model == nil || *row.ID == "attest" ||
		!validRouteID(*row.ID) || !validRouteHost(*row.Host, deny) || !visibleASCII(*row.Model, fidesMaxModelBytes) ||
		len(row.Nodes) == 0 || len(row.Nodes) > fidesMaxNodes {
		return nil
	}
	pin := &fidesPin{id: *row.ID, host: *row.Host, model: *row.Model, nodes: map[[sha256.Size]byte]time.Time{}}
	for _, node := range row.Nodes {
		if node == nil || node.SpkiSHA256 == nil || node.NotAfter == nil || *node.NotAfter > ceiling || len(*node.SpkiSHA256) != 64 || !isLowerHex(*node.SpkiSHA256) {
			return nil
		}
		var spki [sha256.Size]byte
		if _, err := hex.Decode(spki[:], []byte(*node.SpkiSHA256)); err != nil {
			return nil
		}
		if _, twice := pin.nodes[spki]; twice {
			return nil
		}
		pin.nodes[spki] = time.Unix(int64(*node.NotAfter), 0)
	}
	return pin
}
