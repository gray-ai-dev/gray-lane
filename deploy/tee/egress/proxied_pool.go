package main

import (
	"container/list"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// defaultProxiedPoolMaxEntries bounds the number of isolated per-proxy http.Transports
	// cached concurrently in one pool (entry client or relay client). Active proxies beyond the
	// global idle cap may still multiplex while in flight; idle sockets are bounded globally by
	// defaultProxiedPoolMaxIdleConns.
	defaultProxiedPoolMaxEntries = 256

	// defaultProxiedPoolMaxIdleConns bounds total idle TCP connections held across an entire
	// proxied pool, matching the direct transport's MaxIdleConns (64). On HTTP/2 (one connection
	// per proxy/vendor), up to 64 proxies stay warm simultaneously; on HTTP/1.1 fallback, oldest
	// idle proxy transports are retired whenever total idle sockets exceed this cap so idle
	// connection memory stays within egress's -memory-limit runtime headroom.
	defaultProxiedPoolMaxIdleConns = 64

	// proxiedMaxIdleConns and proxiedMaxIdleConnsPerHost bound idle connections inside a single
	// per-proxy transport so one HTTP/1.1-fallback proxy cannot monopolize the global idle cap.
	proxiedMaxIdleConns        = 4
	proxiedMaxIdleConnsPerHost = 2

	// proxiedH2SendPingTimeout, proxiedH2PingTimeout, and defaultProxiedSuspectQuietTimeout
	// coordinate fast bypass of silently blackholed or upload-congested proxied HTTP/2 tunnels
	// without aborting healthy slow uploads or healthy long-TTFT LLM streams:
	//   - SendPingTimeout (15 s) sends periodic HTTP/2 PING probes so any healthy connection
	//     (including an active stream waiting >30 s for an LLM's first token) receives a PING ACK
	//     every ~15 s and advances lastReadAt.
	//   - defaultProxiedSuspectQuietTimeout (30 s): when an entry has active in-flight requests
	//     (inFlight > 0) and has read no bytes since max(lastReadAt, busySince) for at least 30 s,
	//     acquire evicts that entry from the pool map so new requests immediately dial a fresh
	//     tunnel while existing in-flight streams continue undisturbed. Idle entries (inFlight == 0)
	//     are never considered suspect, preserving the 4-minute IdleConnTimeout.
	//   - PingTimeout (225 s) sets the hard closeForLostPing teardown to 15 s + 225 s = 240 s
	//     (well below the 10-minute ResponseHeaderTimeout), letting large uploads through slow
	//     buffering proxies finish without tripping closeForLostPing:
	//       32 MiB (maxMaxBodyBytes) at 140 KiB/s = 234.1 s <= 240 s;
	//       8 MiB at 200 KiB/s = 41.0 s and 4 MiB at 120 KiB/s = 34.1 s finish with wide margin.
	// Scoped strictly to proxied pools (proxiedPool and relayProxiedPool); direct and mirrored
	// HTTP/2 transports keep their existing configurations unchanged.
	proxiedH2SendPingTimeout          = 15 * time.Second
	proxiedH2PingTimeout              = 225 * time.Second
	defaultProxiedSuspectQuietTimeout = 30 * time.Second
)

var poolMonotonicEpoch = time.Now()

func poolMonotonicNowNano() int64 {
	return time.Since(poolMonotonicEpoch).Nanoseconds() + 1
}

// proxiedHTTP2Config returns a fresh HTTP2Config for a proxied transport pool with bounded PING
// health checks enabled, preserving any receive-window settings from base (for example
// relayHTTP2Config).
func proxiedHTTP2Config(base *http.HTTP2Config) *http.HTTP2Config {
	var cfg http.HTTP2Config
	if base != nil {
		cfg = *base
	}
	cfg.SendPingTimeout = proxiedH2SendPingTimeout
	cfg.PingTimeout = proxiedH2PingTimeout
	return &cfg
}

// proxyPoolKey uniquely identifies one normalized (proxy endpoint, credentials, canonical target
// host:port) tuple. Structural equality compares every field directly, avoiding delimiter
// ambiguity. Including the canonical target host:port ensures each entry tracks lastReadAt for a
// single upstream authority so a live target on the same proxy never masks a silent drop on
// another target, and evicting a suspect or failed target entry leaves healthy sibling targets on
// the same proxy undisturbed.
type proxyPoolKey struct {
	kind     string
	host     string
	port     int
	hasAuth  bool
	username string
	password string
	target   string
}

// String redacts every field so accidental formatting never leaks proxy hosts, credentials, or targets.
func (proxyPoolKey) String() string { return "[redacted-proxy]" }

// GoString redacts every field so accidental %#v formatting never leaks proxy hosts, credentials, or targets.
func (proxyPoolKey) GoString() string { return "proxyPoolKey{redacted}" }

// canonicalTargetHostPort normalizes a target host (with optional port) and URL scheme into a
// lowercased host:port string, defaulting port to 443 for https/empty and 80 for http.
func canonicalTargetHostPort(rawHost, scheme string) string {
	rawHost = strings.TrimSpace(rawHost)
	if rawHost == "" {
		return ""
	}
	host := rawHost
	port := ""
	if h, p, err := net.SplitHostPort(rawHost); err == nil {
		host = h
		port = p
	} else {
		host = strings.TrimPrefix(strings.TrimSuffix(rawHost, "]"), "[")
	}
	host = strings.ToLower(host)
	if ip, err := netip.ParseAddr(host); err == nil {
		host = ip.String()
	}
	if port == "" {
		if strings.EqualFold(scheme, "http") {
			port = "80"
		} else {
			port = "443"
		}
	}
	return net.JoinHostPort(host, port)
}

func canonicalRequestTarget(req *http.Request) string {
	if req == nil {
		return ""
	}
	if req.URL != nil && req.URL.Host != "" {
		return canonicalTargetHostPort(req.URL.Host, req.URL.Scheme)
	}
	if req.Host != "" {
		scheme := ""
		if req.URL != nil {
			scheme = req.URL.Scheme
		}
		return canonicalTargetHostPort(req.Host, scheme)
	}
	return ""
}

func normalizedProxyKey(spec *egressSpec, target string) proxyPoolKey {
	if spec == nil {
		return proxyPoolKey{}
	}
	host := strings.ToLower(spec.host)
	if ip, err := netip.ParseAddr(spec.host); err == nil {
		host = ip.String()
	}
	key := proxyPoolKey{
		kind:   strings.ToLower(spec.kind),
		host:   host,
		port:   spec.port,
		target: canonicalTargetHostPort(target, "https"),
	}
	if spec.username != nil || spec.password != nil {
		key.hasAuth = true
		if spec.username != nil {
			key.username = *spec.username
		}
		if spec.password != nil {
			key.password = *spec.password
		}
	}
	return key
}

func (k proxyPoolKey) spec() *egressSpec {
	s := &egressSpec{
		kind: k.kind,
		host: k.host,
		port: k.port,
	}
	if k.hasAuth {
		u, p := k.username, k.password
		s.username = &u
		s.password = &p
	}
	return s
}

// proxiedTransportPool maintains a bounded LRU cache of isolated HTTP/2-capable http.Transports,
// one per normalized proxy identity. Go's bundled HTTP/2 client connection pool is keyed only by
// origin authority, so keeping one Transport per proxy key guarantees two proxies or two
// credential sets never share a multiplexed HTTP/2 tunnel while enabling HTTP/2 reuse within
// each proxy. Both entry count (maxEntries) and global idle socket count (maxIdleConns) are
// bounded across the pool.
type proxiedTransportPool struct {
	cfg                 config
	roots               *x509.CertPool
	dial                dialFunc
	http2Config         *http.HTTP2Config
	maxEntries          int
	maxIdleConns        int
	suspectQuietTimeout time.Duration
	nowNano             func() int64

	mu      sync.Mutex
	entries map[proxyPoolKey]*proxiedTransportEntry
	lru     *list.List

	// onCloseIdle, when set by a test, observes each retired or closed transport after
	// CloseIdleConnections runs on it.
	onCloseIdle func(*http.Transport)
}

type proxiedTransportEntry struct {
	key       proxyPoolKey
	transport *http.Transport
	conns     *trackedEntryConns
	elem      *list.Element
	inFlight  int64
	busySince int64
	evicted   bool
}

// trackedEntryConns tracks the live TCP connections opened by one per-proxy transport so retiring
// an evicted entry closes any socket that slipped past net/http's CloseIdleConnections (for
// example when a cancelled request context returns from http2's transportResponseBody.Close
// microseconds before forgetStreamID runs, or when a detached dial finishes after eviction),
// provides an exact open-socket count for enforcing the pool's global idle connection ceiling,
// and records the latest monotonic timestamp at which any tracked connection read bytes.
type trackedEntryConns struct {
	mu         sync.Mutex
	retired    bool
	open       map[*trackedPoolConn]struct{}
	openCount  atomic.Int64
	lastReadAt atomic.Int64
	nowNano    func() int64
}

func newTrackedEntryConns(nowNano func() int64) *trackedEntryConns {
	if nowNano == nil {
		nowNano = poolMonotonicNowNano
	}
	return &trackedEntryConns{
		open:    make(map[*trackedPoolConn]struct{}),
		nowNano: nowNano,
	}
}

func (tc *trackedEntryConns) count() int64 {
	return tc.openCount.Load()
}

func (tc *trackedEntryConns) recordRead(ns int64) {
	for {
		cur := tc.lastReadAt.Load()
		if ns <= cur {
			return
		}
		if tc.lastReadAt.CompareAndSwap(cur, ns) {
			return
		}
	}
}

func (tc *trackedEntryConns) lastReadNano() int64 {
	return tc.lastReadAt.Load()
}

func (tc *trackedEntryConns) wrapDial(base dialFunc) dialFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := base(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		wrapped := &trackedPoolConn{Conn: conn, tc: tc}
		tc.mu.Lock()
		if tc.retired {
			tc.mu.Unlock()
			_ = conn.Close()
			return nil, net.ErrClosed
		}
		tc.open[wrapped] = struct{}{}
		tc.openCount.Store(int64(len(tc.open)))
		tc.mu.Unlock()
		tc.recordRead(tc.nowNano())
		return wrapped, nil
	}
}

func (tc *trackedEntryConns) remove(c *trackedPoolConn) {
	tc.mu.Lock()
	delete(tc.open, c)
	tc.openCount.Store(int64(len(tc.open)))
	tc.mu.Unlock()
}

func (tc *trackedEntryConns) retire() {
	tc.mu.Lock()
	tc.retired = true
	remaining := make([]*trackedPoolConn, 0, len(tc.open))
	for c := range tc.open {
		remaining = append(remaining, c)
	}
	clear(tc.open)
	tc.openCount.Store(0)
	tc.mu.Unlock()
	for _, c := range remaining {
		_ = c.Close()
	}
}

type trackedPoolConn struct {
	net.Conn
	tc   *trackedEntryConns
	once sync.Once
}

func (c *trackedPoolConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.tc.recordRead(c.tc.nowNano())
	}
	return n, err
}

func (c *trackedPoolConn) Close() error {
	c.once.Do(func() {
		c.tc.remove(c)
	})
	return c.Conn.Close()
}

func newProxiedTransportPool(cfg config, roots *x509.CertPool, dial dialFunc, http2Config *http.HTTP2Config, maxEntries, maxIdleConns int) *proxiedTransportPool {
	if dial == nil {
		dial = accountDialer(cfg).DialContext
	}
	if http2Config == nil {
		http2Config = proxiedHTTP2Config(nil)
	}
	if maxEntries <= 0 {
		maxEntries = defaultProxiedPoolMaxEntries
	}
	if maxIdleConns <= 0 {
		maxIdleConns = defaultProxiedPoolMaxIdleConns
	}
	return &proxiedTransportPool{
		cfg:                 cfg,
		roots:               roots,
		dial:                dial,
		http2Config:         http2Config,
		maxEntries:          maxEntries,
		maxIdleConns:        maxIdleConns,
		suspectQuietTimeout: defaultProxiedSuspectQuietTimeout,
		nowNano:             poolMonotonicNowNano,
		entries:             make(map[proxyPoolKey]*proxiedTransportEntry),
		lru:                 list.New(),
	}
}

func (p *proxiedTransportPool) now() int64 {
	if p.nowNano != nil {
		return p.nowNano()
	}
	return poolMonotonicNowNano()
}

func (p *proxiedTransportPool) newEntryTransport(key proxyPoolKey) *http.Transport {
	tr, _ := p.newTrackedEntryTransport(key)
	return tr
}

func (p *proxiedTransportPool) newTrackedEntryTransport(key proxyPoolKey) (*http.Transport, *trackedEntryConns) {
	conns := newTrackedEntryConns(p.now)
	entryDial := conns.wrapDial(p.dial)
	tr := newTransport(p.cfg, p.roots, entryDial, true)
	maxIdle := proxiedMaxIdleConns
	if p.maxIdleConns > 0 && maxIdle > p.maxIdleConns {
		maxIdle = p.maxIdleConns
	}
	maxIdlePerHost := proxiedMaxIdleConnsPerHost
	if maxIdlePerHost > maxIdle {
		maxIdlePerHost = maxIdle
	}
	tr.MaxIdleConns = maxIdle
	tr.MaxIdleConnsPerHost = maxIdlePerHost
	if p.http2Config != nil {
		h2 := *p.http2Config
		tr.HTTP2 = &h2
	}
	proxySpec := key.spec()
	tr.Proxy = func(req *http.Request) (*url.URL, error) {
		if req != nil {
			if reqSpec, _ := req.Context().Value(proxyContextKey{}).(*egressSpec); reqSpec != nil {
				if normalizedProxyKey(reqSpec, canonicalRequestTarget(req)) != key {
					return nil, errProxyConnect
				}
			}
		}
		return proxySpec.proxyURL(), nil
	}
	if key.kind == "https" {
		tr.DialTLSContext = httpsProxyDialTLS(p.cfg, p.roots, entryDial)
	}
	return tr, conns
}

// httpsProxyDialTLS establishes the outer TLS hop to an https proxy with ALPN restricted to
// HTTP/1.1. Go's net/http Transport writes HTTP/1.1 CONNECT on the outer proxy hop while
// sharing Transport.TLSClientConfig with the inner origin handshake; restricting the outer
// handshake to http/1.1 prevents an h2-capable https proxy from negotiating HTTP/2 on the outer
// hop while still letting Transport.TLSClientConfig negotiate HTTP/2 with the origin inside the
// tunnel.
func httpsProxyDialTLS(cfg config, roots *x509.CertPool, dial dialFunc) dialFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		rawConn, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			_ = rawConn.Close()
			return nil, err
		}
		tlsConn := tls.Client(rawConn, &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    roots,
			ServerName: host,
			NextProtos: []string{"http/1.1"},
		})
		hsCtx := ctx
		var cancel context.CancelFunc
		if cfg.tlsHandshakeTimeout > 0 {
			hsCtx, cancel = context.WithTimeout(ctx, cfg.tlsHandshakeTimeout)
			defer cancel()
		}
		if err := tlsConn.HandshakeContext(hsCtx); err != nil {
			_ = rawConn.Close()
			return nil, err
		}
		return tlsConn, nil
	}
}

// isSuspectLocked reports whether an entry with at least one in-flight request has gone quiet
// (zero bytes read since max(lastReadAt, busySince)) for at least suspectQuietTimeout. Idle
// entries (inFlight == 0) are never considered suspect so normal keep-alive reuse up to
// IdleConnTimeout is preserved. Caller must hold p.mu.
func (p *proxiedTransportPool) isSuspectLocked(e *proxiedTransportEntry, now int64) bool {
	if e.inFlight == 0 || p.suspectQuietTimeout <= 0 {
		return false
	}
	quietStart := e.busySince
	if lastRead := e.conns.lastReadNano(); lastRead > quietStart {
		quietStart = lastRead
	}
	return now-quietStart >= int64(p.suspectQuietTimeout)
}

func (p *proxiedTransportPool) acquire(spec *egressSpec, target string) *proxiedTransportEntry {
	key := normalizedProxyKey(spec, target)
	now := p.now()
	var evictedIdle *proxiedTransportEntry

	p.mu.Lock()
	if e := p.entries[key]; e != nil {
		if !p.isSuspectLocked(e, now) {
			p.lru.MoveToFront(e.elem)
			if e.inFlight == 0 {
				e.busySince = now
			}
			e.inFlight++
			p.mu.Unlock()
			return e
		}
		// Evict the suspect active entry from the pool map so new requests immediately dial a
		// fresh connection while existing in-flight streams on e continue undisturbed until they
		// complete or hit their own timeout / PING teardown.
		delete(p.entries, key)
		if e.elem != nil {
			p.lru.Remove(e.elem)
			e.elem = nil
		}
		e.evicted = true
	}
	if len(p.entries) >= p.maxEntries {
		victim := p.selectEvictionVictimLocked()
		if victim != nil {
			delete(p.entries, victim.key)
			if victim.elem != nil {
				p.lru.Remove(victim.elem)
				victim.elem = nil
			}
			victim.evicted = true
			if victim.inFlight == 0 {
				evictedIdle = victim
			}
		}
	}
	tr, conns := p.newTrackedEntryTransport(key)
	entry := &proxiedTransportEntry{
		key:       key,
		transport: tr,
		conns:     conns,
		inFlight:  1,
		busySince: now,
	}
	entry.elem = p.lru.PushFront(entry)
	p.entries[key] = entry
	p.mu.Unlock()

	// Retire evicted idle entries outside p.mu so network/transport locks never contend on the pool mutex.
	if evictedIdle != nil {
		p.retireEntry(evictedIdle)
	}
	return entry
}

// selectEvictionVictimLocked picks the least-recently-used idle entry so active streams stay
// cached for multiplexing and evicted idle transports reclaim sockets immediately. When every
// cached entry has an in-flight request, it falls back to the overall least-recently-used entry,
// whose idle connections close as soon as its last in-flight request finishes.
func (p *proxiedTransportPool) selectEvictionVictimLocked() *proxiedTransportEntry {
	for elem := p.lru.Back(); elem != nil; elem = elem.Prev() {
		entry := elem.Value.(*proxiedTransportEntry)
		if entry.inFlight == 0 {
			return entry
		}
	}
	if back := p.lru.Back(); back != nil {
		return back.Value.(*proxiedTransportEntry)
	}
	return nil
}

// enforceGlobalIdleCapLocked retires least-recently-used idle entries whenever total open sockets
// across all idle entries exceed p.maxIdleConns. Caller must hold p.mu; returned entries must be
// retired after releasing p.mu.
func (p *proxiedTransportPool) enforceGlobalIdleCapLocked() []*proxiedTransportEntry {
	if p.maxIdleConns <= 0 {
		return nil
	}
	totalIdle := 0
	for _, e := range p.entries {
		if e.inFlight == 0 {
			totalIdle += int(e.conns.count())
		}
	}
	if totalIdle <= p.maxIdleConns {
		return nil
	}
	var retire []*proxiedTransportEntry
	for elem := p.lru.Back(); elem != nil && totalIdle > p.maxIdleConns; {
		prev := elem.Prev()
		victim := elem.Value.(*proxiedTransportEntry)
		if victim.inFlight == 0 {
			n := int(victim.conns.count())
			if n > 0 {
				delete(p.entries, victim.key)
				p.lru.Remove(elem)
				victim.elem = nil
				victim.evicted = true
				retire = append(retire, victim)
				totalIdle -= n
			}
		}
		elem = prev
	}
	return retire
}

func (p *proxiedTransportPool) release(entry *proxiedTransportEntry) {
	var retire []*proxiedTransportEntry
	p.mu.Lock()
	entry.inFlight--
	if entry.evicted && entry.inFlight == 0 {
		retire = append(retire, entry)
	} else if entry.inFlight == 0 {
		retire = p.enforceGlobalIdleCapLocked()
	}
	p.mu.Unlock()
	for _, victim := range retire {
		p.retireEntry(victim)
	}
}

// evictAndRelease handles a pre-header RoundTrip failure (timeout, cancellation, or transport
// error before response headers arrived): if entry is still the pool's current entry for its key,
// it is removed from the pool and marked evicted so the next request dials a fresh connection
// immediately instead of queuing behind a silently blackholed HTTP/2 connection. Any healthy
// concurrent streams already open on entry continue undisturbed, and entry retires (closing its
// idle sockets) as soon as its inFlight count reaches zero.
func (p *proxiedTransportPool) evictAndRelease(entry *proxiedTransportEntry) {
	var retire []*proxiedTransportEntry
	p.mu.Lock()
	if !entry.evicted && p.entries[entry.key] == entry {
		delete(p.entries, entry.key)
		if entry.elem != nil {
			p.lru.Remove(entry.elem)
			entry.elem = nil
		}
		entry.evicted = true
	}
	entry.inFlight--
	if entry.evicted && entry.inFlight == 0 {
		retire = append(retire, entry)
	}
	p.mu.Unlock()
	for _, victim := range retire {
		p.retireEntry(victim)
	}
}

func (p *proxiedTransportPool) retireEntry(entry *proxiedTransportEntry) {
	entry.transport.CloseIdleConnections()
	entry.conns.retire()
	if p.onCloseIdle != nil {
		p.onCloseIdle(entry.transport)
	}
}

func (p *proxiedTransportPool) RoundTrip(req *http.Request) (*http.Response, error) {
	spec, _ := req.Context().Value(proxyContextKey{}).(*egressSpec)
	if spec == nil {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, errProxyConnect
	}
	entry := p.acquire(spec, canonicalRequestTarget(req))
	resp, err := entry.transport.RoundTrip(req)
	if err != nil {
		p.evictAndRelease(entry)
		return resp, err
	}
	if resp == nil || resp.Body == nil || resp.Body == http.NoBody {
		p.release(entry)
		return resp, err
	}
	resp.Body = &trackedProxiedBody{
		ReadCloser: resp.Body,
		release:    func() { p.release(entry) },
	}
	return resp, nil
}

// CloseIdleConnections retires every idle cached per-proxy transport and closes idle connections
// on any cached transport that still has requests in flight without disturbing active calls.
func (p *proxiedTransportPool) CloseIdleConnections() {
	p.mu.Lock()
	var retireIdle []*proxiedTransportEntry
	var activeTransports []*http.Transport
	for key, entry := range p.entries {
		if entry.inFlight == 0 {
			delete(p.entries, key)
			if entry.elem != nil {
				p.lru.Remove(entry.elem)
				entry.elem = nil
			}
			entry.evicted = true
			retireIdle = append(retireIdle, entry)
		} else {
			activeTransports = append(activeTransports, entry.transport)
		}
	}
	p.mu.Unlock()

	for _, entry := range retireIdle {
		p.retireEntry(entry)
	}
	for _, tr := range activeTransports {
		tr.CloseIdleConnections()
		if p.onCloseIdle != nil {
			p.onCloseIdle(tr)
		}
	}
}

func (p *proxiedTransportPool) len() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.entries)
}

func (p *proxiedTransportPool) idleConns() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	total := 0
	for _, e := range p.entries {
		if e.inFlight == 0 {
			total += int(e.conns.count())
		}
	}
	return total
}

func (p *proxiedTransportPool) openConns() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	total := 0
	for _, e := range p.entries {
		total += int(e.conns.count())
	}
	return total
}

func (p *proxiedTransportPool) inFlightForKey(key proxyPoolKey) int64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	if e := p.entries[key]; e != nil {
		return e.inFlight
	}
	return 0
}

type trackedProxiedBody struct {
	io.ReadCloser
	once    sync.Once
	release func()
}

func (b *trackedProxiedBody) Close() error {
	// Close the underlying response body first so HTTP/1.1 keep-alive connections return to
	// idleConn and HTTP/2 streams are forgotten before a deferred retire runs.
	err := b.ReadCloser.Close()
	b.once.Do(b.release)
	return err
}
