package main

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/hashicorp/yamux"
)

// The entry role (§3.1-§3.7): sessions attached by stack VMs through the lane, streams opened on them for egress's
// CONNECT and the lane's tunnels. It holds no pin: egress verifies the inner TLS (O2) and tells peerlink which
// session to condemn (§3.5, O6).

const connectSuffix = ".peer.gray.invalid:443"

type streamSession interface {
	Open() (net.Conn, error)
	IsClosed() bool
	Close() error
}

type entrySession struct {
	id, relay, keyset string
	opened            time.Time
	pinned            bool        // guarded by entry.mu
	cosigned          bool        // guarded by entry.mu; verified LANE_BRIDGE_KEY_SEED co-signature
	issuedMS          int64       // guarded by entry.mu; non-decreasing on pinned/co-signed same-session redial
	dropped           bool        // guarded by entry.mu
	cancelFn          func()      // guarded by entry.mu; closes an in-progress attach handshake
	unverifiedTimer   *time.Timer // guarded by entry.mu; bounds total unverified lifetime from opened
	mux               streamSession
	streams           atomic.Int64
}

type tunnelPhase uint32

const (
	tunnelHandshaking tunnelPhase = iota
	tunnelActive
)

type entryTunnel struct {
	id                   uint64
	relay                string
	pool                 tunnelPool
	streamOpenedAt       atomic.Pointer[time.Time] // set once openStream + websocket.Accept succeed
	phase                atomic.Uint32
	clientBytes          atomic.Int64
	vmBytes              atomic.Int64
	lastActivityOffsetNs atomic.Int64 // monotonic elapsed ns since streamOpenedAt of last forwarded byte
	released             bool         // guarded by entry.mu

	closeMu sync.Mutex
	closed  bool
	closeFn func()
}

func (t *entryTunnel) setCloseFn(fn func()) bool {
	t.closeMu.Lock()
	if t.closed {
		t.closeMu.Unlock()
		fn()
		return false
	}
	t.closeFn = fn
	t.closeMu.Unlock()
	return true
}

func (t *entryTunnel) close() {
	t.closeMu.Lock()
	if t.closed {
		t.closeMu.Unlock()
		return
	}
	t.closed = true
	fn := t.closeFn
	t.closeMu.Unlock()
	if fn != nil {
		fn()
	}
}

func (t *entryTunnel) noteIO(fromClient bool, n int, now time.Time) {
	if n <= 0 {
		return
	}
	if opened := t.streamOpenedAt.Load(); opened != nil {
		if elapsed := now.Sub(*opened).Nanoseconds(); elapsed > 0 {
			t.lastActivityOffsetNs.Store(elapsed)
		}
	}
	if fromClient {
		t.clientBytes.Add(int64(n))
	} else {
		t.vmBytes.Add(int64(n))
	}
	if t.phase.Load() == uint32(tunnelHandshaking) && t.clientBytes.Load() > 0 && t.vmBytes.Load() > 0 {
		t.phase.CompareAndSwap(uint32(tunnelHandshaking), uint32(tunnelActive))
	}
}

func (s *entrySession) tryAcquireStream(limit int64) bool {
	for {
		cur := s.streams.Load()
		if cur >= limit {
			return false
		}
		if s.streams.CompareAndSwap(cur, cur+1) {
			return true
		}
	}
}

type entry struct {
	cfg    config
	now    func() time.Time
	logger *slog.Logger

	mu                 sync.Mutex
	sessions           map[string]*entrySession // by id
	tunnels            map[string]int           // open tunnels by relay (all pools)
	authTunnels        map[string]int           // open authenticated-ticket tunnels by relay
	publicTunnels      map[string]int           // open split public/legacy tunnels by relay
	activeTunnels      map[uint64]*entryTunnel  // live/handshaking tunnels by id
	totalTunnels       int                      // total open tunnels across all relays
	totalAuthTunnels   int                      // total open authenticated-ticket tunnels
	totalPublicTunnels int                      // total open split public/legacy tunnels
	nextTunnelID       uint64                   // monotonic tunnel id
	next               uint64                   // round robin
}

func newEntry(cfg config) *entry {
	return &entry{
		cfg:           cfg,
		now:           time.Now,
		logger:        newPeerlinkSlog(os.Stderr, time.Now),
		sessions:      map[string]*entrySession{},
		tunnels:       map[string]int{},
		authTunnels:   map[string]int{},
		publicTunnels: map[string]int{},
		activeTunnels: map[uint64]*entryTunnel{},
	}
}

func (e *entry) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/attach", e.serveAttach)
	mux.HandleFunc("GET /v1/tunnel", e.serveTunnel)
	mux.HandleFunc("GET /v1/sessions", e.serveSessions)
	mux.HandleFunc("POST /v1/sessions/{id}/promote", e.servePromote)
	mux.HandleFunc("DELETE /v1/sessions/{id}", e.serveDelete)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			e.serveConnect(w, r)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// reserve enters a session into the table under the caps of §3.5, before the WebSocket is accepted, so two
// attaches never both pass a cap. Three session budgets are isolated from each other:
//   - pinned (attested): capped by maxSessionsPerKeyset and maxSessions; counts only pinned sessions so
//     co-signed-but-unattested sessions can never crowd out attested VMs.
//   - co-signed unverified: capped per (relay, keyset) (maxSessionsPerKeyset), per relay across all keysets
//     (maxCosignedUnverifiedPerRelay), and globally (maxCosignedUnverifiedSessions); preempts unsigned
//     unverified sessions of that relay.
//   - legacy unsigned unverified: capped by maxUnverifiedPerKeyset, maxUnverifiedPerRelay, maxUnverifiedSessions;
//     stalled unhandshaken sockets older than attachHandshakeGrace are preempted when full.
//
// Redial replacement rules:
//   - An unsigned unverified attach may replace only an existing unsigned unverified session of the same
//     (relay, keyset) carrying an equal non-zero issuedMS (the lane already verified signature equality);
//     it never replaces a pinned or co-signed session.
//   - When replacing a pinned or co-signed session, a redial must keep the same (relay, keyset), never
//     downgrade pinned to unverified, and carry a non-decreasing issuedMS (equal or greater; strictly older refused).
//   - A pinned or co-signed attach always replaces an unsigned unverified session (blocking session-id squatting).
func (e *entry) reserve(a attachHeader) (*entrySession, int, string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()
	reserved := a.pinned || a.cosigned
	old := e.sessions[a.session]
	if old != nil {
		if !reserved {
			if old.pinned || old.cosigned || old.relay != a.relay || old.keyset != a.keyset || old.issuedMS == 0 || a.issuedMS != old.issuedMS {
				return nil, http.StatusConflict, codeAttachConflict
			}
		} else if old.pinned || old.cosigned {
			if old.relay != a.relay || old.keyset != a.keyset || (old.pinned && !a.pinned) {
				return nil, http.StatusConflict, codeAttachConflict
			}
			if old.issuedMS > 0 && (a.issuedMS == 0 || a.issuedMS < old.issuedMS) {
				return nil, http.StatusConflict, codeAttachConflict
			}
		}
	}
	count := func() (pinnedKeyset, pinnedTotal, cosignedKeyset, cosignedRelay, cosignedTotal, unverifiedKeyset, unverifiedRelay, unverifiedTotal int) {
		for _, s := range e.sessions {
			if s == old {
				continue
			}
			if s.pinned {
				pinnedTotal++
				if s.relay == a.relay && s.keyset == a.keyset {
					pinnedKeyset++
					cosignedKeyset++
				}
			} else if s.cosigned {
				cosignedTotal++
				if s.relay == a.relay {
					cosignedRelay++
					if s.keyset == a.keyset {
						cosignedKeyset++
					}
				}
			} else {
				unverifiedTotal++
				if s.relay == a.relay {
					unverifiedRelay++
					if s.keyset == a.keyset {
						unverifiedKeyset++
					}
				}
			}
		}
		return
	}
	preemptStalledHandshake := func(scope string) bool {
		var victim *entrySession
		for _, s := range e.sessions {
			if s == old || s.pinned || s.cosigned || s.mux != nil {
				continue
			}
			if scope == "keyset" && (s.relay != a.relay || s.keyset != a.keyset) {
				continue
			}
			if scope == "relay" && s.relay != a.relay {
				continue
			}
			if now.Sub(s.opened) < e.cfg.attachHandshakeGrace {
				continue
			}
			if victim == nil || s.opened.Before(victim.opened) {
				victim = s
			}
		}
		if victim == nil {
			return false
		}
		e.dropLocked(victim)
		return true
	}

	pinnedKeyset, pinnedTotal, cosignedKeyset, cosignedRelay, cosignedTotal, unverifiedKeyset, unverifiedRelay, unverifiedTotal := count()
	if a.pinned {
		if pinnedKeyset >= e.cfg.maxSessionsPerKeyset || pinnedTotal >= e.cfg.maxSessions {
			return nil, http.StatusTooManyRequests, codeAttachBusy
		}
	} else if a.cosigned {
		if cosignedKeyset >= e.cfg.maxSessionsPerKeyset ||
			cosignedRelay >= e.cfg.maxCosignedUnverifiedPerRelay ||
			cosignedTotal >= e.cfg.maxCosignedUnverifiedSessions {
			return nil, http.StatusTooManyRequests, codeAttachBusy
		}
	} else {
		if unverifiedKeyset >= e.cfg.maxUnverifiedPerKeyset {
			if preemptStalledHandshake("keyset") {
				pinnedKeyset, pinnedTotal, cosignedKeyset, cosignedRelay, cosignedTotal, unverifiedKeyset, unverifiedRelay, unverifiedTotal = count()
			}
		}
		if unverifiedRelay >= e.cfg.maxUnverifiedPerRelay {
			if preemptStalledHandshake("relay") {
				pinnedKeyset, pinnedTotal, cosignedKeyset, cosignedRelay, cosignedTotal, unverifiedKeyset, unverifiedRelay, unverifiedTotal = count()
			}
		}
		if unverifiedTotal >= e.cfg.maxUnverifiedSessions {
			if preemptStalledHandshake("global") {
				pinnedKeyset, pinnedTotal, cosignedKeyset, cosignedRelay, cosignedTotal, unverifiedKeyset, unverifiedRelay, unverifiedTotal = count()
			}
		}
		if unverifiedKeyset >= e.cfg.maxUnverifiedPerKeyset ||
			unverifiedRelay >= e.cfg.maxUnverifiedPerRelay ||
			unverifiedTotal >= e.cfg.maxUnverifiedSessions {
			return nil, http.StatusTooManyRequests, codeAttachBusy
		}
	}
	if old != nil {
		// The VM redials a slot only after its session ended on its side; the old one here is a leftover.
		e.dropLocked(old)
	}
	if a.cosigned {
		var victims []*entrySession
		for _, s := range e.sessions {
			if s.relay == a.relay && !s.pinned && !s.cosigned {
				victims = append(victims, s)
			}
		}
		for _, victim := range victims {
			e.dropLocked(victim)
		}
	}
	s := &entrySession{
		id:       a.session,
		relay:    a.relay,
		keyset:   a.keyset,
		opened:   now,
		pinned:   a.pinned,
		cosigned: a.cosigned,
		issuedMS: a.issuedMS,
	}
	e.sessions[s.id] = s
	return s, 0, ""
}

func (e *entry) dropLocked(s *entrySession) {
	s.dropped = true
	if s.unverifiedTimer != nil {
		s.unverifiedTimer.Stop()
		s.unverifiedTimer = nil
	}
	if e.sessions[s.id] == s {
		delete(e.sessions, s.id)
	}
	if s.mux != nil {
		mux := s.mux
		go func() { _ = mux.Close() }()
	} else if s.cancelFn != nil {
		cancel := s.cancelFn
		s.cancelFn = nil
		go cancel()
	}
}

func (e *entry) drop(s *entrySession) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.dropLocked(s)
}

// handshakeYamux verifies that an unverified attach peer actually speaks yamux within timeout before the session
// is exposed in /v1/sessions, so a silent or non-yamux WebSocket cannot squat on an unverified slot.
func handshakeYamux(session *yamux.Session, timeout time.Duration) error {
	done := make(chan error, 1)
	go func() {
		_, err := session.Ping()
		done <- err
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case err := <-done:
		return err
	case <-timer.C:
		_ = session.Close()
		<-done
		return context.DeadlineExceeded
	case <-session.CloseChan():
		<-done
		return io.EOF
	}
}

// serveAttach is the lane's hand-over of a VM's attach (§3.5). The lane has made its checks and says pinned or
// unverified; peerlink holds the caps and runs the session until it ends.
func (e *entry) serveAttach(w http.ResponseWriter, r *http.Request) {
	a, ok := parseAttach(r.Header)
	if !ok {
		refuse(w, http.StatusBadRequest, codeAttachInvalid)
		return
	}
	s, status, code := e.reserve(a)
	if s == nil {
		refuse(w, status, code)
		return
	}
	// The lane's fetch carries no browser Origin; the lane is the only client of this socket.
	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		e.drop(s)
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	session, err := yamux.Client(newWSConn(ctx, ws, e.cfg.maxMessage), muxConfig(e.cfg))
	if err != nil {
		e.drop(s)
		_ = ws.CloseNow()
		return
	}
	e.mu.Lock()
	if s.dropped || e.sessions[s.id] != s {
		e.mu.Unlock()
		_ = session.Close()
		return
	}
	s.cancelFn = func() { _ = session.Close() }
	e.mu.Unlock()

	if !a.pinned {
		if err := handshakeYamux(session, e.cfg.attachHandshakeTimeout); err != nil {
			e.drop(s)
			_ = session.Close()
			return
		}
	}

	// pinned is read under the lock: the lane may promote the session (servePromote) at any time from reserve on.
	// Total unverified lifetime is bounded from s.opened (including handshake time), and any timer is stopped on
	// promotion or drop.
	e.mu.Lock()
	live := !s.dropped && e.sessions[s.id] == s
	s.cancelFn = nil
	pinned := s.pinned
	expired := false
	if live {
		if !pinned {
			remaining := e.cfg.unverifiedTTL - e.now().Sub(s.opened)
			if remaining <= 0 {
				expired = true
				e.dropLocked(s)
			} else {
				s.mux = session
				s.unverifiedTimer = time.AfterFunc(remaining, func() {
					e.mu.Lock()
					defer e.mu.Unlock()
					if !s.dropped && !s.pinned {
						e.dropLocked(s)
					}
				})
			}
		} else {
			s.mux = session
		}
	}
	e.mu.Unlock()
	if !live || expired {
		_ = session.Close()
		return
	}
	startKeepalive(e.cfg, session)
	<-session.CloseChan()
	e.drop(s)
}

// pick is the session a CONNECT uses, with one of its stream slots taken (maxStreamsPerSession): the pinned
// sessions of (relay, keyset) in turn (§3.4), starting at the next one and moving on past a full one; attest mode may
// also take an unverified one, pinned first, then co-signed, then unsigned (§3.3). The code is the refusal when none
// is returned: peer_session_missing when (relay, keyset) has no session, peer_session_full when every one is full.
func (e *entry) pick(relay, keyset string, attest bool) (*entrySession, string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	var pinned, cosigned, unverified []*entrySession
	for _, s := range e.sessions {
		if s.mux == nil || s.relay != relay || s.keyset != keyset || s.mux.IsClosed() {
			continue
		}
		if s.pinned {
			pinned = append(pinned, s)
		} else if s.cosigned {
			cosigned = append(cosigned, s)
		} else {
			unverified = append(unverified, s)
		}
	}
	candidates := pinned
	if len(candidates) == 0 && attest {
		if len(cosigned) > 0 {
			candidates = cosigned
		} else {
			candidates = unverified
		}
	}
	if len(candidates) == 0 {
		return nil, codeSessionMissing
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].id < candidates[j].id })
	e.next++
	for i := range candidates {
		s := candidates[(e.next+uint64(i))%uint64(len(candidates))]
		if s.tryAcquireStream(int64(e.cfg.maxStreamsPerSession)) {
			return s, ""
		}
	}
	return nil, codeSessionFull
}

func (e *entry) logStreamOpen(s *entrySession, acked bool, d time.Duration, code string) {
	if e.logger == nil {
		return
	}
	if d < 0 {
		d = 0
	}
	if acked {
		e.logger.Info(
			peerlinkStreamOpenEvent,
			slog.String("relay_id", s.relay),
			slog.String("session", s.id),
			slog.String("keyset", s.keyset),
			slog.Bool("acked", true),
			slog.Int64("duration_ms", d.Milliseconds()),
		)
		return
	}
	e.logger.Warn(
		peerlinkStreamOpenEvent,
		slog.String("relay_id", s.relay),
		slog.String("session", s.id),
		slog.String("keyset", s.keyset),
		slog.Bool("acked", false),
		slog.Int64("duration_ms", d.Milliseconds()),
		slog.String("code", code),
	)
}

// openStream opens a stream on s and waits for the VM's ready byte (README "Interface"),
// aborting promptly if ctx is cancelled.
func (e *entry) openStream(ctx context.Context, s *entrySession) (net.Conn, string) {
	start := e.now()
	stream, err := s.mux.Open()
	if err != nil {
		e.logStreamOpen(s, false, e.now().Sub(start), codeSessionMissing)
		return nil, codeSessionMissing
	}
	stop := context.AfterFunc(ctx, func() { _ = stream.SetReadDeadline(time.Unix(1, 0)) })
	defer stop()
	_ = stream.SetReadDeadline(time.Now().Add(e.cfg.streamOpenTimeout))
	var ready [1]byte
	if _, err := io.ReadFull(stream, ready[:]); err != nil || ready[0] != readyByte {
		_ = stream.Close()
		code := codeSessionRefused
		if err == nil && ready[0] == fullByte {
			// The VM's accept backlog was full (vm.serveStream): capacity, not a fault of the hop.
			code = codeSessionFull
		}
		e.logStreamOpen(s, false, e.now().Sub(start), code)
		return nil, code
	}
	if !stop() || ctx.Err() != nil {
		_ = stream.Close()
		e.logStreamOpen(s, false, e.now().Sub(start), codeSessionRefused)
		return nil, codeSessionRefused
	}
	_ = stream.SetReadDeadline(time.Time{})
	e.logStreamOpen(s, true, e.now().Sub(start), "")
	return stream, ""
}

// serveConnect is egress's dial (§3.2): CONNECT <keyset>.peer.gray.invalid:443, then the connection is the stream.
func (e *entry) serveConnect(w http.ResponseWriter, r *http.Request) {
	keyset, ok := strings.CutSuffix(r.Host, connectSuffix)
	relays := r.Header.Values(headerRelay)
	modes := r.Header.Values(headerMode)
	attest := len(modes) == 1 && modes[0] == "attest"
	if !ok || r.RequestURI != r.Host || !validKeyset(keyset) || len(relays) != 1 || !validRelay(relays[0]) ||
		len(modes) > 1 || (len(modes) == 1 && !attest) {
		refuse(w, http.StatusBadRequest, codeConnectInvalid)
		return
	}
	s, refusal := e.pick(relays[0], keyset, attest)
	if s == nil {
		if refusal == codeSessionFull && e.logger != nil {
			e.logger.Warn(
				peerlinkStreamOpenEvent,
				slog.String("relay_id", relays[0]),
				slog.String("keyset", keyset),
				slog.Bool("acked", false),
				slog.Int64("duration_ms", 0),
				slog.String("code", refusal),
			)
		}
		refuse(w, http.StatusServiceUnavailable, refusal)
		return
	}
	defer s.streams.Add(-1)
	stream, code := e.openStream(r.Context(), s)
	if stream == nil {
		refuse(w, http.StatusServiceUnavailable, code)
		return
	}
	conn, buffered, err := http.NewResponseController(w).Hijack()
	if err != nil {
		_ = stream.Close()
		return
	}
	if _, err := conn.Write([]byte("HTTP/1.1 200 OK\r\n" + headerSession + ": " + s.id + "\r\n\r\n")); err != nil {
		_ = conn.Close()
		_ = stream.Close()
		return
	}
	pipe(&bufferedConn{Conn: conn, r: buffered.Reader}, stream)
}

func (e *entry) releaseTunnelLocked(t *entryTunnel) {
	if t == nil || t.released {
		return
	}
	t.released = true
	delete(e.activeTunnels, t.id)
	e.totalTunnels--
	if e.tunnels[t.relay]--; e.tunnels[t.relay] <= 0 {
		delete(e.tunnels, t.relay)
	}
	switch t.pool {
	case tunnelPoolAuthenticated:
		e.totalAuthTunnels--
		if e.authTunnels[t.relay]--; e.authTunnels[t.relay] <= 0 {
			delete(e.authTunnels, t.relay)
		}
	case tunnelPoolPublic:
		e.totalPublicTunnels--
		if e.publicTunnels[t.relay]--; e.publicTunnels[t.relay] <= 0 {
			delete(e.publicTunnels, t.relay)
		}
	}
}

func (e *entry) releaseTunnel(t *entryTunnel) {
	e.mu.Lock()
	e.releaseTunnelLocked(t)
	e.mu.Unlock()
}

// pickTunnelAndReserve selects a session for (relay, keyset) and atomically reserves a tunnel slot
// in the lane-designated pool (shared, public, or authenticated), avoiding any map growth for relays
// with no live session. Authenticated-ticket tunnels hold reserved capacity that public tunnels can
// neither consume nor evict; in split mode, silent zero-byte handshaking squatters in the public pool
// whose stream has been open for at least tunnelHandshakeGrace are preempted when that pool is saturated.
// In shared mode (no ticket key configured), main's behaviour is preserved with no preemption or new timeouts.
func (e *entry) pickTunnelAndReserve(relay, keyset string, pool tunnelPool) (*entrySession, *entryTunnel, int, string) {
	var evicted []*entryTunnel
	defer func() {
		for _, victim := range evicted {
			go victim.close()
		}
	}()

	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()

	var pinned []*entrySession
	var newestCosigned, newestUnsigned *entrySession
	for _, s := range e.sessions {
		if s.mux == nil || s.relay != relay || (keyset != "" && s.keyset != keyset) || s.mux.IsClosed() {
			continue
		}
		if s.pinned {
			pinned = append(pinned, s)
		} else if s.cosigned {
			if newestCosigned == nil || s.opened.After(newestCosigned.opened) {
				newestCosigned = s
			}
		} else if newestUnsigned == nil || s.opened.After(newestUnsigned.opened) {
			newestUnsigned = s
		}
	}
	var chosen *entrySession
	if len(pinned) > 0 {
		sort.Slice(pinned, func(i, j int) bool { return pinned[i].id < pinned[j].id })
		e.next++
		chosen = pinned[e.next%uint64(len(pinned))]
	} else if newestCosigned != nil {
		chosen = newestCosigned
	} else {
		chosen = newestUnsigned
	}
	if chosen == nil {
		return nil, nil, http.StatusServiceUnavailable, codeSessionMissing
	}

	preemptSilentHandshake := func(matchRelay bool) bool {
		var victim *entryTunnel
		var victimOpened time.Time
		for _, t := range e.activeTunnels {
			if t.released || t.pool != tunnelPoolPublic || t.phase.Load() != uint32(tunnelHandshaking) || t.clientBytes.Load() > 0 {
				continue
			}
			if matchRelay && t.relay != relay {
				continue
			}
			opened := t.streamOpenedAt.Load()
			if opened == nil || now.Sub(*opened) < e.cfg.tunnelHandshakeGrace {
				continue
			}
			if victim == nil || opened.Before(victimOpened) {
				victim = t
				victimOpened = *opened
			}
		}
		if victim == nil {
			return false
		}
		e.releaseTunnelLocked(victim)
		evicted = append(evicted, victim)
		return true
	}

	switch pool {
	case tunnelPoolAuthenticated:
		if e.authTunnels[relay] >= e.cfg.maxAuthTunnelsPerRelay ||
			e.totalAuthTunnels >= e.cfg.maxAuthTunnels ||
			e.tunnels[relay] >= e.cfg.maxTunnelsPerRelay ||
			e.totalTunnels >= e.cfg.maxTunnels {
			return nil, nil, http.StatusTooManyRequests, codeTunnelBusy
		}
	case tunnelPoolPublic:
		if e.publicTunnels[relay] >= e.cfg.maxPublicTunnelsPerRelay || e.tunnels[relay] >= e.cfg.maxTunnelsPerRelay {
			_ = preemptSilentHandshake(true)
		}
		if e.totalPublicTunnels >= e.cfg.maxPublicTunnels || e.totalTunnels >= e.cfg.maxTunnels {
			_ = preemptSilentHandshake(false)
		}
		if e.publicTunnels[relay] >= e.cfg.maxPublicTunnelsPerRelay ||
			e.totalPublicTunnels >= e.cfg.maxPublicTunnels ||
			e.tunnels[relay] >= e.cfg.maxTunnelsPerRelay ||
			e.totalTunnels >= e.cfg.maxTunnels {
			return nil, nil, http.StatusTooManyRequests, codeTunnelBusy
		}
	default: // tunnelPoolShared: preserve main's behaviour without preemption or new timeouts
		if e.tunnels[relay] >= e.cfg.maxTunnelsPerRelay || e.totalTunnels >= e.cfg.maxTunnels {
			return nil, nil, http.StatusTooManyRequests, codeTunnelBusy
		}
	}

	e.nextTunnelID++
	t := &entryTunnel{
		id:    e.nextTunnelID,
		relay: relay,
		pool:  pool,
	}
	t.phase.Store(uint32(tunnelHandshaking))
	e.activeTunnels[t.id] = t
	e.tunnels[relay]++
	e.totalTunnels++
	switch pool {
	case tunnelPoolAuthenticated:
		e.authTunnels[relay]++
		e.totalAuthTunnels++
	case tunnelPoolPublic:
		e.publicTunnels[relay]++
		e.totalPublicTunnels++
	}
	return chosen, t, 0, ""
}

type tunnelCopyReader struct {
	r          io.Reader
	tunnel     *entryTunnel
	fromClient bool
	now        func() time.Time
}

func (r *tunnelCopyReader) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	if n > 0 {
		r.tunnel.noteIO(r.fromClient, n, r.now())
	}
	return n, err
}

// pipeTunnel copies both ways for split-pool tunnels while enforcing handshake, idle and per-pool
// max-lifetime deadlines measured from the moment the stream and WebSocket are both open.
func pipeTunnel(wsConn, stream net.Conn, t *entryTunnel, cfg config, now func() time.Time) {
	opened := now()
	t.streamOpenedAt.Store(&opened)
	closeBoth := func() {
		_ = wsConn.Close()
		_ = stream.Close()
	}
	if !t.setCloseFn(closeBoth) {
		return
	}
	maxLifetime := cfg.publicTunnelMaxLifetime
	if t.pool == tunnelPoolAuthenticated {
		maxLifetime = cfg.authTunnelMaxLifetime
	}

	watchDone := make(chan struct{})
	watchStopped := make(chan struct{})
	go func() {
		defer close(watchStopped)
		nextWait := func() (time.Duration, bool) {
			elapsed := now().Sub(opened)
			if elapsed < 0 {
				elapsed = 0
			}
			var limit time.Duration
			if t.phase.Load() == uint32(tunnelHandshaking) {
				limit = cfg.tunnelHandshakeTimeout
			} else {
				limit = time.Duration(t.lastActivityOffsetNs.Load()) + cfg.tunnelIdleTimeout
			}
			if maxLifetime < limit {
				limit = maxLifetime
			}
			wait := limit - elapsed
			if wait <= 0 {
				return 0, true
			}
			return wait, false
		}
		wait, expired := nextWait()
		if expired {
			t.close()
			return
		}
		timer := time.NewTimer(wait)
		defer timer.Stop()
		for {
			select {
			case <-watchDone:
				return
			case <-timer.C:
				wait, expired = nextWait()
				if expired {
					t.close()
					return
				}
				timer.Reset(wait)
			}
		}
	}()

	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(stream, &tunnelCopyReader{r: wsConn, tunnel: t, fromClient: true, now: now})
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(wsConn, &tunnelCopyReader{r: stream, tunnel: t, fromClient: false, now: now})
		done <- struct{}{}
	}()
	<-done
	t.close()
	<-done
	close(watchDone)
	<-watchStopped
}

// serveTunnel is the lane's hand-over of /v1/peer/tunnel/<relay> (§5): a WebSocket piped into a stream.
func (e *entry) serveTunnel(w http.ResponseWriter, r *http.Request) {
	relays, keysets := r.Header.Values(headerRelay), r.Header.Values(headerKeyset)
	pool, poolOK := parseTunnelPool(r.Header)
	if len(relays) != 1 || !validRelay(relays[0]) || len(keysets) > 1 || (len(keysets) == 1 && !validKeyset(keysets[0])) || !poolOK {
		refuse(w, http.StatusBadRequest, codeConnectInvalid)
		return
	}
	relay, keyset := relays[0], ""
	if len(keysets) == 1 {
		keyset = keysets[0]
	}
	s, tunnel, status, code := e.pickTunnelAndReserve(relay, keyset, pool)
	if s == nil {
		refuse(w, status, code)
		return
	}
	defer e.releaseTunnel(tunnel)
	if !s.tryAcquireStream(int64(e.cfg.maxStreamsPerSession)) {
		refuse(w, http.StatusTooManyRequests, codeTunnelBusy)
		return
	}
	defer s.streams.Add(-1)
	stream, code := e.openStream(r.Context(), s)
	if stream == nil {
		// A relay's tunnel keeps the answers it was given before peer_session_full: the VM's full backlog is still a
		// refused stream here (README "GET /v1/tunnel"); only egress's CONNECT tells capacity apart.
		if code == codeSessionFull {
			code = codeSessionRefused
		}
		refuse(w, http.StatusServiceUnavailable, code)
		return
	}
	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		_ = stream.Close()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	wsConn := newWSConn(ctx, ws, e.cfg.maxMessage)
	if tunnel.pool == tunnelPoolShared {
		pipe(wsConn, stream)
		return
	}
	pipeTunnel(wsConn, stream, tunnel, e.cfg, e.now)
}

type wireSession struct {
	ID       string `json:"id"`
	Relay    string `json:"relay"`
	Keyset   string `json:"keyset"`
	State    string `json:"state"`
	OpenedMS int64  `json:"opened_ms"`
	Streams  int64  `json:"streams"`
}

const controlDeadline = 10 * time.Second

func setControlDeadlines(w http.ResponseWriter) {
	rc := http.NewResponseController(w)
	deadline := time.Now().Add(controlDeadline)
	_ = rc.SetReadDeadline(deadline)
	_ = rc.SetWriteDeadline(deadline)
}

func (e *entry) serveSessions(w http.ResponseWriter, r *http.Request) {
	setControlDeadlines(w)
	relay := r.URL.Query().Get("relay")
	e.mu.Lock()
	list := []wireSession{}
	for _, s := range e.sessions {
		if s.mux == nil || (relay != "" && s.relay != relay) {
			continue
		}
		state := "unverified"
		if s.pinned {
			state = "pinned"
		}
		list = append(list, wireSession{ID: s.id, Relay: s.relay, Keyset: s.keyset, State: state, OpenedMS: s.opened.UnixMilli(), Streams: s.streams.Load()})
	}
	e.mu.Unlock()
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"sessions": list})
}

func (e *entry) servePromote(w http.ResponseWriter, r *http.Request) {
	setControlDeadlines(w)
	id := r.PathValue("id")
	if !validSessionID(id) {
		refuse(w, http.StatusNotFound, codeSessionUnknown)
		return
	}
	e.mu.Lock()
	s := e.sessions[id]
	if s != nil {
		s.pinned = true
		if s.unverifiedTimer != nil {
			s.unverifiedTimer.Stop()
			s.unverifiedTimer = nil
		}
	}
	e.mu.Unlock()
	if s == nil {
		refuse(w, http.StatusNotFound, codeSessionUnknown)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// serveDelete condemns a session (§3.5 "A pin mismatch condemns the session, not the pin"; a refused attestation).
func (e *entry) serveDelete(w http.ResponseWriter, r *http.Request) {
	setControlDeadlines(w)
	id := r.PathValue("id")
	if !validSessionID(id) {
		refuse(w, http.StatusNotFound, codeSessionUnknown)
		return
	}
	e.mu.Lock()
	s := e.sessions[id]
	if s != nil {
		e.dropLocked(s)
	}
	e.mu.Unlock()
	if s == nil {
		refuse(w, http.StatusNotFound, codeSessionUnknown)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// bufferedConn reads what the server's reader already buffered before the connection itself.
type bufferedConn struct {
	net.Conn
	r interface {
		Buffered() int
		Read([]byte) (int, error)
	}
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	if c.r != nil && c.r.Buffered() > 0 {
		return c.r.Read(p)
	}
	return c.Conn.Read(p)
}
