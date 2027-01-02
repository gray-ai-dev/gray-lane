package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

// The front before several entries of one machine (-sets): each is a whole replica with a name, a certificate and keys of
// its own. The front reads the server name of a connection's ClientHello, which every TLS client sends in the clear, and
// passes the connection on from its first byte. It ends no TLS and holds no key.
//
//   - A replica's own name (lane-3) goes to that replica alone, whatever its role: the release tool asks by it.
//   - Any other name is the one all share. It goes to the ready replica with the fewest connections, in turn when
//     several have as few. One that serves and is not ready, as after a start, gets it only while none is. Only a connection that could not be made at all is tried at the next replica.
//   - With no replica left to serve it, a connection for the shared name is reset. The front goes on listening, for a
//     replica that drains is still asked by its own name: a load balancer's check that only connects sees nothing of it,
//     so the check must ask for /readyz by the shared name.
//   - It listens once it has learned a name, and while one replica at least takes connections.
//
// A replica says its name and its role on /healthz, and on /readyz whether it can take new customers: its routes are warm,
// its relays connected, its slots for large bodies free (docs/design/entry-replicas.md section 13). Its certificate is not checked there: the answer decides only where
// ciphertext goes, and a client checks the certificate itself.

const (
	frontProbeEvery   = time.Second
	frontProbeTimeout = 3 * time.Second
	// The most of a ClientHello that is read for its name, and for how long. One with a post-quantum key share is under 2 KiB.
	frontHelloMost    = 64 << 10
	frontHelloTimeout = 10 * time.Second
	// A replica that could not be reached comes after all others for this long.
	frontRest = time.Second
	// The most of a /healthz answer that is read.
	frontHealthMost = 256 << 10
	// After a stop signal: how long the connections there are may take to end.
	frontDrainMost = 15 * time.Minute
)

// standing is what the front knows of a replica, the best last.
type standing int

const (
	// It takes no connection, or what answers is no entry.
	standingGone standing = iota
	// It says itself that it does not serve: it drains or stops. Its own name still reaches it.
	standingOut
	// It served, and did not answer the last probe in time: overloaded, or stuck. Used when no other is better.
	standingSilent
	// It serves, and says that it is not ready. Used when none is.
	standingUnready
	standingServing
)

func (s standing) String() string {
	return [...]string{"gone", "out", "silent", "unready", "serving"}[s]
}

type frontSet struct {
	addr string
	// Guarded by frontSets.mu. `name` stays once learned, through the replica's restarts.
	name     string
	standing standing
	active   int
	rest     time.Time
}

type frontSets struct {
	logger *slog.Logger
	probe  func(ctx context.Context, addr string) (standing, string)

	// The connections there are.
	open sync.WaitGroup

	mu   sync.Mutex
	sets []*frontSet
	next int
}

func newFrontSets(addrs []string, logger *slog.Logger) *frontSets {
	f := &frontSets{logger: logger, probe: probeReplica}
	for _, addr := range addrs {
		f.sets = append(f.sets, &frontSet{addr: addr})
	}
	return f
}

// errHello ends the handshake that reads a ClientHello, once it is read.
var errHello = errors.New("the ClientHello is read")

// helloConn gives crypto/tls the client's bytes to read, keeps them, and writes nothing to the client.
type helloConn struct {
	net.Conn
	read bytes.Buffer
	// The client ended, was too slow, or sent more than a ClientHello may hold.
	short bool
}

func (c *helloConn) Read(p []byte) (int, error) {
	left := frontHelloMost - c.read.Len()
	if left <= 0 {
		c.short = true
		return 0, io.ErrUnexpectedEOF
	}
	n, err := c.Conn.Read(p[:min(len(p), left)])
	c.read.Write(p[:n])
	c.short = err != nil
	return n, err
}

func (c *helloConn) Write(p []byte) (int, error) { return len(p), nil }

// serverNameOf reads the client's ClientHello: the name in it, "" without one, every byte that was read, and whether the
// client was read to an end: false for one that stopped in the middle of its ClientHello, whose name nobody knows.
func serverNameOf(client net.Conn) (string, []byte, bool) {
	_ = client.SetReadDeadline(time.Now().Add(frontHelloTimeout))
	defer func() { _ = client.SetReadDeadline(time.Time{}) }()
	name := ""
	conn := &helloConn{Conn: client}
	_ = tls.Server(conn, &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		name = strings.ToLower(hello.ServerName)
		return nil, errHello
	}}).Handshake()
	return name, conn.read.Bytes(), !conn.short
}

// replicaNumber is the number in a replica's name: the last digits of its first label.
var replicaNumber = regexp.MustCompile(`^([^.]*?)[0-9]+([^0-9.]*)(\..*)$`)

// sameKind reports whether a and b are two replicas' names of one pattern (lane-1.example and lane-4.example).
func sameKind(a, b string) bool {
	x, y := replicaNumber.FindStringSubmatch(a), replicaNumber.FindStringSubmatch(b)
	return x != nil && y != nil && x[1] == y[1] && x[2] == y[2] && x[3] == y[3]
}

// take chooses the replica of a connection that names `name`, counting the connection, or nil. `not` are the replicas that
// this connection could not reach.
func (f *frontSets) take(name string, not map[*frontSet]bool, now time.Time) *frontSet {
	f.mu.Lock()
	defer f.mu.Unlock()
	named, owned := (*frontSet)(nil), false
	for _, s := range f.sets {
		if s.name == "" || name == "" {
			continue
		}
		if s.name == name {
			if named != nil {
				// Two say they are this one: neither is believed.
				return nil
			}
			named, owned = s, true
		} else if sameKind(s.name, name) {
			owned = true
		}
	}
	if owned {
		if named == nil || not[named] {
			return nil
		}
		named.active++
		return named
	}
	var best *frontSet
	better := func(s *frontSet) bool {
		if resting := now.Before(s.rest); resting != now.Before(best.rest) {
			return !resting
		}
		if s.standing != best.standing {
			return s.standing > best.standing
		}
		return s.active < best.active
	}
	f.next++
	for i := range f.sets {
		s := f.sets[(f.next+i)%len(f.sets)]
		if !not[s] && s.standing > standingOut && (best == nil || better(s)) {
			best = s
		}
	}
	if best != nil {
		best.active++
	}
	return best
}

func (f *frontSets) leave(s *frontSet) {
	f.mu.Lock()
	s.active--
	f.mu.Unlock()
}

// dial connects to the replica a connection is for. The next one is tried only when no connection was made.
func (f *frontSets) dial(name string) (*net.TCPConn, *frontSet) {
	not := map[*frontSet]bool{}
	for {
		s := f.take(name, not, time.Now())
		if s == nil {
			return nil, nil
		}
		conn, err := net.DialTimeout("tcp", s.addr, frontDialTimeout)
		if err == nil {
			return conn.(*net.TCPConn), s
		}
		f.mu.Lock()
		s.active--
		s.rest = time.Now().Add(frontRest)
		f.mu.Unlock()
		not[s] = true
	}
}

// serve passes one client on; `join` is what the front does with a connection and its replica's (front.go, front_observe.go).
func (f *frontSets) serve(client *net.TCPConn, join func(client, lane *net.TCPConn)) {
	name, read, whole := serverNameOf(client)
	if !whole {
		reset(client)
		return
	}
	lane, s := f.dial(name)
	if s == nil {
		reset(client)
		return
	}
	defer f.leave(s)
	if _, err := lane.Write(read); err != nil {
		reset(lane)
		reset(client)
		return
	}
	join(client, lane)
}

// probeAll asks every replica at once and reports whether the front may listen: a name is known, and one of them takes
// connections.
func (f *frontSets) probeAll(ctx context.Context) bool {
	var asked sync.WaitGroup
	for _, s := range f.sets {
		asked.Go(func() {
			probeCtx, cancel := context.WithTimeout(ctx, frontProbeTimeout)
			defer cancel()
			now, name := f.probe(probeCtx, s.addr)
			f.learned(s, now, name)
		})
	}
	asked.Wait()
	f.mu.Lock()
	defer f.mu.Unlock()
	named, answering := false, false
	for _, s := range f.sets {
		named = named || s.name != ""
		answering = answering || s.standing != standingGone
	}
	return named && answering
}

func (f *frontSets) learned(s *frontSet, now standing, name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if now == standingSilent && name == "" && s.standing < standingSilent {
		// One that said it stops, or never served: silence does not make it better than that. With a name it said just now
		// that it serves, and only whether it is ready did not come in time.
		now = standingOut
	}
	if s.standing == now && (name == "" || name == s.name) {
		return
	}
	s.standing = now
	if name != "" {
		s.name = name
	}
	twice := 0
	for _, other := range f.sets {
		if s.name != "" && other.name == s.name {
			twice++
		}
	}
	level := slog.LevelInfo
	if now != standingServing || twice > 1 {
		level = slog.LevelWarn
	}
	f.logger.Log(context.Background(), level, peerlinkFrontSetEvent, slog.String("set", s.addr), slog.String("name", s.name), slog.String("standing", now.String()), slog.Bool("name_twice", twice > 1))
}

// probeReplica asks a replica's /healthz for its role and its name, and one that serves whether it is ready, on the same
// connection.
func probeReplica(ctx context.Context, addr string) (standing, string) {
	// See the file comment: nothing is trusted for these answers.
	transport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	defer transport.CloseIdleConnections()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Transport: transport}
	// get is the answer's status and body, or no status and what it means that there is none.
	get := func(path string) (int, []byte, standing) {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+addr+path, nil)
		if err != nil {
			return 0, nil, standingGone
		}
		answer, err := client.Do(request)
		var body []byte
		if err == nil {
			body, err = io.ReadAll(io.LimitReader(answer.Body, frontHealthMost))
			_ = answer.Body.Close()
		}
		switch {
		case err == nil:
			return answer.StatusCode, body, standingOut
		case ctx.Err() != nil:
			return 0, nil, standingSilent
		}
		return 0, nil, standingGone
	}
	status, body, none := get("/healthz")
	if status == 0 {
		return none, ""
	}
	var health struct {
		Replica *struct {
			Origin string `json:"origin"`
			Role   string `json:"role"`
		} `json:"replica"`
	}
	if json.Unmarshal(body, &health) != nil || health.Replica == nil {
		// The entrypoint's 503 after its workerd ended, for one: somebody is there, and nobody serves.
		return standingOut, ""
	}
	name := ""
	if origin, err := url.Parse(health.Replica.Origin); err == nil {
		name = strings.ToLower(origin.Hostname())
	}
	if status != http.StatusOK || health.Replica.Role != "serving" {
		return standingOut, name
	}
	switch ready, _, none := get("/readyz"); ready {
	case 0:
		return none, name
	case http.StatusOK:
		return standingServing, name
	default:
		return standingUnready, name
	}
}

// run serves `open`'s listener while probeAll says so, and closes it while it does not. Connections already made go on.
// It ends with ctx: no new connection then, and those there are have frontDrainMost to end.
func (f *frontSets) run(ctx context.Context, open func() (net.Listener, error), join func(client, lane *net.TCPConn)) error {
	var l net.Listener
	var served chan error
	shut := func() {
		if l != nil {
			_ = l.Close()
			<-served
			l = nil
		}
	}
	defer func() {
		shut()
		ended := make(chan struct{})
		go func() {
			f.open.Wait()
			close(ended)
		}()
		select {
		case <-ended:
		case <-time.After(frontDrainMost):
		}
	}()
	tick := time.NewTicker(frontProbeEvery)
	defer tick.Stop()
	for {
		if answering := f.probeAll(ctx); ctx.Err() != nil {
			return nil
		} else if !answering {
			if l != nil {
				f.logger.Warn(peerlinkFrontListenEvent, slog.Bool("open", false))
			}
			shut()
		} else if l == nil {
			opened, err := open()
			if err != nil {
				return err
			}
			l, served = opened, make(chan error, 1)
			// Counted before the loop goes on: once it ended, the wait for them meets no new one.
			go func() {
				served <- acceptFront(opened, func(c *net.TCPConn) { f.open.Go(func() { f.serve(c, join) }) }, f.logger)
			}()
			f.logger.Info(peerlinkFrontListenEvent, slog.Bool("open", true))
		}
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
	}
}
