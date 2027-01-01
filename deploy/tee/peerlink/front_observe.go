package main

import (
	"errors"
	"io"
	"log/slog"
	"net"
	"sync/atomic"
	"syscall"
	"time"
)

// The front with -observe: clients and workerd are joined as if the front were absent (a FIN is passed on as a FIN, a
// reset as a reset), and it counts the clients that shut down only their sending side and still take the answer. Those
// are the clients the front without -observe would cut off, so the counts are read before it is turned on.
//
// It holds ciphertext alone and tells an answer still owed by who spoke last: the client's bytes since workerd's last.
// The log has counts alone, never an address.

const (
	// More bytes than this from one side are a request, or an answer. Fewer are the end of a TLS handshake (a TLS 1.3
	// Finished with its change_cipher_spec is 80 bytes, a close_notify 24) or the last piece of a stream already read.
	frontSpokeBytes = 128
	// How often a client that ended its side is asked whether it has reset the connection since: its reads say only EOF.
	frontResetPoll = 250 * time.Millisecond
	// How often the counts are logged, zeros too: a line that is missing means a front that did not run.
	frontCountsEvery = 10 * time.Minute
	// What is read at a time from either side of an observed connection, and kept for as long as it is open.
	frontPiece = 8 << 10
	// How many connections are observed at once: anybody can open idle ones, and each costs the two pieces above beside
	// what every connection costs. One past it is passed on unobserved.
	frontObservedMost = 2000
)

// frontCounts are the counts since they were last logged. A client is counted as it ends its side, and its outcome when
// it is known, so an outcome can be on a later line than its client.
type frontCounts struct {
	connections atomic.Int64
	// Connections open now, and those of them observed: no counts since the last line.
	open, observed atomic.Int64
	// Connections passed on unobserved, past frontObservedMost. They are in none of the counts below.
	unobserved atomic.Int64
	// Clients that ended their side while an answer was owed to them; of these, those that took answer bytes after it
	// (half-closers), and those that took none and reset the connection (gone). The rest got no answer bytes.
	waiting, waitingTook, waitingReset atomic.Int64
	// Clients that ended their side at any other time; of these, those that took answer bytes after it.
	other, otherTook atomic.Int64
	// Of the clients that ended their side while waiting, and of the others: those that sent no close_notify first
	// (clientRecords), which is how a client leaves that closes its socket.
	waitingNoNotify, otherNoNotify atomic.Int64
}

func (c *frontCounts) log(logger *slog.Logger) {
	logger.Info(peerlinkFrontCountsEvent,
		slog.Int64("connections", c.connections.Swap(0)),
		slog.Int64("open", c.open.Load()),
		slog.Int64("unobserved", c.unobserved.Swap(0)),
		slog.Int64("ended_waiting", c.waiting.Swap(0)),
		slog.Int64("ended_waiting_took_answer", c.waitingTook.Swap(0)),
		slog.Int64("ended_waiting_reset", c.waitingReset.Swap(0)),
		slog.Int64("ended_other", c.other.Swap(0)),
		slog.Int64("ended_other_took_answer", c.otherTook.Swap(0)),
		slog.Int64("ended_waiting_no_notify", c.waitingNoNotify.Swap(0)),
		slog.Int64("ended_other_no_notify", c.otherNoNotify.Swap(0)),
	)
}

// logEvery logs the counts every interval until stop closes, and once more then.
func (c *frontCounts) logEvery(interval time.Duration, logger *slog.Logger, stop <-chan struct{}) {
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case <-tick.C:
			c.log(logger)
		case <-stop:
			c.log(logger)
			return
		}
	}
}

// observed is one connection's state, shared by its two directions.
type observed struct {
	// The client's bytes since workerd's last, and workerd's bytes written to the client since the client's FIN.
	asked, wrote atomic.Int64
	// How many bytes the client's kernel had acknowledged when that was last read (`ackedBytes`).
	acked atomic.Int64
	// The kernel did not say, on a connection still open.
	ackedUnread atomic.Bool
	// The client ended its side; its connection broke; workerd's did, which is no reset of the client's.
	ended, broken, cut atomic.Bool
}

// observe joins one client's connection to workerd at `to` until both have ended, and counts how the client ended it
// unless too many are observed already.
func observe(client *net.TCPConn, to string, counts *frontCounts) {
	conn, err := net.DialTimeout("tcp", to, frontDialTimeout)
	if err != nil {
		counts.connections.Add(1)
		reset(client)
		return
	}
	observeJoin(client, conn.(*net.TCPConn), counts)
}

// observeJoin is observe with workerd's side connected.
func observeJoin(client, lane *net.TCPConn, counts *frontCounts) {
	counts.connections.Add(1)
	counts.open.Add(1)
	defer counts.open.Add(-1)
	if counts.observed.Add(1) > frontObservedMost {
		counts.observed.Add(-1)
		counts.unobserved.Add(1)
		pass(client, lane)
		return
	}
	defer counts.observed.Add(-1)
	var seen observed
	laneDone, up := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(up)
		seen.up(client, lane, counts, laneDone)
	}()
	if seen.down(client, lane) {
		// Said before the client is told: a client that ends its side on workerd's end did not end it first.
		close(laneDone)
		_ = client.CloseWrite()
		_ = client.SetReadDeadline(time.Now().Add(frontLinger))
	} else {
		// One of the two is broken, and the other is told so. What the client took can be read only before its close.
		seen.readAcked(client)
		seen.cut.Store(!seen.broken.Load())
		reset(lane)
		reset(client)
		close(laneDone)
	}
	<-up
	_ = client.Close()
	_ = lane.Close()
}

// pass joins the two as observe does and counts nothing. Down, io.Copy moves the bytes inside the
// kernel, with no buffer here.
func pass(client, lane *net.TCPConn) {
	laneDone, up := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(up)
		passUp(client, lane, laneDone)
	}()
	if _, err := io.Copy(client, lane); err == nil {
		_ = client.CloseWrite()
		_ = client.SetReadDeadline(time.Now().Add(frontLinger))
	} else {
		reset(lane)
		reset(client)
	}
	close(laneDone)
	<-up
	_ = client.Close()
	_ = lane.Close()
}

// passUp passes the client's bytes to workerd, then the way the client ended.
func passUp(client, lane *net.TCPConn, laneDone <-chan struct{}) {
	if !forward(lane, client, func([]byte) {}) {
		return
	}
	_ = lane.CloseWrite()
	tick := time.NewTicker(frontResetPoll)
	defer tick.Stop()
	for {
		select {
		case <-laneDone:
			return
		case <-tick.C:
			if socketBroken(client) {
				reset(lane)
				return
			}
		}
	}
}

// forward passes the client's bytes to workerd, telling `came` of each piece, and reports whether the client ended them
// with a FIN. When the client broke, workerd is reset. When workerd did, nothing is: what it sent last, an early refusal
// of an upload for example, is still on its way down. io.Copy would not say which of the two it was.
func forward(lane, client *net.TCPConn, came func([]byte)) bool {
	buf := make([]byte, frontPiece)
	for {
		n, err := client.Read(buf)
		if n > 0 {
			came(buf[:n])
			if _, werr := lane.Write(buf[:n]); werr != nil {
				return false
			}
		}
		if errors.Is(err, io.EOF) {
			return true
		}
		if err != nil {
			reset(lane)
			return false
		}
	}
}

// down passes workerd's bytes to the client, and reports whether workerd ended them with a FIN the client can be sent.
func (s *observed) down(client, lane *net.TCPConn) bool {
	buf := make([]byte, frontPiece)
	for {
		n, err := lane.Read(buf)
		if n > 0 {
			s.asked.Store(0)
			ended := s.ended.Load()
			if _, werr := client.Write(buf[:n]); werr != nil {
				s.broken.Store(true)
				return false
			}
			if ended {
				s.wrote.Add(int64(n))
			}
		}
		if err != nil {
			return errors.Is(err, io.EOF)
		}
	}
}

// up passes the client's bytes to workerd, then the way the client ended, and counts it.
func (s *observed) up(client, lane *net.TCPConn, counts *frontCounts, laneDone <-chan struct{}) {
	var records clientRecords
	if !forward(lane, client, func(p []byte) {
		s.asked.Add(int64(len(p)))
		records.add(p)
	}) {
		return
	}
	select {
	case <-laneDone:
		// workerd ended the connection first: this is the client's answer to it.
		return
	default:
	}
	waiting := s.asked.Load() > frontSpokeBytes
	// The client's FIN acknowledged all it had taken by then.
	s.readAcked(client)
	before := s.acked.Load()
	s.ended.Store(true)
	ended, took, noNotify := &counts.other, &counts.otherTook, &counts.otherNoNotify
	if waiting {
		ended, took, noNotify = &counts.waiting, &counts.waitingTook, &counts.waitingNoNotify
	}
	ended.Add(1)
	if records.withoutNotify() {
		noNotify.Add(1)
	}
	_ = lane.CloseWrite()
	broken := s.watch(client, before, laneDone)
	if broken {
		reset(lane)
	}
	switch {
	case s.took(before):
		took.Add(1)
	case broken && waiting:
		counts.waitingReset.Add(1)
	}
}

// took reports whether the client took answer bytes after its FIN, when its kernel had acknowledged `before`. A client
// that closed its socket acknowledges none of them: its kernel answers the first with a reset. One that reads on
// acknowledges them, whatever ends its connection later. When the kernel does not say, what was written counts as taken:
// in doubt the counts speak against cutting clients off.
func (s *observed) took(before int64) bool {
	if !ackedKnown {
		return s.wrote.Load() > frontSpokeBytes && !s.broken.Load()
	}
	if s.ackedUnread.Load() {
		return s.wrote.Load() > frontSpokeBytes
	}
	return s.acked.Load()-before > frontSpokeBytes
}

// readAcked notes what the client's kernel has acknowledged; a socket the front has closed keeps the number read last.
func (s *observed) readAcked(client *net.TCPConn) {
	n, err := ackedBytes(client)
	switch {
	case err == nil:
		s.acked.Store(n)
	case !errors.Is(err, net.ErrClosed):
		s.ackedUnread.Store(true)
	}
}

// watch waits for the connection of a client that ended its side to end, and reports whether the client reset it. Once
// workerd has ended an answer the client was sent, the client has frontLinger to acknowledge or reset it. An answer
// whose reset is lost on the way is neither.
func (s *observed) watch(client *net.TCPConn, before int64, laneDone <-chan struct{}) bool {
	tick := time.NewTicker(frontResetPoll)
	defer tick.Stop()
	var linger <-chan time.Time
	for {
		over := false
		select {
		case <-tick.C:
		case <-laneDone:
			laneDone = nil
			over = s.broken.Load() || s.cut.Load() || s.wrote.Load() == 0
			timer := time.NewTimer(frontLinger)
			defer timer.Stop()
			linger = timer.C
		case <-linger:
			over = true
		}
		if s.cut.Load() {
			return false
		}
		s.readAcked(client)
		if s.broken.Load() || socketBroken(client) {
			// workerd's end can have closed the socket since.
			if s.cut.Load() {
				return false
			}
			s.broken.Store(true)
			return true
		}
		// Past workerd's end there is no reset left to pass on, only the count.
		if over || (laneDone == nil && ackedKnown && s.took(before)) {
			return false
		}
	}
}

// socketBroken reports whether conn has a pending error, which is how a reset shows once its reads are at EOF.
func socketBroken(conn *net.TCPConn) bool {
	raw, err := conn.SyscallConn()
	if err != nil {
		return true
	}
	pending := 0
	if err := raw.Control(func(fd uintptr) {
		pending, err = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_ERROR)
	}); err != nil {
		return true
	}
	return err != nil || pending != 0
}
