package main

import (
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"time"
)

// The front role: a TCP pass-through between an entry's public address and its workerd, so workerd learns at once that a
// client left. workerd aborts a request's signal when its connection is reset, and never on a FIN, which is how a client
// that closes normally leaves (measured 2026-12-22, workerd 2026-12-08): such a leave showed only when a later write
// failed, at the next 15 s keep-alive or not at all for an answer that is not streamed. The front resets the workerd
// side as soon as the client's side ends.
//
// TLS ends in workerd, so the front holds ciphertext alone. A client that shuts down only its sending side after its
// request and waits for the answer counts as gone, as nginx's default (proxy_ignore_client_abort off) has it. How many clients do that is what -observe counts (front_observe.go).

const (
	frontDialTimeout = 5 * time.Second
	// How long a client has to close its side once workerd closed the connection, before the front does.
	frontLinger = 5 * time.Second
	// The wait after an accept that failed for want of a descriptor.
	frontAcceptRetry = 50 * time.Millisecond
)

// listenAddr is a `*:<port>` or `<host>:<port>` setting as net.Listen reads it.
func listenAddr(addr string) string { return strings.TrimPrefix(addr, "*") }

// serveFront hands each connection to join, on its own goroutine, until l closes.
func serveFront(l net.Listener, join func(*net.TCPConn), logger *slog.Logger) error {
	return acceptFront(l, func(conn *net.TCPConn) { go join(conn) }, logger)
}

// acceptFront gives each connection to take, which returns at once, until l closes. No take runs after it returned.
func acceptFront(l net.Listener, take func(*net.TCPConn), logger *slog.Logger) error {
	for {
		conn, err := l.Accept()
		if errors.Is(err, net.ErrClosed) {
			return nil
		}
		if err != nil {
			logger.Warn(peerlinkFrontAcceptEvent, slog.String("error", sanitizePeerlinkError(err.Error())))
			time.Sleep(frontAcceptRetry)
			continue
		}
		take(conn.(*net.TCPConn))
	}
}

// front pipes one client's connection to workerd at `to` until either side ends.
func front(client *net.TCPConn, to string) {
	conn, err := net.DialTimeout("tcp", to, frontDialTimeout)
	if err != nil {
		// workerd is not listening (its restart): the client sees a refused connection's reset.
		reset(client)
		return
	}
	frontJoin(client, conn.(*net.TCPConn))
}

// frontJoin is front with workerd's side connected.
func frontJoin(client, lane *net.TCPConn) {
	up := make(chan struct{})
	go func() {
		_, _ = io.Copy(lane, client)
		// The client left, or workerd closed first and the client has closed after it.
		reset(lane)
		close(up)
	}()
	_, _ = io.Copy(client, lane)
	// workerd ended the connection, or the client left. What workerd sent last still reaches the client: its side closes
	// with a FIN, and bytes it is still sending are read until it closes too.
	_ = client.CloseWrite()
	_ = client.SetReadDeadline(time.Now().Add(frontLinger))
	<-up
	_ = client.Close()
}

// reset closes conn with a RST, which workerd reports to the request at once, where a FIN says nothing to it.
func reset(conn net.Conn) {
	if tcp, ok := conn.(*net.TCPConn); ok {
		_ = tcp.SetLinger(0)
	}
	_ = conn.Close()
}
