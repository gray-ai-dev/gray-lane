package main

import (
	"crypto/tls"
	"errors"
	"net"
	"syscall"

	utls "github.com/refraction-networking/utls"
)

// An idle HTTP/1.1 connection, direct or through a proxy, is checked before a call is written into it. A POST written into a
// connection the far end has closed fails at once and cannot be sent again (the vendor may have read it), so the relay
// answers an error its route is then judged by. A close that reached this host shows on the socket: the check peeks at
// it and takes nothing. A far end that went away without a word shows nothing; through a proxy, proxiedIdleConnTimeout is for that
// one.

// tunnelSocket is a tunnel whose own type hides the socket it runs on (x/net's SOCKS5 connection).
type tunnelSocket struct {
	net.Conn
	socket net.Conn
}

// socketOf is the socket under a vendor connection's layers, or nil when a layer does not show what it runs on.
func socketOf(conn net.Conn) syscall.Conn {
	for conn != nil {
		switch c := conn.(type) {
		case *utls.UConn:
			conn = c.NetConn()
		case *tls.Conn:
			conn = c.NetConn()
		case *handshakeConn:
			conn = c.Conn
		case *bufferedConn:
			conn = c.Conn
		case *tunnelSocket:
			conn = c.socket
		case syscall.Conn:
			return c
		default:
			return nil
		}
	}
	return nil
}

// idleConnDead reports whether an idle HTTP/1.1 connection must not carry another call: its socket is closed, at its
// end, failed, or holds bytes. Nothing may arrive between two calls but the close itself, which over TLS is an alert
// before the FIN; bytes of any other kind cost one handshake. False when the socket cannot be seen.
func idleConnDead(conn net.Conn) bool {
	socket := socketOf(conn)
	if socket == nil {
		return false
	}
	raw, err := socket.SyscallConn()
	if err != nil {
		return true
	}
	dead := false
	err = raw.Control(func(fd uintptr) {
		var one [1]byte
		for {
			_, _, err := syscall.Recvfrom(int(fd), one[:], syscall.MSG_PEEK|syscall.MSG_DONTWAIT)
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			// No bytes and no end is the one answer of a live idle connection.
			dead = !errors.Is(err, syscall.EAGAIN)
			return
		}
	})
	return err != nil || dead
}
