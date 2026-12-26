package main

// clientRecords follows the TLS records a client sends, by their headers alone: the front holds ciphertext. It says how a
// client that ended its side did so. The common HTTP clients that give up (Node, Python, Chrome, curl) close their socket
// and send no close_notify. A client that ends only its sending side through its TLS library, and reads on, sends one
// first; so do some that leave (Go, Rust, Java), which cannot be told from it. The zero value is ready.
type clientRecords struct {
	head [5]byte
	// have is how much of the next record's header has come, left how much of the current record is still to come.
	have, left int
	// The last whole or begun record's type and length.
	kind byte
	size int
	// What came is not TLS records: nothing is said of this client.
	unread bool
}

const (
	recordAlert     = 21
	recordHandshake = 22
	recordData      = 23
	// The most a record can hold (RFC 8446 section 5.2; TLS 1.2 allows 2,048 beyond its 16,384).
	recordMost = 16384 + 2048
	// A close_notify is encrypted in TLS 1.3 and looks like data of 19 bytes, 35 from Java, which pads it. A last record
	// longer than this is none. A shorter one may be the last piece of a request, and counts as a close_notify.
	// This holds because the entry speaks HTTP/1.1 alone: an HTTP/2 client's last record is often a short control frame.
	recordNotifyMost = 64
)

func (r *clientRecords) add(p []byte) {
	for len(p) > 0 && !r.unread {
		if r.left > 0 {
			n := min(r.left, len(p))
			r.left -= n
			p = p[n:]
			continue
		}
		n := copy(r.head[r.have:], p)
		r.have += n
		p = p[n:]
		if r.have < len(r.head) {
			return
		}
		r.have = 0
		r.kind, r.size = r.head[0], int(r.head[3])<<8|int(r.head[4])
		r.left = r.size
		r.unread = r.kind < 20 || r.kind > recordData || r.head[1] != 3 || r.size == 0 || r.size > recordMost
	}
}

// withoutNotify reports whether the client's bytes ended with no close_notify, which is how a client leaves that closes
// its socket: after a record that is none, or inside one.
func (r *clientRecords) withoutNotify() bool {
	switch {
	case r.unread || r.size == 0:
		return false
	case r.left > 0 || r.have > 0:
		return true
	}
	return r.kind == recordData && r.size > recordNotifyMost
}
