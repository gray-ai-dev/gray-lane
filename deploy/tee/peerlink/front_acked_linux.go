package main

import (
	"encoding/binary"
	"errors"
	"net"
	"syscall"
	"unsafe"
)

// ackedKnown: this system tells how much of what was sent the other side acknowledged.
const ackedKnown = true

// Where tcpi_bytes_acked stands in struct tcp_info (linux/tcp.h, since 4.1): after 8 single bytes, 24 numbers of 4 bytes
// and two of 8. The struct only grows at its end.
const tcpInfoBytesAcked = 8 + 24*4 + 2*8

// ackedBytes is how many bytes conn's other side has acknowledged. It can still be read after a reset, until conn is
// closed here.
func ackedBytes(conn *net.TCPConn) (int64, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var info [tcpInfoBytesAcked + 8]byte
	size := uint32(len(info))
	var errno syscall.Errno
	if err := raw.Control(func(fd uintptr) {
		_, _, errno = syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, syscall.IPPROTO_TCP, syscall.TCP_INFO, uintptr(unsafe.Pointer(&info[0])), uintptr(unsafe.Pointer(&size)), 0)
	}); err != nil {
		return 0, err
	}
	if errno != 0 {
		return 0, errno
	}
	if int(size) < len(info) {
		return 0, errors.ErrUnsupported
	}
	return int64(binary.NativeEndian.Uint64(info[tcpInfoBytesAcked:])), nil
}
