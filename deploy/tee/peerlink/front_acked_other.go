//go:build !linux

package main

import (
	"errors"
	"net"
)

// ackedKnown is false: a client counts as one that took the bytes written to it when no reset came. The front runs on
// Linux; this is for a developer's machine.
const ackedKnown = false

func ackedBytes(*net.TCPConn) (int64, error) { return 0, errors.ErrUnsupported }
