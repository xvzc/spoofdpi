package netutil

import (
	"fmt"
	"net"
	"syscall"
)

// opErr returns a read error of a UDP socket that wraps errno.
func opErr(errno syscall.Errno) error {
	return &net.OpError{Op: "read", Net: "udp", Err: fmt.Errorf("wrapped: %w", errno)}
}
