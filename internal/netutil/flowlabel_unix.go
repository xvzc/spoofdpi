//go:build darwin || freebsd || linux

package netutil

import (
	"fmt"
	"syscall"

	"golang.org/x/sys/unix"
)

// disableAutoFlowLabel sets IPV6_AUTOFLOWLABEL to 0 on c when network names
// an IPv6 socket.
func disableAutoFlowLabel(network string, c syscall.RawConn) error {
	if !isIPv6Socket(network) {
		return nil
	}
	var sockErr error
	err := c.Control(func(fd uintptr) {
		sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_AUTOFLOWLABEL, 0)
	})
	if err != nil {
		return fmt.Errorf("failed to control socket: %w", err)
	}
	if sockErr != nil {
		return fmt.Errorf("failed to set IPV6_AUTOFLOWLABEL: %w", sockErr)
	}
	return nil
}
