//go:build darwin

package sockpin

import (
	"fmt"
	"net"
	"strings"
	"syscall"

	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/sysnet/egress"
	"golang.org/x/sys/unix"
)

// control pins a socket to the physical interface of rt with IPV6_BOUND_IF
// or IP_BOUND_IF. fibID is not used.
func control(
	rt *egress.Egress,
	fibID int,
) func(network, address string, c syscall.RawConn) error {
	if rt == nil || rt.Iface.Name == "" {
		return nil
	}
	index := rt.Iface.Index
	return func(network, _ string, c syscall.RawConn) error {
		level, opt, optName := unix.IPPROTO_IP, unix.IP_BOUND_IF, "IP_BOUND_IF"
		if socketFamily(network, rt.Family) == netutil.FamilyV6 {
			level, opt, optName = unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, "IPV6_BOUND_IF"
		}
		var sockErr error
		err := c.Control(func(fd uintptr) {
			sockErr = unix.SetsockoptInt(int(fd), level, opt, index)
		})
		if err != nil {
			return fmt.Errorf("failed to control socket: %w", err)
		}
		if sockErr != nil {
			return fmt.Errorf("failed to set %s: %w", optName, sockErr)
		}
		return nil
	}
}

// socketFamily returns the family of a socket of network, as a socket
// control gets it, such as "tcp6", "udp4" or "ip6:tcp", or fallback when
// network names no family.
func socketFamily(network string, fallback netutil.Family) netutil.Family {
	network, _, _ = strings.Cut(network, ":")
	switch {
	case strings.HasSuffix(network, "4"):
		return netutil.FamilyV4
	case strings.HasSuffix(network, "6"):
		return netutil.FamilyV6
	default:
		return fallback
	}
}

// bindDialer pins dialer to the egress of targetIP's family.
func (b *Binder) bindDialer(
	dialer *net.Dialer,
	network string,
	targetIP net.IP,
) error {
	rt, err := egressFor(b.egress4, b.egress6, targetIP)
	if err != nil {
		return err
	}
	return bindEgress(dialer, network, targetIP, rt, control(rt, 0))
}
