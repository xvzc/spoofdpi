//go:build darwin

package egress

import (
	"fmt"
	"net"
	"strings"
	"syscall"

	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/sysnet/route"
	"golang.org/x/sys/unix"
)

// Binder pins the connections that TUN mode dials to the physical
// egress of their family, so they do not loop back into the TUN.
type Binder struct {
	egress4 *route.Egress
	// egress6 is nil when IPv6 is off.
	egress6 *route.Egress
}

// NewBinder returns the Binder for the IPv4 and IPv6 egresses.
// fibID is ignored on Darwin (FreeBSD-specific).
func NewBinder(egress4, egress6 *route.Egress, fibID int) *Binder {
	return &Binder{egress4: egress4, egress6: egress6}
}

// Control returns the socket control that pins a socket to the
// physical interface of rt, as TUN mode needs: its routes would otherwise
// carry the traffic into the TUN. An IPv6 socket is pinned with
// IPV6_BOUND_IF and an IPv4 one with IP_BOUND_IF. The socket's family
// comes from the network that the control is called with, such as "tcp4"
// or "ip6", and from rt's family when the network names none. fibID is not
// used on darwin. It returns nil when rt has no interface. BindDialer pins
// the dialed connections with it, and TUN mode pins the raw sockets of
// fake packets with it too, so the two cannot diverge.
func Control(
	rt *route.Egress,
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

// BindDialer pins dialer, which dials targetIP over network, to the egress
// of targetIP's family with Control. It fails when that family has
// no egress.
func (b *Binder) BindDialer(
	dialer *net.Dialer,
	network string,
	targetIP net.IP,
) error {
	rt, err := egressFor(b.egress4, b.egress6, targetIP)
	if err != nil {
		return err
	}
	return bindEgress(dialer, network, targetIP, rt, Control(rt, 0))
}
