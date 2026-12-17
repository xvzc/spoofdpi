//go:build linux

package egress

import (
	"fmt"
	"net"
	"syscall"

	"github.com/xvzc/spoofdpi/internal/sysnet/route"
)

// Binder pins the connections that TUN mode dials to the physical
// egress of their family, so they do not loop back into the TUN.
type Binder struct {
	egress4 *route.Egress
	// egress6 is nil when IPv6 is off.
	egress6 *route.Egress
}

// NewBinder returns the Binder for the IPv4 and IPv6 egresses.
// fibID is ignored on Linux (FreeBSD-specific).
func NewBinder(egress4, egress6 *route.Egress, fibID int) *Binder {
	return &Binder{egress4: egress4, egress6: egress6}
}

// Control returns the socket control that binds a socket to the
// physical interface of rt with SO_BINDTODEVICE and marks it with
// Fwmark through SO_MARK, as TUN mode needs: its capture rule would
// otherwise carry the traffic into the TUN, and any mark lets the socket
// pass that rule. Both options are socket-level, so the control is the
// same for IPv4 and IPv6 sockets. fibID is not used on Linux. It returns nil when
// rt has no interface. BindDialer pins the dialed connections with it, and
// TUN mode pins the raw sockets of fake packets with it too, so the two
// cannot diverge.
func Control(
	rt *route.Egress,
	fibID int,
) func(network, address string, c syscall.RawConn) error {
	if rt == nil || rt.Iface.Name == "" {
		return nil
	}
	name := rt.Iface.Name
	return func(_, _ string, c syscall.RawConn) error {
		var bindErr, markErr error
		err := c.Control(func(fd uintptr) {
			bindErr = syscall.SetsockoptString(
				int(fd),
				syscall.SOL_SOCKET,
				syscall.SO_BINDTODEVICE,
				name,
			)
			if bindErr != nil {
				return
			}
			markErr = syscall.SetsockoptInt(
				int(fd),
				syscall.SOL_SOCKET,
				syscall.SO_MARK,
				Fwmark,
			)
		})
		if err != nil {
			return fmt.Errorf("failed to control socket: %w", err)
		}
		if bindErr != nil {
			return fmt.Errorf("failed to set SO_BINDTODEVICE: %w", bindErr)
		}
		if markErr != nil {
			return fmt.Errorf("failed to set SO_MARK: %w", markErr)
		}
		return nil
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
