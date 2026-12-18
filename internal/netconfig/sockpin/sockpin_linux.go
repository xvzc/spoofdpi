//go:build linux

package sockpin

import (
	"fmt"
	"net"
	"syscall"

	"github.com/xvzc/spoofdpi/internal/sysnet/egress"
)

// control binds a socket to the physical interface of rt with
// SO_BINDTODEVICE and marks it with Fwmark through SO_MARK. fibID is not
// used.
func control(
	rt *egress.Egress,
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
