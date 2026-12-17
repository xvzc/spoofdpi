//go:build freebsd

package egress

import (
	"errors"
	"fmt"
	"net"
	"syscall"

	"github.com/xvzc/spoofdpi/internal/sysnet/route"
	"golang.org/x/sys/unix"
)

// Binder pins the connections that TUN mode dials to FIB fibID, whose
// default route is the physical egress, so they do not loop back into the
// TUN.
type Binder struct {
	egress4 *route.Egress
	// egress6 is nil when IPv6 is off.
	egress6 *route.Egress
	fibID   int
}

// NewBinder returns the Binder for the IPv4 and IPv6 egresses
// and FIB fibID. It binds nothing when fibID is not positive.
func NewBinder(egress4, egress6 *route.Egress, fibID int) *Binder {
	return &Binder{egress4: egress4, egress6: egress6, fibID: fibID}
}

// Control returns the socket control that puts a socket in FIB
// fibID with SO_SETFIB, whose default route is the physical one, as TUN
// mode needs: the main FIB's routes would otherwise carry the traffic into
// the TUN. The FIB applies to IPv4 and IPv6 sockets alike, so rt, of
// either family, is not used on FreeBSD. It returns nil when fibID is not
// positive. BindDialer pins the dialed connections with it, and TUN mode
// pins the raw sockets of fake packets with it too, so the two cannot
// diverge.
func Control(
	rt *route.Egress,
	fibID int,
) func(network, address string, c syscall.RawConn) error {
	if fibID <= 0 {
		return nil
	}
	return func(_, _ string, c syscall.RawConn) error {
		var sockErr error
		err := c.Control(func(fd uintptr) {
			sockErr = syscall.SetsockoptInt(
				int(fd),
				syscall.SOL_SOCKET,
				syscall.SO_SETFIB,
				fibID,
			)
		})
		if err != nil {
			return fmt.Errorf("failed to control socket: %w", err)
		}
		if sockErr != nil {
			return setFIBError(fibID, sockErr)
		}
		return nil
	}
}

// setFIBError returns the error of setting SO_SETFIB to fib that failed
// with err. The kernel fails with EINVAL for a FIB it does not have, so the
// error then tells where to raise net.fibs, inside a jail too.
func setFIBError(fib int, err error) error {
	err = fmt.Errorf("failed to set SO_SETFIB to %d: %w", fib, err)
	if errors.Is(err, unix.EINVAL) {
		err = fmt.Errorf(
			"%w; FIB %d may not exist: raise net.fibs to at least %d, "+
				"inside the jail when spoofdpi runs in a VNET jail",
			err, fib, fib+1,
		)
	}
	return err
}

// BindDialer puts dialer, which dials targetIP over network, in FIB
// b.fibID with Control, from the egress of targetIP's family. It
// does nothing when b.fibID is not positive, and fails when that family
// has no egress.
func (b *Binder) BindDialer(
	dialer *net.Dialer,
	network string,
	targetIP net.IP,
) error {
	if b.fibID <= 0 {
		return nil
	}
	rt, err := egressFor(b.egress4, b.egress6, targetIP)
	if err != nil {
		return err
	}
	return bindEgress(dialer, network, targetIP, rt, Control(rt, b.fibID))
}
