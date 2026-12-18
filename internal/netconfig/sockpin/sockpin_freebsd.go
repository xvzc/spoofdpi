//go:build freebsd

package sockpin

import (
	"errors"
	"fmt"
	"net"
	"syscall"

	"github.com/xvzc/spoofdpi/internal/sysnet/egress"
	"golang.org/x/sys/unix"
)

// control puts a socket in FIB fibID with SO_SETFIB. rt is not used.
func control(
	rt *egress.Egress,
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

// bindDialer puts dialer in FIB b.fibID.
func (b *Binder) bindDialer(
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
	return bindEgress(dialer, network, targetIP, rt, control(rt, b.fibID))
}
