package netutil

import (
	"errors"
	"net"
	"slices"
	"syscall"
)

var ErrBlocked = errors.New("request blocked")

func IsConnectionResetByPeer(err error) bool {
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		var sysErr syscall.Errno
		if errors.As(opErr.Err, &sysErr) {
			return sysErr == syscall.ECONNRESET
		}
	}

	return false
}

// BlockedIfReset is a RelayOptions.HandleErrs that returns ErrBlocked when
// a direction of the relay was reset by its peer, which is how a DPI
// blocks a connection, and the first error otherwise.
func BlockedIfReset(errs []error) error {
	if len(errs) == 0 {
		return nil
	}
	if slices.ContainsFunc(errs, IsConnectionResetByPeer) {
		return ErrBlocked
	}
	return errs[0]
}
