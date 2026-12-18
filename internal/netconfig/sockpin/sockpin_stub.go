//go:build !darwin && !linux && !freebsd

package sockpin

import (
	"net"
	"syscall"

	"github.com/xvzc/spoofdpi/internal/sysnet/egress"
)

// Binder binds nothing: TUN mode is not supported here.
type Binder struct{}

// newBinder returns a Binder that binds nothing.
func newBinder(egress4, egress6 *egress.Egress, fibID int) *Binder {
	return &Binder{}
}

// bindDialer does nothing: TUN mode is not supported here.
func (b *Binder) bindDialer(
	dialer *net.Dialer,
	network string,
	targetIP net.IP,
) error {
	return nil
}

// control returns nil: TUN mode is not supported here.
func control(
	*egress.Egress,
	int,
) func(network, address string, c syscall.RawConn) error {
	return nil
}
