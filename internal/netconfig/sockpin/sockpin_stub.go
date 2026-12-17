//go:build !darwin && !linux && !freebsd

package sockpin

import (
	"net"
	"syscall"

	"github.com/xvzc/spoofdpi/internal/sysnet/egress"
)

// Binder binds nothing: TUN mode is not supported here.
type Binder struct{}

// NewBinder returns a Binder that binds nothing.
func NewBinder(egress4, egress6 *egress.Egress, fibID int) *Binder {
	return &Binder{}
}

// BindDialer does nothing: TUN mode is not supported here.
func (b *Binder) BindDialer(
	dialer *net.Dialer,
	network string,
	targetIP net.IP,
) error {
	return nil
}

// Control returns nil: TUN mode is not supported here.
func Control(
	*egress.Egress,
	int,
) func(network, address string, c syscall.RawConn) error {
	return nil
}
