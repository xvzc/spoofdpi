//go:build !darwin && !linux && !freebsd

package netconfig

import (
	"net"
	"net/netip"
	"syscall"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/sysnet/route"
)

// TUNName is the name the TUN device would be created with. TUN mode is not
// supported here, so no device is created.
const TUNName = "tun-spoofdpi"

// jobsFor builds no jobs: TUN mode is not supported here.
func (n *TUN) jobsFor(string) ([]NetworkJob, error) {
	return nil, nil
}

// TUN is the network configuration of the TUN mode on unsupported
// platforms. It builds no jobs since the
// TUN mode is unsupported there.
type TUN struct {
	dev TUNDevice
}

// NewTUN returns the TUN network config for TUN mode on unsupported
// platforms, for the TUN server dev.
func NewTUN(
	logger zerolog.Logger,
	dev TUNDevice,
	egress4, egress6 *route.Egress,
	nat64Prefixes []netip.Prefix,
	fibID int,
) (*TUN, error) {
	return &TUN{dev: dev}, nil
}

// EgressBinder binds nothing: TUN mode is not supported here.
type EgressBinder struct{}

// NewEgressBinder returns an EgressBinder that binds nothing.
func NewEgressBinder(egress4, egress6 *route.Egress, fibID int) *EgressBinder {
	return &EgressBinder{}
}

// BindDialer does nothing: TUN mode is not supported here.
func (b *EgressBinder) BindDialer(
	dialer *net.Dialer,
	network string,
	targetIP net.IP,
) error {
	return nil
}

// EgressControl returns nil: TUN mode is not supported here.
func EgressControl(
	*route.Egress,
	int,
) func(network, address string, c syscall.RawConn) error {
	return nil
}
