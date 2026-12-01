//go:build !darwin && !linux && !freebsd

package tun

import (
	"net"
	"net/netip"
	"syscall"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/server"
	"github.com/xvzc/spoofdpi/internal/sysnet/route"
	"golang.zx2c4.com/wireguard/tun"
)

// BuildJobs builds no jobs: TUN mode is not supported here.
func (n *NetworkConfig) BuildJobs(string) ([]server.NetworkJob, error) {
	return nil, nil
}

func createTunDevice() (tun.Device, error) {
	return nil, nil
}

// NetworkConfig is the network configuration of the TUN mode on unsupported
// platforms. It implements NetworkConfigurator, and builds no jobs since the
// TUN mode is unsupported there.
type NetworkConfig struct {
	logger zerolog.Logger
	ipv6   ipv6Switch
}

var _ NetworkConfigurator = (*NetworkConfig)(nil)

// NewNetworkConfigurator returns the NetworkConfig for TUN mode on unsupported platforms
func NewNetworkConfigurator(
	logger zerolog.Logger,
	egress4, egress6 *route.Egress,
	nat64Prefixes []netip.Prefix,
	fibID int,
) (*NetworkConfig, error) {
	return &NetworkConfig{logger: logger}, nil
}

func (n *NetworkConfig) IPv6Forwarding() bool {
	return n.ipv6.on.Load()
}

func (n *NetworkConfig) NAT64Prefixes() []netip.Prefix {
	return nil
}

func (n *NetworkConfig) FIBID() int {
	return 1
}

func (n *NetworkConfig) BindDialer(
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
