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

func (n *networkConfiguratorStub) BuildJobs() ([]server.NetworkJob, error) {
	return nil, nil
}

func createTunDevice() (tun.Device, error) {
	return nil, nil
}

// networkConfiguratorStub implements NetworkConfigurator for unsupported platforms
type networkConfiguratorStub struct {
	logger zerolog.Logger
	ipv6   ipv6Switch
}

// NewNetworkConfigurator creates a new NetworkConfigurator for TUN mode on unsupported platforms
func NewNetworkConfigurator(
	logger zerolog.Logger,
	egress4, egress6 *route.Egress,
	nat64Prefixes []netip.Prefix,
	fibID int,
) (NetworkConfigurator, error) {
	return &networkConfiguratorStub{logger: logger}, nil
}

func (n *networkConfiguratorStub) TunDevice() tun.Device {
	return nil
}

func (n *networkConfiguratorStub) IPv6Forwarding() bool {
	return n.ipv6.on.Load()
}

func (n *networkConfiguratorStub) NAT64Prefixes() []netip.Prefix {
	return nil
}

func (n *networkConfiguratorStub) FIBID() int {
	return 1
}

func (n *networkConfiguratorStub) BindDialer(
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
