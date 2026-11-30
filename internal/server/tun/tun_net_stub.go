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

func (n *tunSystemNetworkStub) BuildJobs() ([]server.NetworkJob, error) {
	return nil, nil
}

func createTunDevice() (tun.Device, error) {
	return nil, nil
}

// tunSystemNetworkStub implements TUNSystemNetwork for unsupported platforms
type tunSystemNetworkStub struct {
	logger zerolog.Logger
	ipv6   ipv6Switch
}

// NewTUNSystemNetwork creates a new TUNSystemNetwork for TUN mode on unsupported platforms
func NewTUNSystemNetwork(
	logger zerolog.Logger,
	egress4, egress6 *route.Egress,
	nat64Prefixes []netip.Prefix,
	fibID int,
) (TUNSystemNetwork, error) {
	return &tunSystemNetworkStub{logger: logger}, nil
}

func (n *tunSystemNetworkStub) TunDevice() tun.Device {
	return nil
}

func (n *tunSystemNetworkStub) IPv6Forwarding() bool {
	return n.ipv6.on.Load()
}

func (n *tunSystemNetworkStub) NAT64Prefixes() []netip.Prefix {
	return nil
}

func (n *tunSystemNetworkStub) FIBID() int {
	return 1
}

func (n *tunSystemNetworkStub) BindDialer(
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
