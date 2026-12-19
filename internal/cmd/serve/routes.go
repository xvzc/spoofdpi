package serve

import (
	"errors"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/packetio/inject"
	"github.com/xvzc/spoofdpi/internal/sysnet/egress"
	"github.com/xvzc/spoofdpi/internal/sysnet/route"
)

// routeFinder discovers the egress of the host. Tests replace it to fake
// the host.
type routeFinder struct {
	// egress discovers the egress of fam, as egress.Discover does.
	egress func(fam netutil.Family) (*egress.Egress, error)
	// hasIPv6Egress reports whether the host has an IPv6 route to the
	// internet.
	hasIPv6Egress func() bool
}

var osRouteFinder = routeFinder{
	egress:        egress.Discover,
	hasIPv6Egress: egress.HasIPv6,
}

// netKind is the kind of network that discoverEgresses found at startup.
type netKind uint8

const (
	// netDualStack: the network has an IPv4 egress, with or without an
	// IPv6 one, or no egress was found that tells otherwise.
	netDualStack netKind = iota
	// netIPv6Only: the network has an IPv6 egress and no IPv4 default
	// route, as with DNS64/NAT64.
	netIPv6Only
)

func (k netKind) String() string {
	switch k {
	case netDualStack:
		return "dual-stack"
	case netIPv6Only:
		return "ipv6-only"
	default:
		return "unknown"
	}
}

// startupNet is what prepareNetwork found and opened at startup.
type startupNet struct {
	// Kind is the kind of the network.
	Kind netKind
	// V4 is the IPv4 egress of the host, or nil when it has none.
	V4 *egress.Egress
	// V6 is the IPv6 egress of the host, or nil when it has none.
	V6 *egress.Egress
	// Senders are the fake packet senders of the families in use that have
	// an egress, opened when the config sends fake packets or runs in
	// intercept mode.
	Senders inject.Senders
	// FakesOffV4 and FakesOffV6 tell why fake packets are off for IPv4
	// and IPv6, or are nil when the sender of the family is open. They are
	// set only when the senders are opened.
	FakesOffV4, FakesOffV6 error
}

// prepareNetwork discovers the egresses of the host and, when cfg sends
// fake packets or runs in intercept mode, opens their senders (see
// discoverEgresses and openFakeSenders): intercept mode sends the pieces
// of each Client Hello through them, with or without fake packets. The
// ip-families sets of cfg are left as they are: a family that the host
// cannot reach fails the connections dialed to it, and a family without a
// sender gets no fake packets. It fails only when the senders need root,
// with no sender left open.
func prepareNetwork(
	logger zerolog.Logger,
	f routeFinder,
	openSender openSenderFunc,
	cfg *config.Config,
) (startupNet, error) {
	n := discoverEgresses(logger, f, cfg.IPFamiliesInUse())
	if !cfg.NeedsNetworkStack() && cfg.App.Mode != config.AppModeIntercept {
		return n, nil
	}
	err := openFakeSenders(logger, &n, openSender, fakeSenderOptions, cfg)
	return n, err
}

// discoverEgresses discovers the egresses of both families, and the kind
// of the network, and logs them. Without an IPv4 default route and with an
// IPv6 egress, the network is IPv6-only, which the network line tells in
// place of a warning about IPv4. A family without an egress otherwise
// gets a warning when it is in inUse, the families that some connection
// may use, and a debug line when it is not.
func discoverEgresses(
	logger zerolog.Logger,
	f routeFinder,
	inUse config.IPFamily,
) startupNet {
	egress4, err4 := f.egress(netutil.FamilyV4)
	egress6, err6 := f.egress(netutil.FamilyV6)
	var n startupNet
	switch {
	case err4 == nil:
		logEgress(logger, netutil.FamilyV4, egress4)
		n.V4 = egress4
	case errors.Is(err4, route.ErrNoIPv4) && err6 == nil:
		n.Kind = netIPv6Only
		logIPv6OnlyNetwork(logger, egress6)
	default:
		logNoEgress(logger, inUse.Has(config.IPFamilyIPv4),
			"no usable IPv4 route was found", err4)
	}
	if err6 != nil {
		logNoEgress(logger, inUse.Has(config.IPFamilyIPv6),
			"no usable IPv6 route was found", err6)
		return n
	}
	logEgress(logger, netutil.FamilyV6, egress6)
	n.V6 = egress6
	return n
}

// logNoEgress logs msg, which tells that a family has no egress, with err,
// why: as a warning when the family is inUse, and at debug level when no
// connection uses it.
func logNoEgress(logger zerolog.Logger, inUse bool, msg string, err error) {
	event := logger.Debug()
	if inUse {
		event = logger.Warn()
	}
	event.Err(err).Msg(msg)
}

// logIPv6OnlyNetwork logs the network line of an IPv6-only network whose
// IPv6 egress is egress6.
func logIPv6OnlyNetwork(logger zerolog.Logger, egress6 *egress.Egress) {
	logger.Info().
		Str("kind", netIPv6Only.String()).
		Str("egress6", egress6.Iface.Name).
		Msg("network")
}

// logEgress logs the egress of fam.
func logEgress(logger zerolog.Logger, fam netutil.Family, rt *egress.Egress) {
	gateway := "-"
	if rt.Gateway != nil {
		gateway = rt.GatewayString()
	}
	src := "-"
	if rt.LocalIP != nil {
		src = rt.LocalIP.String()
	}
	logger.Info().
		Str("family", fam.String()).
		Str("interface", rt.Iface.Name).
		Str("gateway", gateway).
		Str("src", src).
		Msg("egress")
}
