package serve

import (
	"errors"
	"fmt"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/sysnet/route"
)

// routeFinder discovers the egress of the host. Tests replace it to fake
// the host.
type routeFinder struct {
	// egress discovers the egress of fam, as route.DiscoverEgress does.
	egress func(fam netutil.Family) (*route.Egress, error)
	// hasIPv6Egress reports whether the host has an IPv6 route to the
	// internet.
	hasIPv6Egress func() bool
}

var osRouteFinder = routeFinder{
	egress:        route.DiscoverEgress,
	hasIPv6Egress: route.IPv6Egress,
}

// ipv6OffCause is why discoverEgresses turned IPv6 off in the config.
type ipv6OffCause uint8

const (
	// ipv6StayedOn: discoverEgresses did not turn IPv6 off.
	ipv6StayedOn ipv6OffCause = iota
	// ipv6OffNoRoute: no usable IPv6 route was found.
	ipv6OffNoRoute
)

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
	if k == netIPv6Only {
		return "ipv6-only"
	}
	return "dual-stack"
}

// startupNet is what discoverEgresses found at startup.
type startupNet struct {
	// Kind is the kind of the network.
	Kind netKind
	// V4 is the IPv4 egress, or nil when the config needs none or the
	// network is IPv6-only. The proxy modes without fake packets look it up
	// for the log only.
	V4 *route.Egress
	// V6 is the IPv6 egress, or nil when IPv6 is off.
	V6 *route.Egress
	// IPv6Off is why discoverEgresses turned IPv6 off in the config for
	// this run, or ipv6StayedOn.
	IPv6Off ipv6OffCause
}

// requiredFamily returns the family whose fake packet sender must open:
// IPv4, or IPv6 on an IPv6-only network. When it is IPv4, a capture of both
// families that fails to start falls back to IPv4 alone.
func (n startupNet) requiredFamily() netutil.Family {
	if n.Kind == netIPv6Only {
		return netutil.FamilyV6
	}
	return netutil.FamilyV4
}

// discoverEgresses discovers the egress of each address family that cfg
// needs, and the kind of the network.
//
// The IPv4 egress is needed for fake packets and TUN mode. Without them,
// it is looked up and logged only, and not finding it is no error.
//
// Without an IPv4 default route, the IPv6 egress is looked up whatever
// cfg says: with one, the network is IPv6-only, and fake packets and TUN
// mode use the IPv6 egress instead, which needs IPv6 on in cfg. Without
// either, fake packets and TUN mode fail.
//
// Otherwise the IPv6 egress is discovered only when IPv6 is enabled. When
// none is usable, discoverEgresses turns IPv6 off in cfg for this run.
func discoverEgresses(
	logger zerolog.Logger,
	cfg *config.Config,
	f routeFinder,
) (startupNet, error) {
	egress4, err4 := f.egress(netutil.FamilyV4)
	if errors.Is(err4, route.ErrNoIPv4) {
		return discoverWithoutIPv4(logger, cfg, f, err4)
	}
	v4, err := checkEgressV4(logger, cfg, egress4, err4)
	if err != nil {
		return startupNet{}, err
	}
	v6, ipv6Off := discoverEgressV6(logger, cfg, f)
	return startupNet{V4: v4, V6: v6, IPv6Off: ipv6Off}, nil
}

// checkEgressV4 logs egress, the IPv4 egress that discovery found or
// failed to find with err. It returns the egress only when cfg needs it,
// and fails only then too.
func checkEgressV4(
	logger zerolog.Logger,
	cfg *config.Config,
	egress *route.Egress,
	err error,
) (*route.Egress, error) {
	if !cfg.NeedsRoute() {
		if err != nil {
			logger.Debug().Err(err).Msg("no IPv4 egress was found")
			return nil, nil
		}
		logEgress(logger, netutil.FamilyV4, egress)
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf(
			"failed to find default route: %w; "+
				"disable fake packets and use HTTP or SOCKS5 mode to run without it",
			err,
		)
	}
	logEgress(logger, netutil.FamilyV4, egress)
	return egress, nil
}

// discoverWithoutIPv4 classifies a network without an IPv4 default route,
// which err4 tells, by its IPv6 egress, as discoverEgresses describes.
func discoverWithoutIPv4(
	logger zerolog.Logger,
	cfg *config.Config,
	f routeFinder,
	err4 error,
) (startupNet, error) {
	egress6, err6 := f.egress(netutil.FamilyV6)
	if err6 != nil {
		if cfg.NeedsRoute() {
			return startupNet{}, noRouteError(err4, err6)
		}
		logger.Debug().Err(err4).Msg("no IPv4 egress was found")
		if !cfg.IPv6Enabled() {
			return startupNet{}, nil
		}
		logger.Warn().
			Err(err6).
			Msg(
				"no usable IPv6 route was found; removing ipv6 from ip-family, " +
					"so connections without another family fail",
			)
		cfg.DisableIPv6()
		return startupNet{IPv6Off: ipv6OffNoRoute}, nil
	}

	if !cfg.IPv6Enabled() {
		if cfg.NeedsRoute() {
			return startupNet{}, errIPv6OnlyNeedsIPv6
		}
		// newNAT64Translator warns about it once the NAT64 prefix is known.
		logIPv6OnlyNetwork(logger, egress6)
		return startupNet{Kind: netIPv6Only}, nil
	}
	logEgress(logger, netutil.FamilyV6, egress6)
	logIPv6OnlyNetwork(logger, egress6)
	return startupNet{Kind: netIPv6Only, V6: egress6}, nil
}

// logIPv6OnlyNetwork logs the network line of an IPv6-only network whose
// IPv6 egress is egress6, with IPv6 on or off.
func logIPv6OnlyNetwork(logger zerolog.Logger, egress6 *route.Egress) {
	logger.Info().
		Str("kind", netIPv6Only.String()).
		Str("egress6", egress6.Iface.Name).
		Msg("network")
}

// errIPv6OnlyNeedsIPv6 is the error of fake packets or TUN mode with
// IPv6 off on an IPv6-only network.
var errIPv6OnlyNeedsIPv6 = errors.New(
	"IPv6-only network detected (no IPv4 default route); spoofdpi needs " +
		"IPv6 here: add ipv6 to ip-family (--ip-family ipv4,ipv6)",
)

// ipv6OnlyIPv6OffWarning is logged when the proxy modes without fake
// packets run with IPv6 off on an IPv6-only network. nat64Found tells
// whether a NAT64 prefix was found, through which IPv4 destinations are
// reached.
func ipv6OnlyIPv6OffWarning(nat64Found bool) string {
	ipv4 := "IPv4 destinations are reached through NAT64"
	if !nat64Found {
		ipv4 = "IPv4 destinations are unreachable (no NAT64 prefix found)"
	}
	return "IPv6-only network detected (no IPv4 default route), but IPv6 " +
		"is off, so names resolve to IPv4 addresses only and " + ipv4 + "; " +
		"add ipv6 to ip-family (--ip-family ipv4,ipv6)"
}

// noRouteError explains err4 and err6, the failed discoveries of the IPv4
// and IPv6 egresses, which fake packets and TUN mode need one of, and what
// the user can do about it.
func noRouteError(err4, err6 error) error {
	return fmt.Errorf(
		"no IPv4 or IPv6 route to the internet; fake packets and TUN mode "+
			"need one: %w; %w; disable fake packets and use HTTP or SOCKS5 "+
			"mode to run without it",
		err4,
		err6,
	)
}

// discoverEgressV6 discovers the IPv6 egress when IPv6 is enabled, and
// reports why it turned IPv6 off in cfg instead, if it did.
func discoverEgressV6(
	logger zerolog.Logger,
	cfg *config.Config,
	f routeFinder,
) (*route.Egress, ipv6OffCause) {
	if !cfg.IPv6Enabled() {
		return nil, ipv6StayedOn
	}

	egress, err := f.egress(netutil.FamilyV6)
	if err != nil {
		logger.Warn().
			Err(err).
			Msg(
				"no usable IPv6 route was found; removing ipv6 from ip-family, " +
					"so connections without another family fail",
			)
		cfg.DisableIPv6()
		return nil, ipv6OffNoRoute
	}
	logEgress(logger, netutil.FamilyV6, egress)
	return egress, ipv6StayedOn
}

// logEgress logs the egress of fam.
func logEgress(logger zerolog.Logger, fam netutil.Family, egress *route.Egress) {
	rt := egress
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
