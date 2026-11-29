package http

import (
	"context"
	"net"
	"net/netip"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/dns"
	"github.com/xvzc/spoofdpi/internal/nat64"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/proto"
	"github.com/xvzc/spoofdpi/internal/rule"
	"github.com/xvzc/spoofdpi/internal/server"
)

// proxyDeps is what the HTTP and HTTPS handlers share to serve a request.
type proxyDeps struct {
	logger   zerolog.Logger
	resolver dns.Resolver
	ruleSet  *rule.RuleSet
	// translator is the NAT64 translator of an IPv6-only network, else
	// nil.
	translator *nat64.Translator
	listenAddr net.TCPAddr
	cfg        *config.RuntimeConfig
}

// selectDestination resolves the request's destination and selects its
// rule. It writes the failure reply to conn and reports false when the
// request names no usable destination.
func (d *proxyDeps) selectDestination(
	ctx context.Context,
	logger zerolog.Logger,
	conn net.Conn,
	req *proto.HTTPRequest,
) (*netutil.Destination, *config.Rule, *config.RuntimeConfig, bool) {
	host := req.ExtractHost()
	port, err := req.ExtractPort()
	if err != nil {
		logger.Warn().Str("host", req.Host).Msg("failed to extract port")
		_ = proto.HTTPBadRequestResponse().Write(conn)
		return nil, nil, nil, false
	}

	if _, err := netip.ParseAddr(host); err == nil {
		logger.Trace().Msgf("skipping dns lookup for non-domain host %q", host)
	}
	res, err := server.ResolveDestination(
		ctx, logger, d.ruleSet, d.resolver, d.translator, d.cfg, host,
	)
	if err != nil {
		_ = proto.HTTPBadGatewayResponse().Write(conn)
		logger.Error().Err(err).Msgf("dns lookup failed for %s", host)
		return nil, nil, nil, false
	}

	dst := &netutil.Destination{
		Host:  host,
		Addrs: res.Addrs,
		Zone:  res.Zone,
		Port:  port,
	}
	return dst, res.Matched, res.Config, true
}

// checkDestination writes a 403 to conn for a destination that is the proxy
// itself, and a 502 for one that the rule's ipv6 = false leaves no address
// of. It reports false when the request must not go on.
func (d *proxyDeps) checkDestination(
	logger zerolog.Logger,
	conn net.Conn,
	dst *netutil.Destination,
	matched *config.Rule,
) bool {
	switch verifyDestination(logger, dst, matched, &d.listenAddr, d.translator) {
	case destinationSelf:
		_ = proto.HTTPForbiddenResponse().Write(conn)
		return false
	case destinationIPv4Only:
		_ = proto.HTTPBadGatewayResponse().Write(conn)
		return false
	default:
		return true
	}
}

// destinationVerdict is what verifyDestination decides about a destination.
type destinationVerdict int

const (
	destinationAllowed destinationVerdict = iota
	// destinationSelf is a destination at the proxy's own address, which the
	// proxy refuses so it doesn't query itself recursively.
	destinationSelf
	// destinationIPv4Only is a destination without an IPv4 address, while
	// the selected rule sets ipv6 = false.
	destinationIPv4Only
)

// verifyDestination decides whether a request may go on to dst, given the
// proxy's listenAddr and the rule matched for dst (nil when none matches).
// When the rule sets ipv6 = false, it drops the IPv6 addresses from dst,
// but for the NAT64 addresses of translator (server.AllowedAddrs).
func verifyDestination(
	logger zerolog.Logger,
	dst *netutil.Destination,
	matched *config.Rule,
	listenAddr *net.TCPAddr,
	translator *nat64.Translator,
) destinationVerdict {
	if ok, err := dst.IsValid(listenAddr); !ok {
		logger.Debug().Err(err).Msg("error validating dst addrs")
		return destinationSelf
	}

	addrs, err := server.AllowedAddrs(matched, dst.Addrs, translator)
	if err != nil {
		logger.Info().Str("host", dst.Host).Err(err).Msg("request is refused by policy")
		return destinationIPv4Only
	}
	dst.Addrs = addrs

	return destinationAllowed
}
