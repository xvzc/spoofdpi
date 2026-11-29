package http

import (
	"context"
	"errors"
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

	dst, matched, cfg, err := resolveDestination(
		ctx, logger, d.resolver, d.ruleSet, d.translator, d.cfg, host, port,
	)
	if err != nil {
		_ = proto.HTTPBadGatewayResponse().Write(conn)
		logger.Error().Err(err).Msgf("dns lookup failed for %s", host)
		return nil, nil, nil, false
	}

	return dst, matched, cfg, true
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

// resolveDestination resolves host and selects the rule for it with
// server.SelectRule. An IP literal is not looked up, and its zone, if any,
// is the zone of the destination; an IPv4 literal is dialed at the address
// translator gives it (server.DialLiteral). A domain name is
// resolved with the DNS options of the domain rule it matches, else with
// base's; the rule is selected with the whole answer, which is then
// dialed as server.NAT64Answer gives it. It returns the destination at port, the selected rule (nil when
// none matches) and the config to apply. An empty host is an error.
func resolveDestination(
	ctx context.Context,
	logger zerolog.Logger,
	resolver dns.Resolver,
	rules *rule.RuleSet,
	translator *nat64.Translator,
	base *config.RuntimeConfig,
	host string,
	port int,
) (*netutil.Destination, *config.Rule, *config.RuntimeConfig, error) {
	var addrs []net.IP
	var zone string
	var hostRule *config.Rule
	isName := false

	if ip, err := netip.ParseAddr(host); err == nil {
		logger.Trace().Msgf("skipping dns lookup for non-domain host %q", host)
		addrs = []net.IP{server.DialLiteral(logger, translator, ip.AsSlice())}
		zone = ip.Zone()
	} else {
		if host == "" {
			return nil, nil, nil, errors.New("no host to look up")
		}

		// Matching the host alone gives the DNS options to resolve it with.
		var hostCfg *config.RuntimeConfig
		hostRule, hostCfg = server.SelectRule(rules, base, host, nil)
		resolved, err := resolver.Resolve(ctx, &hostCfg.DNS, host)
		if err != nil {
			return nil, nil, nil, err
		}
		addrs = netutil.IPsFromAddrs(resolved)
		isName = true
	}

	matched, cfg := server.SelectRule(rules, base, "", addrs, hostRule)
	if isName {
		dialed, err := server.NAT64Answer(logger, matched, host, addrs, translator)
		if err != nil {
			return nil, nil, nil, err
		}
		addrs = dialed
	}

	if matched != nil && logger.GetLevel() == zerolog.TraceLevel {
		logger.Trace().RawJSON("summary", matched.JSON()).Msg("match")
	}

	dst := &netutil.Destination{
		Host:  host,
		Addrs: addrs,
		Zone:  zone,
		Port:  port,
	}

	return dst, matched, cfg, nil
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
