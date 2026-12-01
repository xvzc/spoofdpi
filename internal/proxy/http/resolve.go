package http

import (
	"context"
	"net"
	"net/netip"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/proto"
	"github.com/xvzc/spoofdpi/internal/proxy"
)

// resolveRequest resolves the request's destination with hosts, selects
// its rule, and checks the destination for a proxy listening on
// listenAddr. It returns the destination, with the addresses its rule
// allows, and the config to apply.
//
// It writes the failure reply to conn and reports false when the request
// must not go on: a 400 for a request without a usable port, a 502 for a
// failed lookup, a 403 for a destination that is the proxy itself, and a
// 502 for one that the rule's ipv6 = false leaves no address of.
func resolveRequest(
	ctx context.Context,
	logger zerolog.Logger,
	conn net.Conn,
	req *proto.HTTPRequest,
	hosts *proxy.HostResolver,
	listenAddr *net.TCPAddr,
) (*netutil.Destination, *config.RuntimeConfig, bool) {
	host := req.ExtractHost()
	port, err := req.ExtractPort()
	if err != nil {
		logger.Warn().Str("host", req.Host).Msg("failed to extract port")
		_ = proto.HTTPBadRequestResponse().Write(conn)
		return nil, nil, false
	}

	if _, err := netip.ParseAddr(host); err == nil {
		logger.Trace().Msgf("skipping dns lookup for non-domain host %q", host)
	}
	resolved, err := hosts.Resolve(ctx, logger, host)
	if err != nil {
		_ = proto.HTTPBadGatewayResponse().Write(conn)
		logger.Error().Err(err).Msgf("dns lookup failed for %s", host)
		return nil, nil, false
	}

	allowed, verdict, err := hosts.Check(resolved, port, listenAddr)
	switch verdict {
	case proxy.VerdictSelf:
		logger.Debug().Err(err).Msg("error validating dst addrs")
		_ = proto.HTTPForbiddenResponse().Write(conn)
		return nil, nil, false
	case proxy.VerdictIPv4Only:
		logger.Info().Str("host", host).Err(err).Msg("request is refused by policy")
		_ = proto.HTTPBadGatewayResponse().Write(conn)
		return nil, nil, false
	}

	dst := &netutil.Destination{
		Host:  host,
		Addrs: allowed,
		Port:  port,
	}
	return dst, resolved.Config, true
}
