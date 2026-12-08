package http

import (
	"context"
	"net"
	"net/netip"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/proto"
	"github.com/xvzc/spoofdpi/internal/proxy"
)

// resolveRequest resolves the request's destination with hosts, which
// selects its connection settings, and checks the destination for a proxy
// listening on listenAddr. It returns the addresses to dial, which its
// connection settings allow, the port, and the destination as resolved.
//
// It writes the failure reply to conn and reports false when the request
// must not go on: a 400 for a request without a usable port, a 502 for a
// failed lookup, a 403 for a destination that is the proxy itself, and a
// 502 for one without an address of the IP families that its connection
// settings allow.
func resolveRequest(
	ctx context.Context,
	logger zerolog.Logger,
	conn net.Conn,
	req *proto.HTTPRequest,
	hosts *proxy.HostResolver,
	listenAddr *net.TCPAddr,
) ([]netip.Addr, int, proxy.ResolvedHost, bool) {
	host := req.ExtractHost()
	port, err := req.ExtractPort()
	if err != nil {
		logger.Warn().Str("host", req.Host).Msg("failed to extract port")
		_ = proto.HTTPBadRequestResponse().Write(conn)
		return nil, 0, proxy.ResolvedHost{}, false
	}

	if _, err := netip.ParseAddr(host); err == nil {
		logger.Trace().Msgf("skipping dns lookup for non-domain host %q", host)
	}
	resolved, err := hosts.Resolve(ctx, logger, host)
	if err != nil {
		_ = proto.HTTPBadGatewayResponse().Write(conn)
		logger.Error().Err(err).Msgf("dns lookup failed for %s", host)
		return nil, 0, proxy.ResolvedHost{}, false
	}

	err = proxy.ValidateRecursiveDestinations(resolved.Addrs, port, listenAddr)
	if err != nil {
		logger.Debug().Err(err).Msg("error validating dst addrs")
		_ = proto.HTTPForbiddenResponse().Write(conn)
		return nil, 0, proxy.ResolvedHost{}, false
	}

	allowed, err := hosts.FilterByIPFamily(resolved)
	if err != nil {
		logger.Info().Str("host", host).Err(err).Msg("request is refused by policy")
		_ = proto.HTTPBadGatewayResponse().Write(conn)
		return nil, 0, proxy.ResolvedHost{}, false
	}

	return allowed, port, resolved, true
}
