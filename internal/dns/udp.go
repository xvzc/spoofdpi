package dns

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"time"

	"github.com/miekg/dns"
	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/ipv6/nat64"
	"github.com/xvzc/spoofdpi/internal/logging"
)

type udpResolver struct {
	logger zerolog.Logger
	// translator gives the NAT64 address of an IPv4 server on an
	// IPv6-only network; it is nil elsewhere.
	translator *nat64.Translator
}

func newUDPResolver(logger zerolog.Logger, translator *nat64.Translator) *udpResolver {
	return &udpResolver{
		logger:     logger,
		translator: translator,
	}
}

func (ur *udpResolver) resolve(
	ctx context.Context,
	server string,
	domain string,
	qTypes []uint16,
) ([]netip.Addr, uint32, error) {
	if dialed := ur.dialServer(server); dialed != server {
		logger := logging.WithLocalScope(ctx, ur.logger, "udp")
		logger.Debug().
			Str("server", server).
			Str("via", dialed).
			Msg("dns server via nat64")
		server = dialed
	}
	resCh := lookupAllTypes(ctx, domain, server, qTypes, ur.exchange)
	return processMessages(ctx, resCh)
}

// dialServer returns the address to send the queries for server, an IP
// address and a port, to: its NAT64 address when ur.translator translates
// the IP address, else server itself.
func (ur *udpResolver) dialServer(server string) string {
	if !ur.translator.Active() {
		return server
	}
	ap, err := netip.ParseAddrPort(server)
	if err != nil {
		return server
	}
	ip := ap.Addr().AsSlice()
	dialed := ur.translator.DialAddr(ip)
	if dialed.Equal(ip) {
		return server
	}
	return net.JoinHostPort(dialed.String(), strconv.Itoa(int(ap.Port())))
}

func (ur *udpResolver) exchange(
	ctx context.Context,
	msg *dns.Msg,
	upstream string,
) (*dns.Msg, error) {
	logger := logging.WithLocalScope(ctx, ur.logger, "udp_exchange")

	// dns.Client applies its own default timeouts when Timeout is 0, which
	// would cut a longer lookup deadline short, so it is set from ctx.
	client := &dns.Client{}
	if deadline, ok := ctx.Deadline(); ok {
		client.Timeout = time.Until(deadline)
	}

	resp, _, err := client.ExchangeContext(ctx, msg, upstream)
	if err != nil {
		logger.Trace().Err(err).Msgf("client returned error")
	}

	return resp, err
}
