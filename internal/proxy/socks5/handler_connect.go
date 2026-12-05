package socks5

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/desync"
	"github.com/xvzc/spoofdpi/internal/ipv6"
	"github.com/xvzc/spoofdpi/internal/logging"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/proto"
	"github.com/xvzc/spoofdpi/internal/proxy"
)

type ConnectHandler struct {
	logger     zerolog.Logger
	desyncer   *desync.TLSDesyncer
	alerts     *proxy.TLSAlertWatcher
	hosts      *proxy.HostResolver
	listenAddr net.TCPAddr
}

func NewConnectHandler(
	logger zerolog.Logger,
	desyncer *desync.TLSDesyncer,
	alerts *proxy.TLSAlertWatcher,
	hosts *proxy.HostResolver,
	listenAddr net.TCPAddr,
) *ConnectHandler {
	return &ConnectHandler{
		logger:     logger,
		desyncer:   desyncer,
		alerts:     alerts,
		hosts:      hosts,
		listenAddr: listenAddr,
	}
}

func (h *ConnectHandler) Handle(
	ctx context.Context,
	lConn net.Conn,
	req *proto.SOCKS5Request,
) error {
	c := &connectConn{h: h, conn: lConn, req: req}
	return c.serve(ctx)
}

// connectConn is one CONNECT request. It owns the remote connection it dials
// and closes it when serve returns.
type connectConn struct {
	h      *ConnectHandler
	conn   net.Conn
	req    *proto.SOCKS5Request
	logger zerolog.Logger

	// addrs are the addresses to dial, and cfg the config to apply; both
	// are set, and cfg is not nil, once resolve has found a destination.
	addrs []netip.Addr
	cfg   *config.RuntimeConfig
	rConn net.Conn
	// inspectReply checks the server's first reply for a TLS alert. It is
	// nil unless a Client Hello went to the server.
	inspectReply func(first []byte)
}

func (c *connectConn) serve(ctx context.Context) error {
	c.logger = logging.WithLocalScope(ctx, c.h.logger, "connect")

	if err := c.resolve(ctx); err != nil || c.cfg == nil {
		return err
	}

	if err := c.dial(ctx); err != nil {
		return err
	}
	defer netutil.CloseConns(c.rConn)

	if err := c.reply(); err != nil {
		return err
	}

	c.logger.Debug().
		Str("local", c.rConn.LocalAddr().String()).
		Str("remote", c.rConn.RemoteAddr().String()).
		Msg("new remote conn")

	bufConn := netutil.NewBufferedConn(c.conn)
	proceed, err := c.forwardFirstMessage(ctx, bufConn)
	if err != nil || !proceed {
		return err
	}

	return c.tunnel(ctx, bufConn)
}

// dial connects to the destination, and writes the failure reply when it
// can't.
func (c *connectConn) dial(ctx context.Context) error {
	// The hop count and sequence numbers are learned only for a destination
	// that fakes may be sent to, so that the others do not evict it from the
	// hop estimator.
	if https := &c.cfg.HTTPS; !https.Skip && https.UsesFakes() {
		c.h.desyncer.PreparePassiveLearning(c.addrs)
	}

	rConn, err := netutil.DialFastest(
		ctx, "tcp", c.addrs, c.req.Port, netutil.DialOptions{
			Timeout: c.cfg.Conn.TCPTimeout,
			Control: netutil.NoAutoFlowLabelControl(c.logger),
		},
	)
	if err != nil {
		_ = proto.SOCKS5FailureResponse().Write(c.conn)
		return err
	}
	c.rConn = rConn

	return nil
}

func (c *connectConn) reply() error {
	if err := proto.SOCKS5SuccessResponse().
		Bind(net.IPv4zero).
		Port(0).
		Write(c.conn); err != nil {
		c.logger.Error().Err(err).Msg("failed to write socks5 success reply")
		return err
	}

	return nil
}

// forwardFirstMessage sends the client's first TLS message to the remote,
// desynced when it is a ClientHello. It does nothing when the client
// doesn't start with a TLS handshake. It reports false, without an error,
// when the client closes before sending a whole message.
func (c *connectConn) forwardFirstMessage(
	ctx context.Context,
	bufConn *netutil.BufferedConn,
) (bool, error) {
	b, err := bufConn.Peek(1)
	if err != nil || b[0] != byte(proto.TLSHandshake) {
		c.logger.Debug().Msg("not a tls handshake. fallback to pure tcp")
		return true, nil
	}

	tlsMsg, err := proto.ReadTLSMessage(bufConn)
	if err != nil {
		if err == io.EOF || err.Error() == "unexpected EOF" {
			return false, nil
		}
		c.logger.Trace().Err(err).Msgf("failed to read first message from client")
		return false, err
	}

	if !tlsMsg.IsClientHello() {
		c.logger.Debug().
			Int("len", tlsMsg.Len()).
			Msg("not a client hello. fallback to pure tcp")
		if _, err := c.rConn.Write(tlsMsg.Raw()); err != nil {
			return false, fmt.Errorf("failed to write initial bytes to remote: %w", err)
		}
		return true, nil
	}

	c.inspectReply = c.h.alerts.Inspector(
		c.logger, c.rConn, proxy.SNI(tlsMsg), c.req.FQDN,
	)
	c.logger.Debug().
		Int("len", tlsMsg.Len()).
		Msgf("client hello received <- %s", c.conn.RemoteAddr())
	n, err := c.h.desyncer.Desync(ctx, c.rConn, tlsMsg, &c.cfg.HTTPS, &c.cfg.Conn)
	if err != nil {
		return false, fmt.Errorf("failed to send client hello: %w", err)
	}
	c.logger.Debug().Int("len", n).Msgf("sent client hello -> %s", c.rConn.RemoteAddr())

	return true, nil
}

func (c *connectConn) tunnel(ctx context.Context, bufConn *netutil.BufferedConn) error {
	return netutil.RelayBidirectional(
		ctx,
		c.logger,
		bufConn,
		c.rConn,
		netutil.RelayOptions{
			OnFirstReply: c.inspectReply,
		},
	)
}

// resolve resolves the request's destination, selects its rule and
// checks the destination. An IP address, sent as such or as a name, is not
// looked up, and a domain name is. It sets the addresses its rule allows,
// and the config to apply. It leaves the config nil, without an error, when
// the request names no address to connect to. An empty domain name is
// malformed: it gets the failure reply, and the config stays nil.
//
// It refuses a destination that is the proxy itself, that has no IPv4
// address while the selected rule sets ipv6 = false, or that is a
// link-local address without a zone, and writes the failure reply for it.
func (c *connectConn) resolve(ctx context.Context) error {
	h, req, logger := c.h, c.req, c.logger

	var host string
	if req.IP != nil {
		// proto.ReadSocks5Request gives a 4- or 16-byte address; an
		// IPv4-mapped one is taken as the IPv4 address it maps.
		addr, ok := netip.AddrFromSlice(req.IP)
		if !ok {
			logger.Warn().Msg("invalid address in request")
			_ = proto.SOCKS5FailureResponse().Write(c.conn)
			return nil
		}
		host = addr.Unmap().String()
	} else if req.ATYP == proto.SOCKS5AddrTypeFQDN && req.FQDN == "" {
		logger.Warn().Msg("empty domain name in request")
		_ = proto.SOCKS5FailureResponse().Write(c.conn)
		return nil
	} else if req.ATYP == proto.SOCKS5AddrTypeFQDN {
		host = req.FQDN
	} else {
		logger.Trace().Msg("no addrs specified for this request. skipping")
		return nil
	}

	resolved, err := h.hosts.Resolve(ctx, logger, host)
	if err != nil {
		logger.Error().Str("domain", req.FQDN).Err(err).Msgf("dns lookup failed")
		_ = proto.SOCKS5HostUnreachableResponse().Write(c.conn)
		return err
	}

	err = proxy.ValidateRecursiveDestinations(
		resolved.Addrs,
		req.Port,
		&h.listenAddr,
	)
	if err != nil {
		logger.Debug().Err(err).Msg("error determining if valid destination")
		_ = proto.SOCKS5FailureResponse().Write(c.conn)
		return err
	}

	addrs, err := h.hosts.FilterIPv6Destinations(resolved)
	if err != nil {
		logger.Info().
			Str("dst", net.JoinHostPort(host, strconv.Itoa(req.Port))).
			Err(err).
			Msg("request is refused by policy")
		_ = proto.SOCKS5NotAllowedResponse().Write(c.conn)
		return err
	}

	// A link-local address is reachable only through the interface its zone
	// names, and a SOCKS5 address has no zone; only a literal sent as a
	// name can carry one.
	if len(addrs) == 1 && ipv6.NeedsZone(addrs[0]) && addrs[0].Zone() == "" {
		_ = proto.SOCKS5AddrNotSupportedResponse().Write(c.conn)
		return fmt.Errorf("link-local address %s has no zone", addrs[0])
	}

	c.addrs, c.cfg = addrs, resolved.Config
	return nil
}
