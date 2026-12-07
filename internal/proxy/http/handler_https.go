package http

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/desync"
	"github.com/xvzc/spoofdpi/internal/logging"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/proto"
	"github.com/xvzc/spoofdpi/internal/proxy"
)

type HTTPSHandler struct {
	logger     zerolog.Logger
	hosts      *proxy.HostResolver
	listenAddr net.TCPAddr
	desyncer   *desync.TLSDesyncer
	alerts     *proxy.TLSAlertWatcher
}

func NewHTTPSHandler(
	logger zerolog.Logger,
	desyncer *desync.TLSDesyncer,
	alerts *proxy.TLSAlertWatcher,
	hosts *proxy.HostResolver,
	listenAddr net.TCPAddr,
) *HTTPSHandler {
	return &HTTPSHandler{
		logger:     logger,
		hosts:      hosts,
		listenAddr: listenAddr,
		desyncer:   desyncer,
		alerts:     alerts,
	}
}

// Handle serves one CONNECT request read from lConn.
func (h *HTTPSHandler) Handle(
	ctx context.Context,
	lConn net.Conn,
	req *proto.HTTPRequest,
) error {
	c := &httpsConn{h: h, conn: lConn, req: req}
	return c.serve(ctx)
}

// httpsConn is one CONNECT request. It owns the remote connection it dials
// and closes it when serve returns.
type httpsConn struct {
	h      *HTTPSHandler
	conn   net.Conn
	req    *proto.HTTPRequest
	logger zerolog.Logger

	addrs []netip.Addr
	port  int
	dst   proxy.ResolvedHost
	rConn net.Conn
	sni   string

	// inspectReply checks the server's first reply for a TLS alert. It is nil
	// unless a ClientHello was sent.
	inspectReply func(first []byte)
}

func (c *httpsConn) serve(ctx context.Context) error {
	c.logger = logging.WithLocalScope(ctx, c.h.logger, "https")

	var ok bool
	c.addrs, c.port, c.dst, ok = resolveRequest(
		ctx, c.logger, c.conn, c.req, c.h.hosts, &c.h.listenAddr,
	)
	if !ok {
		return nil
	}

	// The sniffer learns the hop count and sequence numbers of a connection
	// from its SYN/ACK only for a registered destination, and the SNI, whose
	// rule may send fakes, comes after it: the destination is registered
	// whatever the rule.
	c.h.desyncer.PreparePassiveLearning(c.addrs)

	proceed, err := c.reply()
	if err != nil || !proceed {
		return err
	}

	if err := c.dial(ctx); err != nil {
		return err
	}
	defer netutil.CloseConns(c.rConn)

	c.logger.Debug().
		Str("local", c.rConn.LocalAddr().String()).
		Str("remote", c.rConn.RemoteAddr().String()).
		Msg("new remote conn")

	proceed, err = c.desync(ctx)
	if err != nil || !proceed {
		return err
	}

	return c.tunnel(ctx)
}

// reply sends 200 Connection Established. It reports false, without an
// error, when the client has gone away.
func (c *httpsConn) reply() (bool, error) {
	if err := proto.HTTPConnectionEstablishedResponse().Write(c.conn); err != nil {
		if !netutil.IsConnectionResetByPeer(err) && !errors.Is(err, io.EOF) {
			c.logger.Trace().Err(err).Msgf("proxy handshake error")
			return false, fmt.Errorf("failed to handle proxy handshake: %w", err)
		}
		return false, nil
	}
	c.logger.Trace().Msgf("sent 200 connection established -> %s", c.conn.RemoteAddr())

	return true, nil
}

func (c *httpsConn) dial(ctx context.Context) error {
	rConn, err := netutil.DialFastest(
		ctx, "tcp", c.addrs, c.port, netutil.DialOptions{
			Timeout: c.dst.Conn.Conn.TCPTimeout,
			Control: netutil.NoAutoFlowLabelControl(c.logger),
		},
	)
	if err != nil {
		return err
	}
	c.rConn = rConn

	return nil
}

// desync reads the client's ClientHello and sends it to the remote with
// the desync of the tls rule of its SNI, else of the requested host. It
// reports false, without an error, when the client closes before
// sending a whole message. A first message that is not a ClientHello is
// sent as it is, so the connection is relayed as plain tcp.
func (c *httpsConn) desync(ctx context.Context) (bool, error) {
	tlsMsg, err := proto.ReadTLSMessage(c.conn)
	if err != nil {
		if err == io.EOF || err.Error() == "unexpected EOF" {
			return false, nil
		}
		c.logger.Trace().Err(err).Msgf("failed to read first message from client")
		return false, err
	}

	hello, err := proto.ParseTLSClientHello(tlsMsg)
	if err != nil {
		ev := c.logger.Warn()
		if errors.Is(err, proto.ErrNotClientHello) {
			ev = c.logger.Debug()
		}
		ev.Err(err).
			Int("len", tlsMsg.Len()).
			Msg("not a usable client hello. fallback to pure tcp")
		if _, err := c.rConn.Write(tlsMsg.Raw()); err != nil {
			return false, fmt.Errorf("failed to write initial bytes to remote: %w", err)
		}
		return true, nil
	}

	c.logger.Debug().
		Int("len", tlsMsg.Len()).
		Msgf("client hello received <- %s", c.conn.RemoteAddr())

	c.sni = hello.SNI()
	c.inspectReply = c.h.alerts.Inspector(c.logger, c.rConn, c.sni, c.req.ExtractHost())
	tls := c.h.hosts.Policy.TLSFor(c.logger, c.sni, c.dst.Name, c.dst.RuleAddrs)

	res, err := c.h.desyncer.Desync(
		ctx,
		c.rConn,
		hello,
		&tls.TLS,
		tls.SafeSNI,
		&tls.FakeTTL,
	)
	if err != nil {
		return false, fmt.Errorf("failed to send client hello: %w", err)
	}

	c.logger.Debug().
		Int("len", res.Written).
		Msgf("sent client hello -> %s", c.rConn.RemoteAddr())

	return true, nil
}

func (c *httpsConn) tunnel(ctx context.Context) error {
	return netutil.RelayBidirectional(
		ctx,
		c.logger,
		c.conn,
		c.rConn,
		netutil.RelayOptions{
			OnFirstReply: c.inspectReply,
			HandleErrs:   netutil.BlockedIfReset,
		},
	)
}
