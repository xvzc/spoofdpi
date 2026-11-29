package http

import (
	"context"
	"fmt"
	"net"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/dns"
	"github.com/xvzc/spoofdpi/internal/logging"
	"github.com/xvzc/spoofdpi/internal/nat64"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/proto"
	"github.com/xvzc/spoofdpi/internal/rule"
)

type HTTPHandler struct {
	proxyDeps
}

func NewHTTPHandler(
	logger zerolog.Logger,
	resolver dns.Resolver,
	ruleSet *rule.RuleSet,
	translator *nat64.Translator,
	listenAddr net.TCPAddr,
	cfg *config.RuntimeConfig,
) *HTTPHandler {
	return &HTTPHandler{proxyDeps{
		logger:     logger,
		resolver:   resolver,
		ruleSet:    ruleSet,
		translator: translator,
		listenAddr: listenAddr,
		cfg:        cfg,
	}}
}

// Handle serves one plain HTTP request read from lConn.
func (h *HTTPHandler) Handle(
	ctx context.Context,
	lConn net.Conn,
	req *proto.HTTPRequest,
) error {
	c := &httpConn{h: h, conn: lConn, req: req}
	return c.serve(ctx)
}

// httpConn is one plain HTTP request. It owns the remote connection it dials
// and closes it when serve returns. The request is the last one on the
// client connection, so that each later request comes on a new connection
// and gets its own destination and rule.
type httpConn struct {
	h      *HTTPHandler
	conn   net.Conn
	req    *proto.HTTPRequest
	logger zerolog.Logger

	dst     *netutil.Destination
	matched *config.Rule
	cfg     *config.RuntimeConfig
	rConn   net.Conn
}

func (c *httpConn) serve(ctx context.Context) error {
	c.logger = logging.WithLocalScope(ctx, c.h.logger, "http")

	var ok bool
	c.dst, c.matched, c.cfg, ok = c.h.selectDestination(ctx, c.logger, c.conn, c.req)
	if !ok || !c.h.checkDestination(c.logger, c.conn, c.dst, c.matched) {
		return nil
	}

	if err := c.dial(ctx); err != nil {
		return err
	}
	defer netutil.CloseConns(c.rConn)

	c.logger.Debug().
		Str("local", c.rConn.LocalAddr().String()).
		Str("remote", c.rConn.RemoteAddr().String()).
		Msg("new remote conn")

	if err := c.forward(); err != nil {
		return err
	}

	return c.tunnel(ctx)
}

// dial connects to the destination, and writes a 502 when it can't.
func (c *httpConn) dial(ctx context.Context) error {
	rConn, err := netutil.DialFastest(
		ctx, c.dst, "tcp", netutil.DialOptions{
			Timeout: c.cfg.Conn.TCPTimeout,
			Control: netutil.NoAutoFlowLabelControl(c.logger),
		},
	)
	if err != nil {
		_ = proto.HTTPBadGatewayResponse().Write(c.conn)
		return err
	}
	c.rConn = rConn

	return nil
}

// forward sends the request to the remote in the form a proxy sends it.
// Unless the request upgrades the connection to another protocol, it asks
// the remote to close the connection after its response.
func (c *httpConn) forward() error {
	if !c.req.IsUpgrade() {
		c.req.SetConnectionClose()
	}

	if err := c.req.WriteProxy(c.rConn); err != nil {
		return fmt.Errorf("failed to send request: %w", err)
	}

	return nil
}

// tunnel copies between the conns until either side closes, and then closes
// both. The remote closes after its response to a request forwarded with
// "Connection: close", which closes the client conn as well.
func (c *httpConn) tunnel(ctx context.Context) error {
	return netutil.RelayBidirectional(
		ctx,
		c.logger,
		c.conn,
		c.rConn,
		netutil.RelayOptions{},
	)
}
