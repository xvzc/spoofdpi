package http

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"time"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/logging"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/proto"
	"github.com/xvzc/spoofdpi/internal/server"
)

type HTTPProxy struct {
	*server.TCPServer
	httpHandler  *HTTPHandler
	httpsHandler *HTTPSHandler
	// requestTimeout bounds the wait for the first request of a
	// connection. Zero means no bound.
	requestTimeout time.Duration
}

func NewHTTPProxy(
	logger zerolog.Logger,
	httpHandler *HTTPHandler,
	httpsHandler *HTTPSHandler,
	listenAddr net.TCPAddr,
	requestTimeout time.Duration,
) *HTTPProxy {
	return &HTTPProxy{
		TCPServer:      server.NewTCPServer(logger, listenAddr),
		httpHandler:    httpHandler,
		httpsHandler:   httpsHandler,
		requestTimeout: requestTimeout,
	}
}

// Start binds the listening socket and handles connections in the
// background until ctx is cancelled; Wait returns once they are done.
func (p *HTTPProxy) Start(ctx context.Context) error {
	return p.TCPServer.Start(ctx, p.handleNewConnection)
}

func (p *HTTPProxy) SetupNetworkJobs(ctx context.Context) ([]server.NetworkJob, error) {
	return server.SetupSystemProxy(
		ctx,
		p.Logger(),
		"PROXY "+server.PACProxyHostPort(p.ListenAddr()),
	)
}

func (p *HTTPProxy) handleNewConnection(ctx context.Context, conn net.Conn) {
	logger := logging.WithLocalScope(ctx, p.Logger(), "conn_init")

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer netutil.CloseConns(conn)

	// The handlers read conn through the buffer the request is read with,
	// which may hold the bytes the client sent after the request, such as
	// a ClientHello sent without waiting for the reply to a CONNECT.
	bufConn := netutil.NewBufferedConn(conn)
	conn = bufConn

	// A client that sends no request, or speaks another protocol, would
	// otherwise hold the connection until it gives up.
	if p.requestTimeout > 0 {
		_ = conn.SetReadDeadline(time.Now().Add(p.requestTimeout))
	}
	req, err := proto.ReadHttpRequest(bufConn.Reader())
	if err != nil {
		// The server closes conn and cancels ctx when it shuts down.
		shutdown := ctx.Err() != nil || errors.Is(err, net.ErrClosed)
		switch {
		case err == io.EOF || shutdown:
		case errors.Is(err, os.ErrDeadlineExceeded):
			logger.Debug().Err(err).Msg("no http request in time")
		default:
			logger.Warn().Err(err).Msg("failed to read http request")
		}

		return
	}
	_ = conn.SetReadDeadline(time.Time{})

	logger.Debug().Str("from", conn.RemoteAddr().String()).Str("host", req.Host).
		Msg("new request")

	if !req.IsValidMethod() {
		logger.Warn().Str("method", req.Method).Msg("unsupported method. abort")
		_ = proto.HTTPNotImplementedResponse().Write(conn)

		return
	}

	logger.Debug().
		Str("method", req.Method).
		Str("from", conn.RemoteAddr().String()).
		Msg("new request")

	var handleErr error
	if req.IsConnectMethod() {
		handleErr = p.httpsHandler.Handle(ctx, conn, req)
	} else {
		handleErr = p.httpHandler.Handle(ctx, conn, req)
	}

	if handleErr == nil { // Early exit if no error found
		return
	}

	logger.Warn().Err(handleErr).Msg("error handling request")
}
