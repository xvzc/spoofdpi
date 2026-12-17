// Package http implements the HTTP proxy. It serves plain HTTP requests, and
// CONNECT requests for HTTPS, where it desyncs the client's TLS Client Hello
// before relaying the connection.
package http

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/logging"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/proto"
	"github.com/xvzc/spoofdpi/internal/proxy"
)

type Proxy struct {
	logger     zerolog.Logger
	listenAddr net.TCPAddr

	listener *net.TCPListener
	conns    proxy.ConnTracker
	// done is closed once the proxy started by Start has shut down. It is
	// nil before Start succeeds.
	done         chan struct{}
	httpHandler  *HTTPHandler
	httpsHandler *HTTPSHandler
	// requestTimeout bounds the wait for the first request of a
	// connection. Zero means no bound.
	requestTimeout time.Duration
}

func NewProxy(
	logger zerolog.Logger,
	httpHandler *HTTPHandler,
	httpsHandler *HTTPSHandler,
	listenAddr net.TCPAddr,
	requestTimeout time.Duration,
) *Proxy {
	return &Proxy{
		logger:         logger,
		listenAddr:     listenAddr,
		httpHandler:    httpHandler,
		httpsHandler:   httpsHandler,
		requestTimeout: requestTimeout,
	}
}

// Start binds the listening socket and handles connections in the
// background until ctx is cancelled; Wait returns once they are done.
func (p *Proxy) Start(ctx context.Context) error {
	listener, err := net.ListenTCP("tcp", &p.listenAddr)
	if err != nil {
		return fmt.Errorf(
			"error creating listener on %s: %w",
			p.listenAddr.String(),
			err,
		)
	}
	p.listener = listener
	p.done = make(chan struct{})

	go func() {
		defer close(p.done)
		proxy.ServeTCP(ctx, p.logger, p.listener, &p.conns, p.handleNewConnection)
	}()

	return nil
}

// Wait blocks until the proxy started by Start has shut down, and returns
// nil on a normal stop. It returns at once if Start was not called or
// failed.
func (p *Proxy) Wait() error {
	if p.done == nil {
		return nil
	}
	<-p.done

	return nil
}

// Addr returns the address the proxy was configured to listen on.
func (p *Proxy) Addr() string {
	return p.listenAddr.String()
}

// StartedConns returns how many accepted connections the proxy has started
// handling. It only grows.
func (p *Proxy) StartedConns() uint64 {
	return p.conns.Started()
}

func (p *Proxy) handleNewConnection(ctx context.Context, conn net.Conn) {
	logger := logging.WithLocalScope(ctx, p.logger, "conn_init")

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

	logger.Debug().
		Str("method", req.Method).
		Str("host", req.Host).
		Str("from", conn.RemoteAddr().String()).
		Msg("new request")

	if !req.IsValidMethod() {
		logger.Warn().Str("method", req.Method).Msg("unsupported method. abort")
		_ = proto.HTTPNotImplementedResponse().Write(conn)

		return
	}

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
