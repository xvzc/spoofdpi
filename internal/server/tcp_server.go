package server

import (
	"context"
	"errors"
	"fmt"
	"net"

	"github.com/rs/zerolog"
)

// TCPServer is the TCP accept loop that the HTTP and SOCKS5 proxies share.
// It owns the listener and tracks the connections it accepts; the proxy
// supplies what happens to each one.
type TCPServer struct {
	logger     zerolog.Logger
	listenAddr net.TCPAddr

	listener *net.TCPListener
	conns    ConnTracker
}

// NewTCPServer returns a TCPServer that will listen on listenAddr.
func NewTCPServer(logger zerolog.Logger, listenAddr net.TCPAddr) *TCPServer {
	return &TCPServer{logger: logger, listenAddr: listenAddr}
}

// Listen binds the listening socket and returns without blocking.
func (s *TCPServer) Listen() error {
	listener, err := net.ListenTCP("tcp", &s.listenAddr)
	if err != nil {
		return fmt.Errorf(
			"error creating listener on %s: %w",
			s.listenAddr.String(),
			err,
		)
	}
	s.listener = listener

	return nil
}

// Serve accepts connections and runs handle for each in a tracked goroutine
// until ctx is cancelled. It then waits at most ShutdownSafetyTimeout for
// open connections to end. It returns nil on a normal stop.
func (s *TCPServer) Serve(
	ctx context.Context,
	handle func(ctx context.Context, conn net.Conn),
) error {
	// Closing the listener when ctx ends makes Accept return net.ErrClosed.
	stop := context.AfterFunc(ctx, func() { _ = s.listener.Close() })
	defer stop()

	var backoff Backoff
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				break
			}

			s.logger.Error().Err(err).Msg("failed to accept new connection")
			backoff.Wait(ctx)

			continue
		}
		backoff.Reset()

		s.conns.Go(ctx, conn, func(ctx context.Context) {
			handle(ctx, conn)
		})
	}

	if !s.conns.Wait(ShutdownSafetyTimeout) {
		s.logger.Warn().
			Int64("count", s.conns.Active()).
			Msg("connections still open at shutdown")
	}

	return nil
}

// Addr returns the address the server was configured to listen on.
func (s *TCPServer) Addr() string {
	return s.listenAddr.String()
}

// Logger returns the logger the server was created with.
func (s *TCPServer) Logger() zerolog.Logger {
	return s.logger
}

// ListenAddr returns the address the server was configured to listen on.
func (s *TCPServer) ListenAddr() net.TCPAddr {
	return s.listenAddr
}

// BoundAddr returns the address of the listening socket, which differs from
// ListenAddr when the configured port is 0. It returns nil before Listen.
func (s *TCPServer) BoundAddr() net.Addr {
	if s.listener == nil {
		return nil
	}

	return s.listener.Addr()
}

// ActiveConns returns how many accepted connections are being handled.
func (s *TCPServer) ActiveConns() int64 {
	return s.conns.Active()
}
