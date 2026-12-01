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
	// done is closed once the server started by Start has shut down. It is
	// nil before Start succeeds.
	done chan struct{}
}

// NewTCPServer returns a TCPServer that will listen on listenAddr.
func NewTCPServer(logger zerolog.Logger, listenAddr net.TCPAddr) *TCPServer {
	return &TCPServer{logger: logger, listenAddr: listenAddr}
}

// Start binds the listening socket, then accepts connections in the
// background and runs handle for each in a tracked goroutine until ctx is
// cancelled. It returns without blocking. Once ctx is cancelled the server
// stops accepting and waits at most ShutdownSafetyTimeout for open
// connections to end; Wait returns after that.
func (s *TCPServer) Start(
	ctx context.Context,
	handle func(ctx context.Context, conn net.Conn),
) error {
	listener, err := net.ListenTCP("tcp", &s.listenAddr)
	if err != nil {
		return fmt.Errorf(
			"error creating listener on %s: %w",
			s.listenAddr.String(),
			err,
		)
	}
	s.listener = listener
	s.done = make(chan struct{})

	go func() {
		defer close(s.done)
		s.serve(ctx, handle)
	}()

	return nil
}

// Wait blocks until the server started by Start has shut down, and returns
// nil on a normal stop. It returns at once if Start was not called or
// failed.
func (s *TCPServer) Wait() error {
	if s.done == nil {
		return nil
	}
	<-s.done

	return nil
}

// serve runs the accept loop of Start until ctx is cancelled, then waits at
// most ShutdownSafetyTimeout for open connections to end.
func (s *TCPServer) serve(
	ctx context.Context,
	handle func(ctx context.Context, conn net.Conn),
) {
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
// ListenAddr when the configured port is 0. It returns nil before Start.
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
