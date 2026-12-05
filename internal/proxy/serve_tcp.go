package proxy

import (
	"context"
	"errors"
	"net"

	"github.com/rs/zerolog"
)

// ServeTCP accepts connections on ln and runs handle for each in a goroutine
// tracked by conns until ctx is cancelled; it then closes ln, waits at most
// ShutdownSafetyTimeout for open connections to end, and returns.
func ServeTCP(
	ctx context.Context,
	logger zerolog.Logger,
	ln *net.TCPListener,
	conns *ConnTracker,
	handle func(ctx context.Context, conn net.Conn),
) {
	// Closing the listener when ctx ends makes Accept return net.ErrClosed.
	stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stop()

	var backoff Backoff
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				break
			}

			logger.Error().Err(err).Msg("failed to accept new connection")
			backoff.Wait(ctx)

			continue
		}
		backoff.Reset()

		conns.Go(ctx, conn, func(ctx context.Context) {
			handle(ctx, conn)
		})
	}

	if !conns.Wait(ShutdownSafetyTimeout) {
		logger.Warn().
			Int64("count", conns.Active()).
			Msg("connections still open at shutdown")
	}
}
