package main

import (
	"context"
	"sync"
	"time"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/server"
	"github.com/xvzc/spoofdpi/internal/server/tun"
)

// isNetworkSetupFatal reports whether a failure to set up the network config
// must end the run. The TUN server has no traffic without its routes, while
// the HTTP and SOCKS5 proxies still work when only the system proxy fails.
func isNetworkSetupFatal(mode config.AppModeType) bool {
	return mode == config.AppModeTUN
}

// checkLeftoversAfterReset warns about the network configuration of this run
// in mode that ResetJobs left in place.
func checkLeftoversAfterReset(logger zerolog.Logger, mode config.AppModeType) {
	if mode == config.AppModeTUN {
		tun.CheckLeftoversAfterReset(logger)
		return
	}
	server.CheckSystemProxyLeftoversAfterReset(logger)
}

// shutdownAfterLimit bounds how long shutdownAfter holds the server up while
// fn runs, so a hung reset command cannot keep the server from stopping.
const shutdownAfterLimit = 5 * time.Second

// shutdownAfter returns a context for the server that ends once ctx is done
// and fn has returned, or shutdownAfterLimit after ctx is done, so fn runs
// while the server is still up. It keeps ctx's values. The returned func runs
// fn now if it has not run yet, and ends the context.
func shutdownAfter(ctx context.Context, fn func()) (context.Context, func()) {
	serveCtx, stop := context.WithCancel(context.WithoutCancel(ctx))
	runNow := runOnceWhenDone(ctx, func() {
		limit := time.AfterFunc(shutdownAfterLimit, stop)
		defer limit.Stop()
		defer stop()
		fn()
	})
	return serveCtx, func() {
		defer stop()
		runNow()
	}
}

// runOnceWhenDone runs fn once, as soon as ctx is done, and returns a func
// that runs fn now if it has not run yet. A call of the returned func while
// fn is running waits for fn to return.
func runOnceWhenDone(ctx context.Context, fn func()) func() {
	once := sync.OnceFunc(fn)
	stop := context.AfterFunc(ctx, once)

	return func() {
		stop()
		once()
	}
}
