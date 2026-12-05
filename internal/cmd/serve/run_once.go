package serve

import (
	"context"
	"sync"
	"time"
)

// shutdownAfterLimit bounds how long shutdownAfter holds the server up while
// fn runs, so a slow reset cannot keep the server from stopping. Each reset
// command has its own timeout, so fn, and the returned func that waits for
// it, end too, if later.
const shutdownAfterLimit = 5 * time.Second

// shutdownAfter calls stop, which stops the server, once ctx is done and fn
// has returned, or shutdownAfterLimit after ctx is done, so fn runs while
// the server is still up. The returned func runs fn now if it has not run
// yet, and calls stop.
func shutdownAfter(ctx context.Context, stop func(), fn func()) func() {
	runNow := runOnceWhenDone(ctx, func() {
		limit := time.AfterFunc(shutdownAfterLimit, stop)
		defer limit.Stop()
		defer stop()
		fn()
	})
	return func() {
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
