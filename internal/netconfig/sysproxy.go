package netconfig

import (
	"context"
	"net"

	"github.com/rs/zerolog"
)

// SystemProxy is the network config of the HTTP and SOCKS5 modes: the
// system proxy, through a PAC file, points at the proxy.
type SystemProxy struct {
	logger zerolog.Logger
	// pacTarget is the proxy the PAC file names, such as
	// "PROXY 127.0.0.1:8080".
	pacTarget string
}

// NewSystemProxy returns the SystemProxy that points the system at the
// proxy listening on listenAddr. scheme is the PAC keyword of the proxy:
// "PROXY" for an HTTP proxy, "SOCKS5" for a SOCKS5 one.
func NewSystemProxy(
	logger zerolog.Logger,
	scheme string,
	listenAddr net.TCPAddr,
) *SystemProxy {
	return &SystemProxy{
		logger:    logger,
		pacTarget: scheme + " " + pacProxyHostPort(listenAddr),
	}
}

// BuildJobs builds the jobs that point the system proxy at the proxy, for
// ApplyJobs. There are jobs only on darwin and Windows, where it also
// starts the PAC server the system proxy points at, which shuts down when
// ctx is cancelled; elsewhere it returns none.
func (p *SystemProxy) BuildJobs(ctx context.Context) ([]NetworkJob, error) {
	return setupSystemProxy(ctx, p.logger, p.pacTarget)
}

// CheckLeftoversAfterReset warns about the system proxy configuration of
// this run that ResetJobs left in place.
func (p *SystemProxy) CheckLeftoversAfterReset(logger zerolog.Logger) {
	checkSystemProxyLeftoversAfterReset(logger)
}
