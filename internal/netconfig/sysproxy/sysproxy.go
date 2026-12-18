// Package sysproxy points the operating system's proxy settings at the HTTP or
// SOCKS5 proxy of a spoofdpi run, through a PAC file that it serves, and
// restores them on reset. It works on darwin and Windows; on other systems it
// does nothing. The jobs it builds and the leftovers it reports follow the
// netconfig package.
package sysproxy

import (
	"context"
	"net"
	"strconv"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/netconfig"
)

// Proxy is the network config of the HTTP and SOCKS5 modes: the
// system proxy, through a PAC file, points at the proxy.
type Proxy struct {
	logger zerolog.Logger
	// pacTarget is the proxy the PAC file names, such as
	// "PROXY 127.0.0.1:8080".
	pacTarget string
}

// New returns the Proxy that points the system at the
// proxy listening on listenAddr. scheme is the PAC keyword of the proxy:
// "PROXY" for an HTTP proxy, "SOCKS5" for a SOCKS5 one.
func New(
	logger zerolog.Logger,
	scheme string,
	listenAddr net.TCPAddr,
) *Proxy {
	return &Proxy{
		logger:    logger,
		pacTarget: scheme + " " + pacProxyHostPort(listenAddr),
	}
}

// BuildJobs builds the jobs that point the system proxy at the proxy, for
// netconfig.ApplyJobs. There are jobs only on darwin and Windows, where it also
// starts the PAC server the system proxy points at, which shuts down when
// ctx is cancelled; elsewhere it returns none.
func (p *Proxy) BuildJobs(ctx context.Context) ([]netconfig.NetworkJob, error) {
	return setupSystemProxy(ctx, p.logger, p.pacTarget)
}

// CleanLeftovers restores the auto proxy configuration that an earlier run
// in a proxy mode replaced and left replaced when it ended without
// restoring it, such as on a crash. It runs at startup in every mode and
// never fails the start. On systems without system proxy support, it does
// nothing.
//
// Only an auto proxy URL of a spoofdpi PAC server that refuses connections
// is replaced; a live instance, another server on the port, and a PAC
// server that does not answer in time are left as they are.
//
// On darwin, only an enabled auto proxy URL is replaced, by the
// configuration that it carries, looked through as autoProxyToRestore says;
// without one, the auto proxy is turned off.
//
// On Windows, the URL is replaced by the AutoConfigURL that it carries,
// looked through as autoConfigURLToRestore says; without one, it is
// deleted.
func CleanLeftovers(logger zerolog.Logger) {
	cleanSystemLeftovers(logger)
}

// CheckLeftoversAfterReset warns about the system proxy configuration of
// this run that netconfig.ResetJobs left in place.
func (p *Proxy) CheckLeftoversAfterReset(logger zerolog.Logger) {
	checkSystemProxyLeftoversAfterReset(logger)
}

// pacProxyHostPort returns the host:port that a PAC file on this machine
// points at to reach a proxy listening on listen. An unspecified address
// (0.0.0.0, ::) becomes 127.0.0.1, which a Go listener on either accepts;
// any other address is used as it is, with brackets for IPv6.
func pacProxyHostPort(listen net.TCPAddr) string {
	port := strconv.Itoa(listen.Port)
	if listen.IP == nil || listen.IP.IsUnspecified() {
		return net.JoinHostPort("127.0.0.1", port)
	}
	return net.JoinHostPort(listen.IP.String(), port)
}
