// Package measure makes the measurements of the path to a server that need
// nothing of spoofdpi's configuration: hop counts by TTL scans, how a DPI
// answers a TLS ClientHello or a QUIC Initial for a site, where on the path
// it acts, and whether a server speaks QUIC. It sends from sockets of its
// own, over IPv4, except ScanQUICSupport, which takes an IPv6 address too,
// and FindSafeSNI, which dials both families through the system resolver.
// Callers that send more packets on the connection do it through the hooks
// of TLSHello and QUICInitial, and open the capture ScanDPILocation needs.
package measure

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"syscall"
	"time"

	"github.com/xvzc/spoofdpi/internal/netutil"
)

// BenignSNI is the server name of the benign ClientHellos and Initials:
// one a DPI is not expected to block.
const BenignSNI = "example.com"

// Config sets how a measurement connects and waits.
type Config struct {
	// Timeout bounds each connect and each wait for an answer.
	Timeout time.Duration
	// DialTCP and DialUDP open a connection to addr whose packets leave with
	// TTL ttl, or with the system's default TTL when ttl is 0. nil means
	// the system's tcp4 or udp4 dialer.
	DialTCP func(ctx context.Context, ttl int, addr netip.AddrPort) (net.Conn, error)
	DialUDP func(ctx context.Context, ttl int, addr netip.AddrPort) (net.Conn, error)
	// MaxTTL is the highest TTL the hop scans try, and Stagger the delay
	// between the starts of two attempts of a scan round.
	MaxTTL  int
	Stagger time.Duration
	// Recheck and Limit are how often a residual wait sends its benign
	// ClientHello or Initial again while it is blocked, and for how long.
	Recheck, Limit time.Duration
	// Step, if not nil, is told what a scan does next, such as "connect"
	// or "position TTL 3".
	Step func(name string)
	// Waiting, if not nil, is told that a residual wait that started at
	// start, for up to limit, waits for the next try.
	Waiting func(start time.Time, limit time.Duration)
}

// dialFunc opens a connection as Config.DialTCP does.
type dialFunc = func(ctx context.Context, ttl int, addr netip.AddrPort) (net.Conn, error)

// dialTCP returns cfg.DialTCP, or the system's tcp4 dialer.
func (cfg Config) dialTCP() dialFunc {
	if cfg.DialTCP != nil {
		return cfg.DialTCP
	}
	return dialer("tcp4")
}

// dialUDP returns cfg.DialUDP, or the system's udp4 dialer.
func (cfg Config) dialUDP() dialFunc {
	if cfg.DialUDP != nil {
		return cfg.DialUDP
	}
	return dialer("udp4")
}

// step tells cfg.Step, if any, that the scan does name next.
func (cfg Config) step(name string) {
	if cfg.Step != nil {
		cfg.Step(name)
	}
}

// waiting tells cfg.Waiting, if any, that a residual wait waits.
func (cfg Config) waiting(start time.Time, limit time.Duration) {
	if cfg.Waiting != nil {
		cfg.Waiting(start, limit)
	}
}

// dialer returns a dialFunc for network, "tcp4" or "udp4". A UDP socket
// reports an ICMP port unreachable, which the UDP scans read as an answer
// of the server's host.
func dialer(network string) dialFunc {
	return func(ctx context.Context, ttl int, addr netip.AddrPort) (net.Conn, error) {
		d := net.Dialer{}
		if ttl > 0 {
			d.Control = ttlControl(ttl)
		}
		conn, err := d.DialContext(ctx, network, addr.String())
		if err != nil {
			return nil, err
		}
		if udpConn, isUDP := conn.(*net.UDPConn); isUDP {
			if err := netutil.ReportPortUnreachable(udpConn); err != nil {
				_ = conn.Close()
				return nil, err
			}
		}
		return conn, nil
	}
}

// ttlControl returns a net.Dialer Control function that sets the IPv4 TTL
// of the socket. Control runs before connect, so the TTL applies to the
// TCP SYN too.
func ttlControl(ttl int) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		return netutil.SetRawConnTTL(c, true, ttl)
	}
}

// dialTCPAttempt makes one connection attempt, bounded by the timeout.
func dialTCPAttempt(
	ctx context.Context,
	cfg Config,
	ttl int,
	addr netip.AddrPort,
) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()
	return cfg.dialTCP()(ctx, ttl, addr)
}

// closeReset closes conn with an RST, so that the server does not keep
// the connection around.
func closeReset(conn net.Conn) {
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetLinger(0)
	}
	_ = conn.Close()
}

// sleep waits for d and reports whether ctx is still not done.
func sleep(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// localErrnos are the errors of a socket call that fail on this host,
// for lack of resources or of a usable local address, without a packet
// reaching the network.
var localErrnos = []syscall.Errno{
	syscall.EMFILE,
	syscall.ENFILE,
	syscall.ENOBUFS,
	syscall.ENOMEM,
	syscall.EADDRNOTAVAIL,
	syscall.EADDRINUSE,
}

// localErrnoNames are the names of the errors in localErrnos.
var localErrnoNames = map[syscall.Errno]string{
	syscall.EMFILE:        "EMFILE",
	syscall.ENFILE:        "ENFILE",
	syscall.ENOBUFS:       "ENOBUFS",
	syscall.ENOMEM:        "ENOMEM",
	syscall.EADDRNOTAVAIL: "EADDRNOTAVAIL",
	syscall.EADDRINUSE:    "EADDRINUSE",
}

// localError returns the local error err is, if it is one. An attempt
// that fails with it says nothing about the path to the server.
func localError(err error) (syscall.Errno, bool) {
	errno, ok := netutil.SocketErrno(err)
	if !ok {
		return 0, false
	}
	return errno, slices.Contains(localErrnos, errno)
}

// localErrorReason is the reason given for a local error, such as
// "local error: too many open files".
func localErrorReason(errno syscall.Errno) string {
	return "local error: " + errno.Error()
}

// LocalErrorName returns the name of the local error whose message is msg,
// such as "EMFILE" for "too many open files", or msg itself when it is not
// a known one.
func LocalErrorName(msg string) string {
	for errno, name := range localErrnoNames {
		if errno.Error() == msg {
			return name
		}
	}
	return msg
}

// The bounds of the wait for an answer in the position check.
const (
	minPositionWait = 500 * time.Millisecond
	positionWaitPad = 200 * time.Millisecond
)

// positionWait is how long a position attempt waits for an answer: four
// round trips plus some slack, but at least minPositionWait and at most
// timeout.
func positionWait(rtt, timeout time.Duration) time.Duration {
	return min(max(4*rtt+positionWaitPad, minPositionWait), timeout)
}
