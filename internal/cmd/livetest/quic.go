package livetest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xvzc/spoofdpi/internal/proto"
)

// quicSupportSNI is the server name of the Initials that check whether a
// server speaks QUIC: a name that a DPI is not expected to block.
const quicSupportSNI = "example.com"

// quicSupportTries is the number of Initials that check whether a server
// speaks QUIC, within the timeout.
const quicSupportTries = 2

// errSOCKS reports a SOCKS5 reply that refuses the request or breaks the
// protocol.
var errSOCKS = errors.New("SOCKS5 failure")

// quicSites returns the sites of sites, in order, whose servers speak QUIC
// on their port by supports, checked at the same time.
func quicSites(
	ctx context.Context,
	sites []site,
	supports func(ctx context.Context, s site) bool,
) []site {
	supported := make([]bool, len(sites))
	var wg sync.WaitGroup
	for i, s := range sites {
		wg.Go(func() { supported[i] = supports(ctx, s) })
	}
	wg.Wait()

	var speaking []site
	for i, s := range sites {
		if supported[i] {
			speaking = append(speaking, s)
		}
	}
	return speaking
}

// quicResolver returns the resolver of the QUIC support check: one that
// asks the --dns-addr server of commonArgs when they set one and leave
// --dns-mode at udp, as spoofdpi then does, and the system's otherwise.
func quicResolver(commonArgs []string) *net.Resolver {
	addr, ok := optionValue(commonArgs, "dns-addr")
	if !ok {
		return net.DefaultResolver
	}
	if mode, ok := optionValue(commonArgs, "dns-mode"); ok && mode != "udp" {
		return net.DefaultResolver
	}
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var dialer net.Dialer
			return dialer.DialContext(ctx, network, addr)
		},
	}
}

// optionValue returns the value of the last --name option of args, given
// as --name=VALUE or as --name VALUE.
func optionValue(args []string, name string) (value string, ok bool) {
	for i := 0; i < len(args); i++ {
		if v, found := strings.CutPrefix(args[i], "--"+name+"="); found {
			value, ok = v, true
		} else if args[i] == "--"+name && i+1 < len(args) {
			i++
			value, ok = args[i], true
		}
	}
	return value, ok
}

// quicSupportBound is how long quicSupported can take with timeout: the
// lookup, then the Initials.
func quicSupportBound(timeout time.Duration) time.Duration {
	return 2 * timeout
}

// quicSupported reports whether the server of host answers a QUIC v1
// Initial on port, sent directly rather than through spoofdpi. It looks
// host up with resolver, within timeout, then checks every address it
// has at the same time, each with up to quicSupportTries Initials for
// quicSupportSNI within another timeout; one that answers is enough.
func quicSupported(
	ctx context.Context,
	resolver *net.Resolver,
	host string,
	port int,
	timeout time.Duration,
) bool {
	lookupCtx, cancelLookup := context.WithTimeout(ctx, timeout)
	addrs, err := resolver.LookupNetIP(lookupCtx, "ip", host)
	cancelLookup()
	if err != nil {
		return false
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var answered atomic.Bool
	var wg sync.WaitGroup
	for _, addr := range addrs {
		target := netip.AddrPortFrom(addr.Unmap(), uint16(port)).String()
		wg.Go(func() {
			if quicAddrSupported(ctx, target, timeout) {
				answered.Store(true)
				// The other addresses need not answer.
				cancel()
			}
		})
	}
	wg.Wait()
	return answered.Load()
}

// quicAddrSupported reports whether addr answers one of up to
// quicSupportTries Initials, each with its share of timeout.
func quicAddrSupported(ctx context.Context, addr string, timeout time.Duration) bool {
	for range quicSupportTries {
		if ctx.Err() != nil {
			return false
		}
		if quicAnswers(ctx, addr, timeout/quicSupportTries) {
			return true
		}
	}
	return false
}

// quicAnswers sends one QUIC v1 Initial for quicSupportSNI to addr and
// reports whether a QUIC v1 answer arrives within timeout.
func quicAnswers(ctx context.Context, addr string, timeout time.Duration) bool {
	initial, dcid, scid, err := proto.NewQUICClientInitial(quicSupportSNI)
	if err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "udp", addr)
	if err != nil {
		return false
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()

	if _, err := conn.Write(initial); err != nil {
		return false
	}
	buf := make([]byte, 65535)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return false
		}
		if proto.ClassifyQUICAnswer(buf[:n], dcid, scid) == proto.QUICAnswerReply {
			return true
		}
	}
}

// checkQUIC sends opts.Repeat QUIC tries to s through spoofdpi, one after
// another. A try cut short by cancelling ctx is not counted, and no more
// are sent.
func checkQUIC(ctx context.Context, opts Options, s site) tally {
	var t tally
	for range opts.Repeat {
		code := quicTry(ctx, opts, s)
		if ctx.Err() != nil {
			break
		}
		t.count(code)
	}
	return t
}

// quicTry sends a QUIC v1 client Initial for s's host to its port through
// the SOCKS5 UDP relay of spoofdpi at opts.listen and returns the outcome
// code: codeOK for a QUIC v1 answer, codeTLE for none within the timeout,
// and codeUNK for anything else, such as Version Negotiation or a SOCKS5
// failure. Each try opens a new association, so that spoofdpi handles it
// as a new flow. opts.Timeout bounds the whole try.
func quicTry(ctx context.Context, opts Options, s site) string {
	host := s.host
	// A SOCKS5 domain name has at most 255 bytes.
	if len(host) > 255 {
		return codeUNK
	}
	initial, dcid, scid, err := proto.NewQUICClientInitial(host)
	if err != nil {
		return codeUNK
	}

	ctx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", opts.listen)
	if err != nil {
		return quicErrorCode(err)
	}
	defer func() { _ = conn.Close() }()
	// Ending ctx, at the timeout or on cancel, ends any read or write.
	stopConn := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stopConn()

	relay, err := socks5UDPAssociate(conn)
	if err != nil {
		return quicErrorCode(err)
	}
	if relay.IP.IsUnspecified() {
		relay.IP = conn.RemoteAddr().(*net.TCPAddr).IP
	}

	// spoofdpi relays only the datagrams from the IP address the
	// association was made from.
	localIP := conn.LocalAddr().(*net.TCPAddr).IP
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: localIP})
	if err != nil {
		return quicErrorCode(err)
	}
	defer func() { _ = udp.Close() }()
	stopUDP := context.AfterFunc(ctx, func() { _ = udp.SetDeadline(time.Now()) })
	defer stopUDP()

	datagram := append(socks5UDPHeader(host, s.port), initial...)
	if _, err := udp.WriteToUDP(datagram, relay); err != nil {
		return quicErrorCode(err)
	}

	buf := make([]byte, 65535)
	for {
		n, src, err := udp.ReadFromUDP(buf)
		if err != nil {
			return quicErrorCode(err)
		}
		if !src.IP.Equal(relay.IP) || src.Port != relay.Port {
			continue
		}
		payload, ok := stripSOCKS5UDPHeader(buf[:n])
		if !ok {
			continue
		}
		switch proto.ClassifyQUICAnswer(payload, dcid, scid) {
		case proto.QUICAnswerReply:
			return codeOK
		case proto.QUICAnswerVersionNegotiation:
			return codeUNK
		}
	}
}

// quicErrorCode returns the outcome code of a try that failed with err.
func quicErrorCode(err error) string {
	if errors.Is(err, os.ErrDeadlineExceeded) ||
		errors.Is(err, context.DeadlineExceeded) {
		return codeTLE
	}
	return codeUNK
}

// socks5UDPAssociate asks the SOCKS5 server on conn, without
// authentication, for a UDP association and returns the address of its
// relay.
func socks5UDPAssociate(conn net.Conn) (*net.UDPAddr, error) {
	if _, err := conn.Write(
		[]byte{proto.SOCKSVersion, 1, proto.SOCKS5AuthNone},
	); err != nil {
		return nil, err
	}
	method := make([]byte, 2)
	if _, err := io.ReadFull(conn, method); err != nil {
		return nil, err
	}
	if method[0] != proto.SOCKSVersion || method[1] != proto.SOCKS5AuthNone {
		return nil, fmt.Errorf("%w: method reply %x", errSOCKS, method)
	}

	// The client's address is not known before the UDP socket is open, so
	// the request names none, as RFC 1928, section 7, allows.
	if _, err := conn.Write([]byte{
		proto.SOCKSVersion, proto.SOCKS5CmdUDPAssociate, 0,
		proto.SOCKS5AddrTypeIPv4, 0, 0, 0, 0, 0, 0,
	}); err != nil {
		return nil, err
	}
	return readSOCKS5Reply(conn)
}

// readSOCKS5Reply reads a SOCKS5 reply and returns its bound address. A
// reply other than success is an errSOCKS.
func readSOCKS5Reply(r io.Reader) (*net.UDPAddr, error) {
	head := make([]byte, 4)
	if _, err := io.ReadFull(r, head); err != nil {
		return nil, err
	}
	if head[0] != proto.SOCKSVersion {
		return nil, fmt.Errorf("%w: version %d", errSOCKS, head[0])
	}
	if head[1] != proto.SOCKS5RCodeSuccess {
		return nil, fmt.Errorf("%w: reply code %d", errSOCKS, head[1])
	}

	var ipLen int
	switch head[3] {
	case proto.SOCKS5AddrTypeIPv4:
		ipLen = net.IPv4len
	case proto.SOCKS5AddrTypeIPv6:
		ipLen = net.IPv6len
	default:
		// A relay named by a domain name is not supported.
		return nil, fmt.Errorf("%w: bound address type %d", errSOCKS, head[3])
	}
	addr := make([]byte, ipLen+2)
	if _, err := io.ReadFull(r, addr); err != nil {
		return nil, err
	}
	return &net.UDPAddr{
		IP:   net.IP(addr[:ipLen]),
		Port: int(addr[ipLen])<<8 | int(addr[ipLen+1]),
	}, nil
}

// socks5UDPHeader returns the SOCKS5 UDP request header (RFC 1928,
// section 7) of a datagram to host and port, with host as a domain name.
func socks5UDPHeader(host string, port int) []byte {
	b := []byte{0, 0, 0, proto.SOCKS5AddrTypeFQDN, byte(len(host))}
	b = append(b, host...)
	return append(b, byte(port>>8), byte(port))
}

// stripSOCKS5UDPHeader returns the payload of a datagram from a SOCKS5 UDP
// relay. It reports false for a fragment or a malformed header.
func stripSOCKS5UDPHeader(b []byte) ([]byte, bool) {
	if len(b) < 5 || b[2] != 0 {
		return nil, false
	}
	var n int
	switch b[3] {
	case proto.SOCKS5AddrTypeIPv4:
		n = 4 + net.IPv4len + 2
	case proto.SOCKS5AddrTypeIPv6:
		n = 4 + net.IPv6len + 2
	case proto.SOCKS5AddrTypeFQDN:
		n = 5 + int(b[4]) + 2
	default:
		return nil, false
	}
	if len(b) < n {
		return nil, false
	}
	return b[n:], true
}
