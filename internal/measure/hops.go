package measure

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"github.com/xvzc/spoofdpi/internal/netutil"
)

// hopTries is the most attempts at the default TTL, and the most rounds of
// the TTL scan, of a hop count measurement: they are cheap, and a lost
// packet would otherwise report a reachable server as unreachable, or
// raise its hop count.
const hopTries = 5

// Hops is the outcome of a hop count measurement. Hop counts count the
// routers between this host and the server: the smallest TTL that reaches
// the server, minus 1.
type Hops struct {
	// Reached is set when the server answered at the default TTL; Reason
	// says why it did not otherwise, such as "timeout", "reset",
	// "unreachable", "no reply" or "local error: <error>".
	Reached bool
	Reason  string
	// PortUnreachable is set for UDP when the answer at the default TTL
	// was an ICMP port unreachable.
	PortUnreachable bool
	// Count is the hop count, or MaxTTL-1 when AboveMax is set: no TTL up
	// to the maximum reached the server.
	Count    int
	AboveMax bool
	// Unstable is set when some TTL above the smallest reaching one never
	// reached the server, which happens when the path differs between
	// connections.
	Unstable bool
	// LocalError, if set, is a local socket error that some attempts of
	// the TTL scan failed with, such as "too many open files". Those
	// attempts say nothing about the path, so Count may be too high.
	LocalError string
}

// ScanTCPHops measures the TCP hop count to server: the smallest TTL whose
// SYN completes a handshake, minus 1. It first connects at the default
// TTL, up to five times; reached, if not nil, runs after the first
// connection that completes, with its local port, before the TTL scan.
func ScanTCPHops(
	ctx context.Context,
	cfg Config,
	server netip.AddrPort,
	reached func(localPort uint16),
) Hops {
	localPort, reason, ok := tcpBaseline(ctx, cfg, server)
	if !ok {
		return Hops{Reason: reason}
	}
	if reached != nil {
		reached(localPort)
	}

	res := scan(
		ctx,
		cfg.MaxTTL,
		hopTries,
		cfg.Stagger,
		func(ctx context.Context, ttl int) (bool, error) {
			conn, err := dialTCPAttempt(ctx, cfg, ttl, server)
			if err != nil {
				if errno, isLocal := localError(err); isLocal {
					return false, errno
				}
				return false, nil
			}
			closeReset(conn)
			return true, nil
		},
	)
	return hopsOf(cfg, res)
}

// hopsOf returns the hop count of the TTL scan res of a server reached at
// the default TTL.
func hopsOf(cfg Config, res scanResult) Hops {
	h := Hops{Reached: true, Count: cfg.MaxTTL - 1, AboveMax: true}
	if res.minTTL != 0 {
		h = Hops{Reached: true, Count: res.minTTL - 1, Unstable: res.unstable}
	}
	if res.localErr != nil {
		h.LocalError = res.localErr.Error()
	}
	return h
}

// tcpBaseline connects to addr at the default TTL, up to hopTries times.
// It returns the local port of the first connection that completes, or
// why the last attempt failed.
func tcpBaseline(
	ctx context.Context,
	cfg Config,
	addr netip.AddrPort,
) (localPort uint16, reason string, ok bool) {
	for range hopTries {
		conn, err := dialTCPAttempt(ctx, cfg, 0, addr)
		if err == nil {
			if a, isTCP := conn.LocalAddr().(*net.TCPAddr); isTCP {
				localPort = uint16(a.Port)
			}
			closeReset(conn)
			return localPort, "", true
		}
		reason = tcpFailure(err)
		if ctx.Err() != nil {
			break
		}
	}
	return 0, reason, false
}

// tcpFailure says why a connection attempt failed.
func tcpFailure(err error) string {
	var netErr net.Error
	if errno, ok := localError(err); ok {
		return localErrorReason(errno)
	}
	switch {
	case netutil.IsErrno(err, syscall.ECONNREFUSED),
		netutil.IsErrno(err, syscall.ECONNRESET):
		return "reset"
	case netutil.IsErrno(err, syscall.EHOSTUNREACH),
		netutil.IsErrno(err, syscall.ENETUNREACH):
		return "unreachable"
	case errors.Is(err, context.DeadlineExceeded),
		errors.As(err, &netErr) && netErr.Timeout():
		return "timeout"
	}
	return err.Error()
}

// udpOutcome is the outcome of one UDP attempt.
type udpOutcome int

const (
	udpNoReply udpOutcome = iota
	// udpVersionNegotiation: the server answered with a QUIC Version
	// Negotiation packet.
	udpVersionNegotiation
	// udpPortUnreachable: an ICMP port unreachable came back. Only the
	// server's host sends one, so the probe reached it.
	udpPortUnreachable
	// udpUnreachable: an ICMP error other than port unreachable came
	// back, such as time exceeded, which macOS reports this way.
	udpUnreachable
	// udpLocalError: a socket call failed on this host.
	udpLocalError
)

// reached reports whether the attempt reached the server.
func (o udpOutcome) reached() bool {
	return o == udpVersionNegotiation || o == udpPortUnreachable
}

// udpAttemptResult is the outcome of one UDP attempt.
type udpAttemptResult struct {
	outcome udpOutcome
	// localPort is the local port the Version Negotiation reply came to,
	// for udpVersionNegotiation.
	localPort uint16
	// localErr is the error of udpLocalError.
	localErr syscall.Errno
}

// reason says why the attempt did not reach the server.
func (r udpAttemptResult) reason() string {
	switch r.outcome {
	case udpUnreachable:
		return "unreachable"
	case udpLocalError:
		return localErrorReason(r.localErr)
	}
	return "no reply"
}

// ScanUDPHops measures the UDP hop count to server: the smallest TTL whose
// QUIC probe the server answers, with a Version Negotiation packet or an
// ICMP port unreachable, minus 1. It first probes at the default TTL, up to
// five times; reached, if not nil, runs after the first probe answered with
// a Version Negotiation packet, with the local port it came to, before the
// TTL scan.
func ScanUDPHops(
	ctx context.Context,
	cfg Config,
	server netip.AddrPort,
	reached func(localPort uint16),
) Hops {
	baseline, reason, ok := udpBaseline(ctx, cfg, server)
	if !ok {
		return Hops{Reason: reason}
	}
	portUnreachable := baseline.outcome == udpPortUnreachable
	if !portUnreachable && reached != nil {
		reached(baseline.localPort)
	}

	res := scan(
		ctx,
		cfg.MaxTTL,
		hopTries,
		cfg.Stagger,
		func(ctx context.Context, ttl int) (bool, error) {
			r := udpAttempt(ctx, cfg, ttl, server)
			if r.outcome == udpLocalError {
				return false, r.localErr
			}
			return r.outcome.reached(), nil
		},
	)
	h := hopsOf(cfg, res)
	h.PortUnreachable = portUnreachable
	return h
}

// udpBaseline probes addr at the default TTL, up to hopTries times. It
// returns the first attempt that reaches the server, or why none did.
func udpBaseline(
	ctx context.Context,
	cfg Config,
	addr netip.AddrPort,
) (r udpAttemptResult, reason string, ok bool) {
	reason = "no reply"
	for range hopTries {
		r = udpAttempt(ctx, cfg, 0, addr)
		if r.outcome.reached() {
			return r, "", true
		}
		// An ICMP error or a local error says more than a missing reply.
		if reason == "no reply" {
			reason = r.reason()
		}
		if ctx.Err() != nil {
			break
		}
	}
	return udpAttemptResult{}, reason, false
}

// udpAttempt sends one QUIC probe with the given TTL from a new socket and
// waits up to the timeout for the Version Negotiation reply to it, or an
// ICMP error.
func udpAttempt(
	ctx context.Context,
	cfg Config,
	ttl int,
	addr netip.AddrPort,
) udpAttemptResult {
	ctx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()

	conn, err := cfg.dialUDP()(ctx, ttl, addr)
	if err != nil {
		return udpFailure(err)
	}
	defer func() { _ = conn.Close() }()
	// Unblock the read when ctx ends, by its deadline or a cancel.
	stop := context.AfterFunc(ctx, func() { _ = conn.SetReadDeadline(time.Now()) })
	defer stop()

	req, dcid, scid := newQUICRequest()
	if _, err := conn.Write(req); err != nil {
		return udpFailure(err)
	}
	buf := make([]byte, 1500)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return udpFailure(err)
		}
		if isVersionNegotiation(buf[:n], dcid, scid) {
			r := udpAttemptResult{outcome: udpVersionNegotiation}
			if a, isUDP := conn.LocalAddr().(*net.UDPAddr); isUDP {
				r.localPort = uint16(a.Port)
			}
			return r
		}
	}
}

// udpFailure classifies the error of a UDP attempt.
func udpFailure(err error) udpAttemptResult {
	if errno, ok := localError(err); ok {
		return udpAttemptResult{outcome: udpLocalError, localErr: errno}
	}
	switch {
	case netutil.IsErrno(err, syscall.ECONNREFUSED):
		return udpAttemptResult{outcome: udpPortUnreachable}
	case netutil.IsErrno(err, syscall.EHOSTUNREACH),
		netutil.IsErrno(err, syscall.ENETUNREACH):
		return udpAttemptResult{outcome: udpUnreachable}
	}
	return udpAttemptResult{outcome: udpNoReply}
}

const (
	// quicRequestSize is the size of the probe datagram: servers drop
	// smaller packets of an unsupported version (RFC 9000, section 5.2.2).
	quicRequestSize = 1200
	quicCIDLen      = 8
)

// newQUICRequest returns a QUIC long-header packet of a reserved version,
// which a server answers with a Version Negotiation packet (RFC 9000,
// sections 6 and 15), and its random destination and source connection
// IDs.
func newQUICRequest() (req, dcid, scid []byte) {
	req = make([]byte, quicRequestSize)
	req[0] = 0xC0 // long header, fixed bit, type Initial
	var v [4]byte
	_, _ = rand.Read(v[:])
	// Versions of the form 0x?a?a?a?a are reserved to force version
	// negotiation.
	version := binary.BigEndian.Uint32(v[:])&0xF0F0F0F0 | 0x0A0A0A0A
	binary.BigEndian.PutUint32(req[1:5], version)

	req[5] = quicCIDLen
	dcid = req[6 : 6+quicCIDLen]
	_, _ = rand.Read(dcid)
	req[6+quicCIDLen] = quicCIDLen
	scid = req[7+quicCIDLen : 7+2*quicCIDLen]
	_, _ = rand.Read(scid)
	// The rest is zero padding.
	return req, bytes.Clone(dcid), bytes.Clone(scid)
}

// isVersionNegotiation reports whether b is a Version Negotiation packet
// that answers a request with the connection IDs dcid and scid: it echoes
// scid as its destination and dcid as its source (RFC 9000, section
// 17.2.1).
func isVersionNegotiation(b, dcid, scid []byte) bool {
	if len(b) < 7 || b[0]&0x80 == 0 || binary.BigEndian.Uint32(b[1:5]) != 0 {
		return false
	}
	rest := b[5:]
	cid := func() ([]byte, bool) {
		if len(rest) < 1 || len(rest) < 1+int(rest[0]) {
			return nil, false
		}
		id := rest[1 : 1+int(rest[0])]
		rest = rest[1+int(rest[0]):]
		return id, true
	}
	gotDCID, ok := cid()
	if !ok || !bytes.Equal(gotDCID, scid) {
		return false
	}
	gotSCID, ok := cid()
	if !ok || !bytes.Equal(gotSCID, dcid) {
		return false
	}
	return len(rest) > 0 && len(rest)%4 == 0
}

// reachFunc makes one attempt to reach the server with the given TTL and
// reports whether it did. localErr is set when the attempt failed on this
// host, such as for lack of file descriptors, which says nothing about the
// path.
type reachFunc func(ctx context.Context, ttl int) (reached bool, localErr error)

// scanResult is the outcome of a TTL scan.
type scanResult struct {
	// minTTL is the smallest TTL that reached the server, or 0 if none did.
	minTTL int
	// unstable is set when some TTL above minTTL never reached the server
	// in an attempt that did not fail locally.
	unstable bool
	// localErr is the first local error of an attempt, if any.
	localErr error
}

// scan finds the smallest TTL in 1..maxTTL that reaches the server. The
// first round tries every TTL at once, starting one attempt every stagger.
// Each of the other rounds, up to rounds in all, retries every TTL that
// has not reached it yet: those below the smallest one that did, so that a
// lost packet at the threshold does not raise the result, and those above
// it, so that a lost packet is not taken for an unstable path. It stops
// early when every TTL reached. A linear or binary search would be slower,
// since a TTL that does not reach often costs a full timeout, and loss or
// a path that changes between connections would mislead a binary search.
func scan(
	ctx context.Context,
	maxTTL, rounds int,
	stagger time.Duration,
	reaches reachFunc,
) scanResult {
	reached := make([]bool, maxTTL+1)
	// tried is set for a TTL with an attempt that did not fail locally:
	// only such a TTL tells that the path varies when it never reaches.
	tried := make([]bool, maxTTL+1)
	var localErr error
	pending := make([]int, 0, maxTTL)
	for ttl := 1; ttl <= maxTTL; ttl++ {
		pending = append(pending, ttl)
	}
	for round := 0; round < rounds && len(pending) > 0 && ctx.Err() == nil; round++ {
		res := scanRound(ctx, pending, stagger, reaches)
		for _, ttl := range res.reached {
			reached[ttl] = true
		}
		for _, ttl := range res.tried {
			tried[ttl] = true
		}
		if localErr == nil {
			localErr = res.localErr
		}
		pending = pending[:0]
		for ttl := 1; ttl <= maxTTL; ttl++ {
			if !reached[ttl] {
				pending = append(pending, ttl)
			}
		}
	}

	res := scanResult{localErr: localErr}
	for ttl := 1; ttl <= maxTTL; ttl++ {
		switch {
		case res.minTTL == 0 && reached[ttl]:
			res.minTTL = ttl
		case res.minTTL != 0 && !reached[ttl] && tried[ttl]:
			res.unstable = true
		}
	}
	return res
}

// roundResult is the outcome of a scan round.
type roundResult struct {
	// reached are the TTLs that reached the server, and tried those whose
	// attempt did not fail locally.
	reached, tried []int
	// localErr is the first local error of an attempt, if any.
	localErr error
}

// scanRound tries every TTL in ttls concurrently.
func scanRound(
	ctx context.Context,
	ttls []int,
	stagger time.Duration,
	reaches reachFunc,
) roundResult {
	var (
		mu  sync.Mutex
		res roundResult
		wg  sync.WaitGroup
	)
	for i, ttl := range ttls {
		if i > 0 && !sleep(ctx, stagger) {
			break
		}
		wg.Go(func() {
			ok, localErr := reaches(ctx, ttl)
			mu.Lock()
			defer mu.Unlock()
			if ok {
				res.reached = append(res.reached, ttl)
			}
			if localErr == nil {
				res.tried = append(res.tried, ttl)
			}
			if res.localErr == nil {
				res.localErr = localErr
			}
		})
	}
	wg.Wait()
	return res
}
