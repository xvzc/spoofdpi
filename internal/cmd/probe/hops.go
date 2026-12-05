package probe

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"
)

// measureTCP measures the actual TCP hop count to addr, and the hop count
// spoofdpi learns from the SYN/ACK of a connection at the default TTL.
func (p *Prober) measureTCP(
	ctx context.Context,
	addr netip.AddrPort,
) (TCPResult, LearnedResult) {
	mark := 0
	if p.tcpLearner != nil {
		mark = p.tcpLearner.mark()
	}

	localPort, reason, ok := p.tcpBaseline(ctx, addr)
	if !ok {
		return TCPResult{Status: TCPNoHandshake, Reason: reason}, LearnedResult{}
	}

	learned := LearnedResult{Status: LearnedSkipped}
	var synAck observation
	captured := false
	if p.tcpLearner != nil {
		synAck, captured = p.tcpLearner.await(ctx, addr, localPort, p.learnWait)
		if !captured {
			learned = LearnedResult{Status: LearnedNotCaptured}
			if err := p.tcpLearner.err(); err != nil {
				learned.Reason = err.Error()
			}
		}
	}

	res := scan(
		ctx,
		p.cfg.MaxTTL,
		hopTries,
		p.stagger,
		func(ctx context.Context, ttl int) (bool, error) {
			conn, err := p.dialTCPAttempt(ctx, ttl, addr)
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

	if captured {
		learned = LearnedResult{
			Status:  Learned,
			Hops:    synAck.hops,
			TTLLeft: synAck.ttlLeft,
			Seen:    p.tcpLearner.hopsSince(mark, addr),
		}
	}

	tcp := TCPResult{Status: TCPAboveMax, Hops: p.cfg.MaxTTL - 1}
	if res.minTTL != 0 {
		tcp = TCPResult{Status: TCPMeasured, Hops: res.minTTL - 1, Unstable: res.unstable}
	}
	if res.localErr != nil {
		tcp.LocalError = res.localErr.Error()
	}
	return tcp, learned
}

// tcpBaseline connects to addr at the default TTL, up to hopTries times.
// It returns the local port of the first connection that completes, or
// why the last attempt failed.
func (p *Prober) tcpBaseline(
	ctx context.Context,
	addr netip.AddrPort,
) (localPort uint16, reason string, ok bool) {
	for range hopTries {
		conn, err := p.dialTCPAttempt(ctx, 0, addr)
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

// dialTCPAttempt makes one connection attempt, bounded by the timeout.
func (p *Prober) dialTCPAttempt(
	ctx context.Context,
	ttl int,
	addr netip.AddrPort,
) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, p.cfg.Timeout)
	defer cancel()
	return p.dialTCP(ctx, ttl, addr)
}

// closeReset closes conn with an RST, so that the server does not keep
// the connection around.
func closeReset(conn net.Conn) {
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetLinger(0)
	}
	_ = conn.Close()
}

// tcpFailure says why a connection attempt failed.
func tcpFailure(err error) string {
	var netErr net.Error
	if errno, ok := localError(err); ok {
		return localErrorReason(errno)
	}
	switch {
	case errors.Is(err, syscall.ECONNREFUSED), errors.Is(err, syscall.ECONNRESET):
		return "reset"
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH):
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

// measureUDP measures the actual UDP hop count to addr: the smallest TTL
// whose probe the server answers, with a QUIC Version Negotiation packet
// or an ICMP port unreachable. It also measures the hop count spoofdpi
// learns from the server's UDP reply to the probe at the default TTL.
func (p *Prober) measureUDP(
	ctx context.Context,
	addr netip.AddrPort,
) (UDPResult, LearnedResult) {
	mark := 0
	if p.udpLearner != nil {
		mark = p.udpLearner.mark()
	}

	baseline, reason, ok := p.udpBaseline(ctx, addr)
	if !ok {
		return UDPResult{Status: UDPNoReply, Reason: reason}, LearnedResult{}
	}

	learned := LearnedResult{Status: LearnedSkipped}
	var reply observation
	captured := false
	switch {
	case baseline.outcome == udpPortUnreachable:
		// spoofdpi learns from UDP packets only, and an ICMP error is not
		// one.
		learned = LearnedResult{Status: LearnedNoUDPReply}
	case p.udpLearner != nil:
		reply, captured = p.udpLearner.await(ctx, addr, baseline.localPort, p.learnWait)
		if !captured {
			learned = LearnedResult{Status: LearnedNotCaptured}
			if err := p.udpLearner.err(); err != nil {
				learned.Reason = err.Error()
			}
		}
	}

	res := scan(
		ctx,
		p.cfg.MaxTTL,
		hopTries,
		p.stagger,
		func(ctx context.Context, ttl int) (bool, error) {
			r := p.udpAttempt(ctx, ttl, addr)
			if r.outcome == udpLocalError {
				return false, r.localErr
			}
			return r.outcome.reached(), nil
		},
	)

	if captured {
		learned = LearnedResult{
			Status:  Learned,
			Hops:    reply.hops,
			TTLLeft: reply.ttlLeft,
			Seen:    p.udpLearner.hopsSince(mark, addr),
		}
	}

	udp := UDPResult{Status: UDPAboveMax, Hops: p.cfg.MaxTTL - 1}
	if res.minTTL != 0 {
		udp = UDPResult{Status: UDPMeasured, Hops: res.minTTL - 1, Unstable: res.unstable}
	}
	if res.localErr != nil {
		udp.LocalError = res.localErr.Error()
	}
	return udp, learned
}

// udpBaseline probes addr at the default TTL, up to hopTries times. It
// returns the first attempt that reaches the server, or why none did.
func (p *Prober) udpBaseline(
	ctx context.Context,
	addr netip.AddrPort,
) (r udpAttemptResult, reason string, ok bool) {
	reason = "no reply"
	for range hopTries {
		r = p.udpAttempt(ctx, 0, addr)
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
func (p *Prober) udpAttempt(
	ctx context.Context,
	ttl int,
	addr netip.AddrPort,
) udpAttemptResult {
	ctx, cancel := context.WithTimeout(ctx, p.cfg.Timeout)
	defer cancel()

	conn, err := p.dialUDP(ctx, ttl, addr)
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
	case errors.Is(err, syscall.ECONNREFUSED):
		return udpAttemptResult{outcome: udpPortUnreachable}
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH):
		return udpAttemptResult{outcome: udpUnreachable}
	}
	return udpAttemptResult{outcome: udpNoReply}
}

// dialFunc opens a connection to addr whose packets leave with the given
// TTL, or with the system's default TTL when ttl is 0.
type dialFunc func(ctx context.Context, ttl int, addr netip.AddrPort) (net.Conn, error)

// dialer returns a dialFunc for network, "tcp4" or "udp4".
func dialer(network string) dialFunc {
	return func(ctx context.Context, ttl int, addr netip.AddrPort) (net.Conn, error) {
		d := net.Dialer{}
		if ttl > 0 {
			d.Control = ttlControl(ttl)
		}
		return d.DialContext(ctx, network, addr.String())
	}
}

// ttlControl returns a net.Dialer Control function that sets the IPv4 TTL
// of the socket. Control runs before connect, so the TTL applies to the
// TCP SYN too.
func ttlControl(ttl int) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		var sockErr error
		err := c.Control(func(fd uintptr) {
			sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TTL, ttl)
		})
		if err != nil {
			return err
		}
		return sockErr
	}
}

// setSocketTTL sets the IPv4 TTL of the packets conn, a socket of dialer,
// sends from now on. netutil.SetTTL handles TCP connections only, and the
// probe sends IPv4 only.
func setSocketTTL(conn net.Conn, ttl int) error {
	sc, ok := conn.(syscall.Conn)
	if !ok {
		return errCannotSetTTL
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return err
	}
	return ttlControl(ttl)("", "", raw)
}

// defaultStagger is the delay between the starts of two attempts of a scan
// round, so that a round does not send a burst of packets.
const defaultStagger = 5 * time.Millisecond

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

// maxOffset is the largest offset magnitude the offset searches try:
// mod 2^32, an offset of -2^31 is as far from the connection's own
// sequence numbers as an offset can be.
const maxOffset int64 = 1 << 31

// pointSide is how the attempt at one magnitude of an offset search came
// out.
type pointSide int

const (
	// sideBefore: the outcome of the small magnitudes, such as the DPI
	// fooled, or the server breaking.
	sideBefore pointSide = iota
	// sideAfter: the other outcome.
	sideAfter
	// sideUnknown: the attempt failed on this host.
	sideUnknown
)

// searchPoint is the result of the attempt at one magnitude. detail is
// the reason of sideUnknown, or what sideBefore found, such as how the
// server broke.
type searchPoint struct {
	side   pointSide
	detail string
}

// searchProbe makes the attempt at magnitude m, for the offset -m. ok is
// false when ctx ended.
type searchProbe func(m int64) (p searchPoint, ok bool)

// offsetSearch is the result of an offset search.
type offsetSearch struct {
	// unstable is set when the outcome flipped back past the flip.
	unstable bool
	// reason, if set, is why the search has no result: the attempt at a
	// magnitude failed on this host.
	reason string
	// lastBefore is the largest magnitude tried whose outcome is
	// sideBefore, 0 if none, and firstAfter the smallest tried whose
	// outcome is sideAfter, 0 if none; when both are set, firstAfter is
	// twice lastBefore.
	lastBefore, firstAfter int64
	// beforeDetail is the detail of the point at lastBefore.
	beforeDetail string
}

// searchOffset finds the power of two, from 1 to maxOffset, where the
// outcome of probe flips from sideBefore to sideAfter. It tries 1, 2, 4
// and so on up to maxOffset until a magnitude m is sideAfter, then 2m, if
// it is not past maxOffset, which must be sideAfter too. The search ends
// at the first magnitude that is unknown, or when the outcome flips back
// at 2m. ok is false when ctx ended.
func searchOffset(probe searchProbe) (s offsetSearch, ok bool) {
	for m := int64(1); ; m *= 2 {
		p, ok := probe(m)
		switch {
		case !ok:
			return offsetSearch{}, false
		case p.side == sideUnknown:
			return offsetSearch{reason: p.detail}, true
		case p.side == sideAfter:
			s.firstAfter = m
		default:
			s.lastBefore, s.beforeDetail = m, p.detail
		}
		if s.firstAfter != 0 || m == maxOffset {
			break
		}
	}
	if s.firstAfter == 0 {
		return s, true
	}

	// The outcome must hold past the flip: a DPI or server whose outcome
	// does not depend on the offset alone has no boundary to find.
	next := 2 * s.firstAfter
	if next > maxOffset {
		return s, true
	}
	p, ok := probe(next)
	switch {
	case !ok:
		return offsetSearch{}, false
	case p.side == sideUnknown:
		return offsetSearch{reason: p.detail}, true
	case p.side != sideAfter:
		return offsetSearch{unstable: true}, true
	}
	return s, true
}
