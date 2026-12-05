package probe

import (
	"context"
	"net"
	"net/netip"
	"syscall"
	"time"

	"github.com/xvzc/spoofdpi/internal/measure"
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

	learned := LearnedResult{Status: LearnedSkipped}
	var synAck observation
	captured := false
	hops := measure.ScanTCPHops(ctx, p.measureConfig(), addr, func(localPort uint16) {
		if p.tcpLearner == nil {
			return
		}
		synAck, captured = p.tcpLearner.await(ctx, addr, localPort, p.learnWait)
		if !captured {
			learned = LearnedResult{Status: LearnedNotCaptured}
			if err := p.tcpLearner.err(); err != nil {
				learned.Reason = err.Error()
			}
		}
	})
	if !hops.Reached {
		return TCPResult{Status: TCPNoHandshake, Reason: hops.Reason}, LearnedResult{}
	}

	if captured {
		learned = LearnedResult{
			Status:  Learned,
			Hops:    synAck.hops,
			TTLLeft: synAck.ttlLeft,
			Seen:    p.tcpLearner.hopsSince(mark, addr),
		}
	}

	tcp := TCPResult{Status: TCPMeasured, Hops: hops.Count, Unstable: hops.Unstable}
	if hops.AboveMax {
		tcp = TCPResult{Status: TCPAboveMax, Hops: hops.Count}
	}
	tcp.LocalError = hops.LocalError
	return tcp, learned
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

	learned := LearnedResult{Status: LearnedSkipped}
	var reply observation
	captured := false
	hops := measure.ScanUDPHops(ctx, p.measureConfig(), addr, func(localPort uint16) {
		if p.udpLearner == nil {
			return
		}
		reply, captured = p.udpLearner.await(ctx, addr, localPort, p.learnWait)
		if !captured {
			learned = LearnedResult{Status: LearnedNotCaptured}
			if err := p.udpLearner.err(); err != nil {
				learned.Reason = err.Error()
			}
		}
	})
	if !hops.Reached {
		return UDPResult{Status: UDPNoReply, Reason: hops.Reason}, LearnedResult{}
	}
	if hops.PortUnreachable {
		// spoofdpi learns from UDP packets only, and an ICMP error is not
		// one.
		learned = LearnedResult{Status: LearnedNoUDPReply}
	}

	if captured {
		learned = LearnedResult{
			Status:  Learned,
			Hops:    reply.hops,
			TTLLeft: reply.ttlLeft,
			Seen:    p.udpLearner.hopsSince(mark, addr),
		}
	}

	udp := UDPResult{Status: UDPMeasured, Hops: hops.Count, Unstable: hops.Unstable}
	if hops.AboveMax {
		udp = UDPResult{Status: UDPAboveMax, Hops: hops.Count}
	}
	udp.LocalError = hops.LocalError
	return udp, learned
}

// dialFunc opens a connection to addr whose packets leave with the given
// TTL, or with the system's default TTL when ttl is 0.
type dialFunc func(ctx context.Context, ttl int, addr netip.AddrPort) (net.Conn, error)

// setSocketTTL sets the IPv4 TTL of the packets conn, a UDP socket of a
// dialFunc, sends from now on. netutil.SetTTL handles TCP connections
// only, and the probe sends IPv4 only.
func setSocketTTL(conn net.Conn, ttl int) error {
	sc, ok := conn.(syscall.Conn)
	if !ok {
		return errCannotSetTTL
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return err
	}
	var sockErr error
	err = raw.Control(func(fd uintptr) {
		sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TTL, ttl)
	})
	if err != nil {
		return err
	}
	return sockErr
}

// defaultStagger is the delay between the starts of two attempts of a scan
// round, so that a round does not send a burst of packets.
const defaultStagger = 5 * time.Millisecond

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
