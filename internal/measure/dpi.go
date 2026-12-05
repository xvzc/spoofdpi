package measure

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/packetio/capture"
)

const (
	// ttlConfirmWait bounds the wait for a packet of the silent position
	// scan to be captured leaving.
	ttlConfirmWait = 200 * time.Millisecond
	// restoredTTL is the TTL the byte of the silent position scan, which
	// must reach the server, leaves with.
	restoredTTL = 64
)

// errCannotSetTTL is returned when the TTL of a connection cannot be set.
var errCannotSetTTL = errors.New("cannot set TTL")

// inconclusive is the answer of a silent position try whose packets did
// not leave as they should.
var inconclusive = outcome{answer: localAnswer("could not control TTL")}

// DPILocation is the hop a DPI acts at.
type DPILocation struct {
	// Hop is the hop count to the DPI, or 0 if it is unknown; Reason may
	// then say why.
	Hop    int
	Reason string
	// Residual is set when a connection of the scan failed, as after a
	// residual block; Hop and Reason are then not set.
	Residual bool
	// Sent is set when ClientHellos were sent.
	Sent bool
}

// ScanDPILocation finds the hop the DPI that blocks the ClientHello for
// host to server acts at, by how it blocked it in c, scanning the TTLs from
// 1 up to hops; each attempt waits c.AnswerWait. For a reset, the DPI is
// at the first TTL whose ClientHello is reset. For a silent block, each
// try sends the ClientHello, then one byte past it that reaches the
// server; the DPI is at the first TTL whose byte the server does not
// acknowledge. That needs watch, the capture of the connections to
// server, to see the packets leave and the server's acknowledgements. ok
// is false when ctx ended; loc must not be used then.
func ScanDPILocation(
	ctx context.Context,
	cfg Config,
	server netip.AddrPort,
	host string,
	c TLSCensorship,
	hops int,
	watch *capture.FlowWatch,
) (loc DPILocation, ok bool) {
	switch {
	case c.Block.Kind == TLSReset:
		loc, ok = rstPosition(ctx, cfg, hops, func(ttl int) outcome {
			return rstPositionAttempt(ctx, cfg, server, host, ttl, c.AnswerWait)
		})
	case c.Block.Kind == TLSSilent && watch == nil:
		return DPILocation{Reason: "needs root"}, true
	case c.Block.Kind == TLSSilent:
		loc, ok = silentPosition(ctx, cfg, hops, func(ttl int) outcome {
			return silentPositionAttempt(ctx, cfg, server, host, ttl, c.AnswerWait, watch)
		})
	default:
		return DPILocation{Reason: "block is neither RST nor silent"}, true
	}
	if !ok {
		return DPILocation{}, false
	}
	loc.Sent = hops > 0
	return loc, true
}

// positionAttempt makes the try of a position scan with TTL ttl.
type positionAttempt func(ttl int) outcome

// rstPosition sends the ClientHello with TTL 1 up to hops, with attempt:
// the DPI is at the first TTL that is reset.
func rstPosition(
	ctx context.Context,
	cfg Config,
	hops int,
	attempt positionAttempt,
) (DPILocation, bool) {
	for ttl := 1; ttl <= hops; ttl++ {
		cfg.step(fmt.Sprintf("position TTL %d", ttl))
		o := attempt(ttl)
		switch {
		case ctx.Err() != nil:
			return DPILocation{}, false
		case o.connectFailed:
			return DPILocation{Residual: true}, true
		case o.answer.Kind == TLSLocal:
			return DPILocation{Reason: o.answer.Detail}, true
		case o.answer.Kind == TLSReset:
			return DPILocation{Hop: ttl}, true
		}
	}
	return DPILocation{}, true
}

// silentPosition sends the ClientHello with TTL 1 up to hops, then a byte
// past it that reaches the server, with attempt. A TTL up to the hop count
// dies at a router at the latest, so the server never gets the
// ClientHello. Until the ClientHello reaches the DPI, the server
// acknowledges the byte with a duplicate ACK; once it does, the DPI drops
// the connection. The DPI is at the first TTL that gets no duplicate ACK.
// An attempt that failed on this host, such as one whose packets did not
// leave with the TTL set, ends the scan with its reason.
func silentPosition(
	ctx context.Context,
	cfg Config,
	hops int,
	attempt positionAttempt,
) (DPILocation, bool) {
	for ttl := 1; ttl <= hops; ttl++ {
		cfg.step(fmt.Sprintf("position TTL %d", ttl))
		o := attempt(ttl)
		switch {
		case ctx.Err() != nil:
			return DPILocation{}, false
		case o.connectFailed:
			return DPILocation{Residual: true}, true
		case o.answer.Kind == TLSPass:
			continue
		case o.answer.Kind != TLSSilent:
			return DPILocation{Reason: o.answer.Detail}, true
		case ttl == 1:
			// No duplicate ACK even when the ClientHello dies at the
			// first hop: the server or the path does not answer the
			// byte, so the scan cannot tell where the DPI is.
			return DPILocation{Reason: "no dup ACK"}, true
		}
		return DPILocation{Hop: ttl}, true
	}
	return DPILocation{Reason: "per-packet drop"}, true
}

// rstPositionAttempt sends the ClientHello for host with TTL ttl, and
// reads the answer. The connection is reset with the same TTL, so that the
// RST does not reach the DPI either.
func rstPositionAttempt(
	ctx context.Context,
	cfg Config,
	server netip.AddrPort,
	host string,
	ttl int,
	wait time.Duration,
) outcome {
	msg, err := buildClientHello(host)
	if err != nil {
		return outcome{answer: localAnswer(err.Error())}
	}
	conn, closeConn, err := dialForHello(ctx, cfg, server, wait)
	if err != nil {
		return dialOutcome(err)
	}
	defer closeConn()
	if err := netutil.SetTTL(conn, true, uint8(ttl)); err != nil {
		return outcome{answer: localAnswer(errCannotSetTTL.Error())}
	}
	if _, err := conn.Write(msg.Raw()); err != nil {
		return outcome{answer: errAnswer(err)}
	}
	return outcome{answer: readHello(context.Background(), conn, nil)}
}

// silentPositionAttempt sends the ClientHello for host with TTL ttl, then
// one byte past it with restoredTTL, which reaches the server unless the
// DPI drops the connection. Its answer passes when the server's duplicate
// ACK of the byte is captured, and is silent when none is within wait.
// Each packet is confirmed in the capture to have left with its TTL; the
// outcome is inconclusive otherwise.
func silentPositionAttempt(
	ctx context.Context,
	cfg Config,
	server netip.AddrPort,
	host string,
	ttl int,
	wait time.Duration,
	watch *capture.FlowWatch,
) outcome {
	msg, err := buildClientHello(host)
	if err != nil {
		return outcome{answer: localAnswer(err.Error())}
	}
	hello := msg.Raw()
	conn, closeConn, err := dialForHello(ctx, cfg, server, cfg.Timeout)
	if err != nil {
		return dialOutcome(err)
	}
	// The RST of the close leaves with TTL ttl too.
	defer closeConn()

	local, _ := conn.LocalAddr().(*net.TCPAddr)
	if local == nil {
		return inconclusive
	}
	flow := capture.FlowKey{Server: server, LocalPort: uint16(local.Port)}
	untrack := watch.Track(flow)
	defer untrack()

	helloTTL := uint8(ttl)
	if err := netutil.SetTTL(conn, true, helloTTL); err != nil {
		return inconclusive
	}
	if _, err := conn.Write(hello); err != nil {
		return outcome{answer: errAnswer(err)}
	}
	var helloStart, helloEnd uint32
	var sent verdict
	watch.Await(ctx, flow, ttlConfirmWait, func(segs []capture.FlowSegment) bool {
		helloStart, helloEnd, sent = helloSent(segs, len(hello), helloTTL)
		return sent != undecided
	})
	if sent != matched {
		return inconclusive
	}

	// The byte must leave on its own: the ClientHello has left, so it is
	// not appended to it.
	if err := netutil.SetTTL(conn, true, restoredTTL); err != nil {
		return inconclusive
	}
	if _, err := conn.Write([]byte{0}); err != nil {
		return outcome{answer: errAnswer(err)}
	}
	watch.Await(ctx, flow, ttlConfirmWait, func(segs []capture.FlowSegment) bool {
		sent = byteSent(segs, helloEnd, helloTTL)
		return sent != undecided
	})
	// Retransmissions of the ClientHello leave with TTL ttl again.
	if err := netutil.SetTTL(conn, true, helloTTL); err != nil || sent != matched {
		return inconclusive
	}

	var acked verdict
	watch.Await(ctx, flow, wait, func(segs []capture.FlowSegment) bool {
		acked = dupAcked(segs, helloStart, helloEnd)
		return acked != undecided
	})
	if acked == matched {
		return outcome{answer: TLSAnswer{Kind: TLSPass}}
	}
	return outcome{answer: TLSAnswer{Kind: TLSSilent}}
}

// verdict is what a check of the captured segments of a connection found.
type verdict int

const (
	// undecided: the segments looked for have not been captured yet.
	undecided verdict = iota
	// matched: they have.
	matched
	// failed: segments were captured that rule them out.
	failed
)

// seqBefore reports whether sequence number a comes before b.
func seqBefore(a, b uint32) bool { return int32(a-b) < 0 }

// helloSent checks that the size bytes of the ClientHello left with TTL
// ttl, and returns the sequence numbers of its first byte and of the byte
// past it.
func helloSent(
	segs []capture.FlowSegment,
	size int,
	ttl uint8,
) (start, end uint32, v verdict) {
	found := false
	for _, s := range segs {
		if !s.Out || s.PayloadLen == 0 {
			continue
		}
		if s.TTL != ttl {
			return 0, 0, failed
		}
		if !found || seqBefore(s.Seq, start) {
			start, found = s.Seq, true
		}
	}
	if !found {
		return 0, 0, undecided
	}
	end = start + uint32(size)
	for _, s := range segs {
		if s.Out && s.Seq+uint32(s.PayloadLen) == end {
			return start, end, matched
		}
	}
	return start, end, undecided
}

// byteSent checks that the byte at seq helloEnd left on its own with
// restoredTTL, and that no part of the ClientHello left with a TTL other
// than ttl meanwhile.
func byteSent(segs []capture.FlowSegment, helloEnd uint32, ttl uint8) verdict {
	for _, s := range segs {
		if !s.Out || s.PayloadLen == 0 {
			continue
		}
		switch {
		case s.Seq == helloEnd:
			if s.PayloadLen == 1 && s.TTL == restoredTTL {
				return matched
			}
			return failed
		case seqBefore(s.Seq, helloEnd) && s.TTL != ttl:
			return failed
		}
	}
	return undecided
}

// dupAcked checks for the server's duplicate ACK of the byte past the
// ClientHello: one that acknowledges only up to the ClientHello, with no
// SACK or a SACK of the byte.
func dupAcked(segs []capture.FlowSegment, helloStart, helloEnd uint32) verdict {
	for _, s := range segs {
		if s.Out || !s.ACK || s.SYN || s.RST || s.PayloadLen > 0 || s.Ack != helloStart {
			continue
		}
		if len(s.SACK) == 0 {
			return matched
		}
		for _, b := range s.SACK {
			if b[0] == helloEnd {
				return matched
			}
		}
	}
	return undecided
}
