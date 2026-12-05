package probe

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"slices"
	"syscall"
	"time"

	"github.com/xvzc/spoofdpi/internal/proto"
)

// quicTries is the most Initials of the QUIC check sent per server name:
// each unanswered one costs a whole timeout, and three make it unlikely
// that lost packets alone report a site as censored.
const quicTries = 3

// quicOutcome is the outcome of one Initial of the QUIC check. The values
// are in the order of how much they tell, least first.
type quicOutcome int

const (
	// quicNoReply: nothing came back.
	quicNoReply quicOutcome = iota
	// quicUnreachable: an ICMP host or network unreachable came back.
	quicUnreachable
	// quicPortUnreachable: an ICMP port unreachable came back, from the
	// server's host.
	quicPortUnreachable
	// quicLocalError: building or sending the Initial failed on this
	// host.
	quicLocalError
	// quicVersionNegotiation: the server answered with a Version
	// Negotiation packet: it does not speak QUIC v1.
	quicVersionNegotiation
	// quicReply: the server answered with a QUIC v1 Initial, Handshake or
	// Retry packet.
	quicReply
)

// answered reports whether the server answered the Initial.
func (o quicOutcome) answered() bool {
	return o == quicReply || o == quicVersionNegotiation
}

// quicAttemptResult is the outcome of one Initial of the QUIC check.
type quicAttemptResult struct {
	outcome quicOutcome
	// localErr is the socket error of quicLocalError, or 0 when detail
	// says what failed instead.
	localErr syscall.Errno
	detail   string
	// answeredFake is set when the server answered the fake Initial sent
	// before the real one.
	answeredFake bool
}

// localErrorReason is the reason of a quicLocalError, such as
// "local error: too many open files".
func (r quicAttemptResult) localErrorReason() string {
	if r.localErr != 0 {
		return localErrorReason(r.localErr)
	}
	return "local error: " + r.detail
}

// quicSend is what one attempt of the QUIC checks sends.
type quicSend struct {
	// sni is the server name of the client Initial.
	sni string
	// fakeTTL, if not 0, is the TTL of a fake Initial sent before it from
	// the same socket.
	fakeTTL int
}

// quicAttemptFunc sends the Initials of s from a socket of its own and
// waits for the answer to the client Initial.
type quicAttemptFunc func(ctx context.Context, s quicSend) quicAttemptResult

// measureQUIC runs the QUIC check of t at addr, an IPv4 address of t.Host:
// it sends a QUIC v1 Initial for the benign name, then one for t.Host, up
// to quicTries times each, and compares whether the server answers them.
// The benign one goes first, so that a block the real one sets off cannot
// spoil it. prev is the URL of the target at the same address whose QUIC
// check may have left a residual block, if any: the benign Initial is then
// retried until the server answers it, for up to the residual limit. It
// then runs the fake and server checks; udp is the UDP hop count measured.
func (p *Prober) measureQUIC(
	ctx context.Context,
	t Target,
	addr netip.Addr,
	udp UDPResult,
	prev string,
	progress targetProgress,
) QUICResult {
	attempts := p.quicAttempts
	if attempts == nil {
		attempts = p.quicAttempt
	}
	attempt := attempts(netip.AddrPortFrom(addr, quicPort))

	progress.phase("quic")
	var notes []string
	var benign quicAttemptResult
	if prev == "" {
		benign = quicTry(ctx, attempt, quicSend{sni: benignSNI})
	} else {
		var waited time.Duration
		var cleared bool
		benign, waited, cleared = p.awaitQUICResidual(ctx, attempt, progress)
		if ctx.Err() != nil {
			return QUICResult{}
		}
		if !cleared {
			return QUICResult{
				Status: QUICSkipped,
				Notes: []string{fmt.Sprintf(
					"residual block from %s (not cleared after %s)",
					prev,
					seconds(p.residual.limit),
				)},
			}
		}
		if waited > 0 {
			notes = append(notes, fmt.Sprintf(
				"waited %s for residual block from %s", seconds(waited), prev))
			progress.phase("quic")
		}
	}
	if ctx.Err() != nil {
		return QUICResult{}
	}
	site := quicTry(ctx, attempt, quicSend{sni: t.Host})
	if ctx.Err() != nil {
		return QUICResult{}
	}
	res := judgeQUIC(benign, site)
	res.Notes = notes
	if !p.quicFakeChecks(ctx, attempt, t.Host, udp, &res, progress) {
		return QUICResult{}
	}
	return res
}

// quicTry sends the Initials of s up to quicTries times, until the server
// answers the client Initial or a local error stops it, and returns the
// outcome that tells the most, with answeredFake set when any try had it.
func quicTry(
	ctx context.Context,
	attempt quicAttemptFunc,
	s quicSend,
) quicAttemptResult {
	var best quicAttemptResult
	answeredFake := false
	for i := range quicTries {
		r := attempt(ctx, s)
		answeredFake = answeredFake || r.answeredFake
		if i == 0 || r.outcome > best.outcome {
			best = r
		}
		if r.outcome >= quicLocalError || ctx.Err() != nil {
			break
		}
	}
	best.answeredFake = answeredFake
	return best
}

// awaitQUICResidual sends the benign Initial until the server answers it,
// every residual.recheck for up to residual.limit, and returns that
// outcome. It returns how long it waited when the first Initial was not
// answered, and whether one was. A local error ends the wait with that
// outcome, as it says nothing about a block.
func (p *Prober) awaitQUICResidual(
	ctx context.Context,
	attempt quicAttemptFunc,
	progress targetProgress,
) (r quicAttemptResult, waited time.Duration, cleared bool) {
	start := time.Now()
	for {
		r = attempt(ctx, quicSend{sni: benignSNI})
		if ctx.Err() != nil {
			return r, 0, false
		}
		if r.outcome.answered() || r.outcome == quicLocalError {
			if waited = time.Since(start); waited < p.residual.recheck {
				waited = 0
			}
			return r, waited, true
		}
		if time.Since(start) >= p.residual.limit {
			return r, 0, false
		}
		progress.wait("waiting for residual block", start, p.residual.limit)
		timer := time.NewTimer(p.residual.recheck)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return r, 0, false
		}
	}
}

// judgeQUIC returns the verdict of the QUIC check from the outcomes of
// the Initials for the benign name and for the target's host, site. A
// site Initial that is not answered, silently or with any ICMP error, is
// censored only when the benign one is answered.
func judgeQUIC(benign, site quicAttemptResult) QUICResult {
	unknown := func(reason string) QUICResult {
		return QUICResult{Status: QUICUnknown, Reason: reason}
	}
	switch {
	case site.outcome == quicReply:
		return QUICResult{Status: QUICClear}
	case site.outcome == quicVersionNegotiation:
		return unknown("no QUIC v1")
	case site.outcome == quicLocalError:
		return unknown(site.localErrorReason())
	case benign.outcome.answered():
		return QUICResult{Status: QUICCensored}
	case benign.outcome == quicLocalError:
		return unknown(benign.localErrorReason())
	case benign.outcome == quicPortUnreachable:
		return unknown("no QUIC")
	case benign.outcome == quicUnreachable && site.outcome == quicUnreachable:
		return QUICResult{Status: QUICUnreachable}
	}
	return unknown("no reply")
}

// quicFakeGrace bounds how long an attempt with a fake that should die
// before the server keeps reading after the answer to the real Initial,
// for an answer to the fake, which may come later.
const quicFakeGrace = 200 * time.Millisecond

// quicAttempt returns the attempt of the QUIC checks that sends its
// Initials to server. The client Initial leaves at the default TTL, or,
// after a fake Initial, with restoredTTL.
func (p *Prober) quicAttempt(server netip.AddrPort) quicAttemptFunc {
	return func(ctx context.Context, s quicSend) quicAttemptResult {
		pkt, dcid, scid, err := newQUICInitial(s.sni)
		if err != nil {
			return quicAttemptResult{outcome: quicLocalError, detail: err.Error()}
		}
		var fake, fakeDCID, fakeSCID []byte
		if s.fakeTTL > 0 {
			fake, fakeDCID, fakeSCID, err = newQUICFakeInitial(len(pkt))
			if err != nil {
				return quicAttemptResult{outcome: quicLocalError, detail: err.Error()}
			}
		}
		// A fake with a TTL below restoredTTL is meant to die before the
		// server, at a router that may answer it with an ICMP time
		// exceeded.
		dyingFake := fake != nil && s.fakeTTL < restoredTTL

		ctx, cancel := context.WithTimeout(ctx, p.cfg.Timeout)
		defer cancel()
		// With a fake, the socket starts at its TTL, so that the fake
		// leaves on the flow of the real Initial, as spoofdpi's does.
		conn, err := p.dialUDP(ctx, s.fakeTTL, server)
		if err != nil {
			return quicFailure(err)
		}
		defer func() { _ = conn.Close() }()
		// Unblock the read when ctx ends, by its deadline or a cancel.
		stop := context.AfterFunc(ctx, func() { _ = conn.SetReadDeadline(time.Now()) })
		defer stop()

		if fake != nil {
			if _, err := conn.Write(fake); err != nil {
				return quicFailure(err)
			}
			if err := setSocketTTL(conn, restoredTTL); err != nil {
				return quicAttemptResult{
					outcome: quicLocalError,
					detail:  errCannotSetTTL.Error(),
				}
			}
		}
		_, err = conn.Write(pkt)
		// macOS and FreeBSD report an ICMP error on a connected UDP socket
		// in the next call on it, so the write of the real Initial may fail
		// with the dying fake's time exceeded. The real Initial did not
		// leave then, so it is written again.
		if err != nil && dyingFake && quicFailure(err).outcome == quicUnreachable {
			_, err = conn.Write(pkt)
		}
		if err != nil {
			return quicFailure(err)
		}

		answeredFake := false
		var answer quicOutcome
		answered := false
		buf := make([]byte, 2048)
		for {
			n, err := conn.Read(buf)
			if err != nil {
				if answered {
					// The grace for an answer to the fake ended.
					return quicAttemptResult{outcome: answer, answeredFake: answeredFake}
				}
				r := quicFailure(err)
				// The dying fake's time exceeded, which macOS and FreeBSD
				// report on the socket as unreachable, says nothing about
				// the real Initial. Linux does not report it without
				// IP_RECVERR.
				if dyingFake && r.outcome == quicUnreachable && ctx.Err() == nil {
					continue
				}
				r.answeredFake = answeredFake
				return r
			}
			if !answered {
				if o, ok := quicAnswer(buf[:n], dcid, scid); ok {
					if !dyingFake || answeredFake {
						return quicAttemptResult{outcome: o, answeredFake: answeredFake}
					}
					// A fake that reached the server may be answered after
					// the real Initial.
					answer, answered = o, true
					grace := quicFakeGrace
					if deadline, ok := ctx.Deadline(); ok {
						grace = min(grace, time.Until(deadline))
					}
					_ = conn.SetReadDeadline(time.Now().Add(grace))
					continue
				}
			}
			if fake != nil {
				if _, ok := quicAnswer(buf[:n], fakeDCID, fakeSCID); ok {
					answeredFake = true
					if answered {
						return quicAttemptResult{outcome: answer, answeredFake: true}
					}
				}
			}
		}
	}
}

// quicAnswer returns the outcome a datagram b tells for an Initial with
// the connection IDs dcid and scid, and false when it does not answer it:
// a QUIC v1 Initial, Handshake or Retry packet to scid, or a Version
// Negotiation packet that echoes both IDs. A Version Negotiation packet
// that lists version 1, the version of the Initial, is ignored, as RFC
// 9000, section 6.2, requires: it cannot answer it.
func quicAnswer(b, dcid, scid []byte) (quicOutcome, bool) {
	h, err := proto.ParseQUICLongHeader(b)
	if err != nil {
		return 0, false
	}
	switch {
	case h.Type == proto.QUICVersionNegotiation:
		if bytes.Equal(h.DCID, scid) && bytes.Equal(h.SCID, dcid) &&
			!slices.Contains(h.SupportedVersions, proto.QUICVersion1) {
			return quicVersionNegotiation, true
		}
	case h.Version == proto.QUICVersion1 && bytes.Equal(h.DCID, scid):
		switch h.Type {
		case proto.QUICInitial, proto.QUICHandshake, proto.QUICRetry:
			return quicReply, true
		}
	}
	return 0, false
}

// quicFailure classifies the error of an attempt of the QUIC check, as
// udpFailure does for the UDP hop measurement.
func quicFailure(err error) quicAttemptResult {
	r := udpFailure(err)
	switch r.outcome {
	case udpLocalError:
		return quicAttemptResult{outcome: quicLocalError, localErr: r.localErr}
	case udpPortUnreachable:
		return quicAttemptResult{outcome: quicPortUnreachable}
	case udpUnreachable:
		return quicAttemptResult{outcome: quicUnreachable}
	}
	return quicAttemptResult{outcome: quicNoReply}
}
