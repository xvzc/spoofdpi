package probe

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/xvzc/spoofdpi/internal/measure"
	"github.com/xvzc/spoofdpi/internal/proto"
)

// newQUICFakeInitial returns a fake client Initial for sni, with the
// version and connection ID lengths of proto.NewQUICClientInitial and a
// size of size bytes, as spoofdpi crafts its fake Initials.
func newQUICFakeInitial(sni string, size int) ([]byte, error) {
	return proto.NewQUICFakeInitial(proto.QUICFakeSpec{
		Version: proto.QUICVersion1,
		SNI:     sni,
		DCIDLen: proto.QUICClientCIDLen,
		SCIDLen: proto.QUICClientCIDLen,
		PadTo:   size,
	})
}

// quicSend is what one attempt of the QUIC checks sends.
type quicSend struct {
	// sni is the server name of the client Initial.
	sni string
	// fakeTTL, if not 0, is the TTL of a fake Initial sent before it from
	// the same socket.
	fakeTTL int
}

// quicAttemptFunc sends the Initials of s, up to three times as
// measure.SendQUICInitial does, and returns the answer to the client
// Initial.
type quicAttemptFunc func(ctx context.Context, s quicSend) measure.QUICAnswer

// quicAnswered reports whether the server answered the Initial a is the
// answer to.
func quicAnswered(a measure.QUICAnswer) bool {
	return a.Kind == measure.QUICReply || a.Kind == measure.QUICVersionNegotiation
}

// measureQUIC runs the QUIC check of t at addr, an IPv4 address of t.Host,
// on t.Port: whether the server answers a QUIC v1 Initial for t.Host,
// compared with one for the benign name. prev names the target at the same
// address whose QUIC check may have left a residual block, if any: the
// benign Initial is then retried until the server answers it, for up to
// the residual limit. It then runs the fake and server checks; udp is the
// UDP hop count measured.
func (p *Prober) measureQUIC(
	ctx context.Context,
	t Target,
	addr netip.Addr,
	udp UDPResult,
	prev string,
	progress targetProgress,
) QUICResult {
	server := t.addrPort(addr)
	attempts := p.quicAttempts
	if attempts == nil {
		attempts = p.quicAttempt
	}
	attempt := attempts(server)

	cfg := p.measureConfig()
	cfg.Step = func(string) { progress.phase("quic") }
	cfg.Waiting = progress.residualWaiting
	c, ok := p.scanQUIC(ctx, cfg, server, t.Host, prev != "")
	if !ok {
		return QUICResult{}
	}
	if c.Residual {
		return QUICResult{
			Status: QUICSkipped,
			Notes: []string{fmt.Sprintf(
				"residual block from %s (not cleared after %s)",
				prev,
				seconds(p.residual.limit),
			)},
		}
	}
	res := QUICResult{Status: quicStatus(c.Verdict), Reason: c.Reason}
	if c.Waited > 0 {
		res.Notes = append(res.Notes, fmt.Sprintf(
			"waited %s for residual block from %s", seconds(c.Waited), prev))
	}
	if !p.quicFakeChecks(ctx, attempt, server, t.Host, udp, &res, progress) {
		return QUICResult{}
	}
	return res
}

// quicStatus is the status of the QUIC check with the verdict v.
func quicStatus(v measure.QUICVerdict) QUICStatus {
	switch v {
	case measure.QUICClear:
		return QUICClear
	case measure.QUICCensored:
		return QUICCensored
	case measure.QUICUnreachable:
		return QUICUnreachable
	}
	return QUICUnknown
}

// quicFakeGrace bounds how long an attempt with a fake that should die
// before the server keeps reading after the answer to the real Initial,
// for an answer to the fake, which may come later.
const quicFakeGrace = 200 * time.Millisecond

// quicAttempt returns the attempt of the QUIC checks that sends its
// Initials to server. The client Initial leaves at the default TTL, or,
// after a fake Initial, with restoredTTL.
func (p *Prober) quicAttempt(server netip.AddrPort) quicAttemptFunc {
	return func(ctx context.Context, s quicSend) measure.QUICAnswer {
		q := measure.QUICInitial{SNI: s.sni}
		if s.fakeTTL > 0 {
			q.Before = quicFakeBefore(p.safeSNI, s.fakeTTL)
		}
		// A fake with a TTL below restoredTTL is meant to die before the
		// server, at a router that may answer it with an ICMP time
		// exceeded.
		if s.fakeTTL > 0 && s.fakeTTL < restoredTTL {
			q.IgnoreUnreachable = true
			q.Linger = quicFakeGrace
		}
		return measure.SendQUICInitial(ctx, p.measureConfig(), server, q)
	}
}

// quicFakeBefore returns the QUICInitial.Before that sends a fake Initial
// for sni with TTL ttl, of the size of the client Initial, from its socket, so
// that the fake leaves on the flow of the real Initial, as spoofdpi's
// does. The client Initial then leaves with restoredTTL.
func quicFakeBefore(
	sni string,
	ttl int,
) func(net.Conn, []byte) ([][]byte, string, error) {
	return func(conn net.Conn, initial []byte) ([][]byte, string, error) {
		fake, err := newQUICFakeInitial(sni, len(initial))
		if err != nil {
			return nil, err.Error(), nil
		}
		if err := setSocketTTL(conn, ttl); err != nil {
			return nil, errCannotSetTTL.Error(), nil
		}
		if _, err := conn.Write(fake); err != nil {
			return nil, "", err
		}
		if err := setSocketTTL(conn, restoredTTL); err != nil {
			return nil, errCannotSetTTL.Error(), nil
		}
		return [][]byte{fake}, "", nil
	}
}

// quicFakeChecks runs the checks that follow the QUIC check of a target
// whose verdict is in res: for a censored site the fake check of the dpi
// subsection, then the server check, which also runs for a clear site.
// server and host are the target's, and udp its UDP hop count. It returns
// false when ctx ended.
func (p *Prober) quicFakeChecks(
	ctx context.Context,
	attempt quicAttemptFunc,
	server netip.AddrPort,
	host string,
	udp UDPResult,
	res *QUICResult,
	progress targetProgress,
) bool {
	switch res.Status {
	case QUICCensored:
		res.DPI.Fake = p.quicFake(ctx, attempt, server, host, udp, res, progress)
		if ctx.Err() != nil {
			return false
		}
		// The DPI blocks the site's own Initial.
		res.Server = p.quicServer(ctx, attempt, server, measure.BenignSNI, res, progress)
	case QUICClear:
		res.Server = p.quicServer(ctx, attempt, server, host, res, progress)
	}
	return ctx.Err() == nil
}

// quicFake runs the fake check of a censored site: it sends a fake Initial
// for p.safeSNI with a TTL that dies before the server, then the site's
// Initial, and checks whether the server answers it.
func (p *Prober) quicFake(
	ctx context.Context,
	attempt quicAttemptFunc,
	server netip.AddrPort,
	host string,
	udp UDPResult,
	res *QUICResult,
	progress targetProgress,
) FakeVariantResult {
	ttl, reason := quicFakeTTL(udp)
	if reason != "" {
		return FakeVariantResult{State: StepDone, Reason: reason}
	}
	if _, ok := p.quicResidualCleared(ctx, server, "fake", res, progress); !ok {
		return FakeVariantResult{State: StepSkipped}
	}
	return quicFakeResult(attempt(ctx, quicSend{sni: host, fakeTTL: ttl}))
}

// quicServer runs the server check: it sends a fake Initial for
// p.safeSNI with restoredTTL, so that it reaches the server, then the
// Initial for sni, which the DPI lets through, and checks whether the
// server still answers it. sni is the site's host for a clear site and
// the benign name for a censored one.
func (p *Prober) quicServer(
	ctx context.Context,
	attempt quicAttemptFunc,
	server netip.AddrPort,
	sni string,
	res *QUICResult,
	progress targetProgress,
) QUICServerResult {
	benign, ok := p.quicResidualCleared(ctx, server, "server", res, progress)
	if !ok {
		return QUICServerResult{State: StepSkipped}
	}
	if sni == measure.BenignSNI {
		switch benign.Kind {
		case measure.QUICVersionNegotiation:
			return QUICServerResult{State: StepDone, Reason: "no QUIC v1"}
		case measure.QUICLocal:
			return QUICServerResult{State: StepDone, Reason: benign.Reason}
		}
	}
	return quicServerResult(attempt(ctx, quicSend{sni: sni, fakeTTL: restoredTTL}))
}

// quicResidualCleared starts the check named check, the phase
// "quic <check>": it waits for the server to answer the benign Initial,
// as measure.WaitQUICResidual does, and notes the wait in res. It returns
// that answer, and false when the residual block did not clear or ctx
// ended.
func (p *Prober) quicResidualCleared(
	ctx context.Context,
	server netip.AddrPort,
	check string,
	res *QUICResult,
	progress targetProgress,
) (measure.QUICAnswer, bool) {
	progress.phase("quic " + check)
	cfg := p.measureConfig()
	cfg.Waiting = progress.residualWaiting
	benign, waited, cleared := p.waitQUIC(ctx, cfg, server)
	if ctx.Err() != nil {
		return benign, false
	}
	if !cleared {
		res.Notes = append(res.Notes, fmt.Sprintf(
			"residual block before the %s check (not cleared after %s)",
			check,
			seconds(p.residual.limit),
		))
		return benign, false
	}
	if waited > 0 {
		res.Notes = append(res.Notes, fmt.Sprintf(
			"waited %s for residual block before the %s check", seconds(waited), check))
		progress.phase("quic " + check)
	}
	return benign, true
}

// quicFakeTTL returns the TTL of the fake of the fake check: spoofdpi's
// fake TTL for the UDP hop count (see defaultFakeTTL). It dies before the
// server only when the hop count was measured. reason says why there is
// none.
func quicFakeTTL(udp UDPResult) (ttl int, reason string) {
	switch {
	case udp.Status != UDPMeasured:
		return 0, "hop count unknown"
	case udp.Hops == 0:
		return 0, "server on local link"
	}
	return defaultFakeTTL(udp.Hops), ""
}

// quicFakeResult classifies the answer of the fake check. A server that
// answered the fake got it although its TTL should have stopped it, which
// says nothing about the DPI.
func quicFakeResult(a measure.QUICAnswer) FakeVariantResult {
	switch {
	case a.AnsweredOther:
		return FakeVariantResult{State: StepDone, Reason: "fake reached server"}
	case quicAnswered(a):
		return FakeVariantResult{State: StepDone, Pass: true}
	case a.Kind == measure.QUICLocal:
		return FakeVariantResult{State: StepDone, Reason: a.Reason}
	}
	return FakeVariantResult{State: StepDone}
}

// quicServerResult classifies the answer of the server check. Whether the
// server answered the fake does not matter: it has a connection ID of its
// own, so the server may take it for another connection.
func quicServerResult(a measure.QUICAnswer) QUICServerResult {
	switch a.Kind {
	case measure.QUICReply:
		return QUICServerResult{State: StepDone, OK: true}
	case measure.QUICVersionNegotiation:
		return QUICServerResult{State: StepDone, Reason: "no QUIC v1"}
	case measure.QUICLocal:
		return QUICServerResult{State: StepDone, Reason: a.Reason}
	case measure.QUICPortUnreachable:
		return QUICServerResult{State: StepDone, Break: "port unreachable"}
	case measure.QUICHostUnreachable:
		return QUICServerResult{State: StepDone, Break: "unreachable"}
	}
	return QUICServerResult{State: StepDone, Break: "no reply"}
}
