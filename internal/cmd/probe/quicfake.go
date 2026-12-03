package probe

import (
	"context"
	"fmt"
)

// quicFakeChecks runs the checks that follow the QUIC check of a target
// whose verdict is in res: for a censored site the fake check of the dpi
// subsection, then the server check, which also runs for a clear site.
// host is the target's host and udp its UDP hop count. It returns false
// when ctx ended.
func (p *Prober) quicFakeChecks(
	ctx context.Context,
	attempt quicAttemptFunc,
	host string,
	udp UDPResult,
	res *QUICResult,
	progress targetProgress,
) bool {
	switch res.Status {
	case QUICCensored:
		res.DPI.Fake = p.quicFake(ctx, attempt, host, udp, res, progress)
		if ctx.Err() != nil {
			return false
		}
		// The DPI blocks the site's own Initial.
		res.Server = p.quicServer(ctx, attempt, benignSNI, res, progress)
	case QUICClear:
		res.Server = p.quicServer(ctx, attempt, host, res, progress)
	}
	return ctx.Err() == nil
}

// quicFake runs the fake check of a censored site: it sends a fake Initial
// for quicFakeSNI with a TTL that dies before the server, then the site's
// Initial, and checks whether the server answers it.
func (p *Prober) quicFake(
	ctx context.Context,
	attempt quicAttemptFunc,
	host string,
	udp UDPResult,
	res *QUICResult,
	progress targetProgress,
) FakeVariantResult {
	ttl, reason := quicFakeTTL(udp)
	if reason != "" {
		return FakeVariantResult{State: StepDone, Reason: reason}
	}
	if _, ok := p.quicResidualCleared(ctx, attempt, "fake", res, progress); !ok {
		return FakeVariantResult{State: StepSkipped}
	}
	return quicFakeResult(quicTry(ctx, attempt, quicSend{sni: host, fakeTTL: ttl}))
}

// quicServer runs the server check: it sends a fake Initial for
// quicFakeSNI with restoredTTL, so that it reaches the server, then the
// Initial for sni, which the DPI lets through, and checks whether the
// server still answers it. sni is the site's host for a clear site and
// benignSNI for a censored one.
func (p *Prober) quicServer(
	ctx context.Context,
	attempt quicAttemptFunc,
	sni string,
	res *QUICResult,
	progress targetProgress,
) QUICServerResult {
	benign, ok := p.quicResidualCleared(ctx, attempt, "server", res, progress)
	if !ok {
		return QUICServerResult{State: StepSkipped}
	}
	if sni == benignSNI {
		switch benign.outcome {
		case quicVersionNegotiation:
			return QUICServerResult{State: StepDone, Reason: "no QUIC v1"}
		case quicLocalError:
			return QUICServerResult{State: StepDone, Reason: benign.localErrorReason()}
		}
	}
	return quicServerResult(
		quicTry(ctx, attempt, quicSend{sni: sni, fakeTTL: restoredTTL}),
	)
}

// quicResidualCleared starts the check named check, the phase
// "quic <check>": it waits for the server to answer the benign Initial,
// as awaitQUICResidual does, and notes the wait in res. It returns that
// answer, and false when the residual block did not clear or ctx ended.
func (p *Prober) quicResidualCleared(
	ctx context.Context,
	attempt quicAttemptFunc,
	check string,
	res *QUICResult,
	progress targetProgress,
) (quicAttemptResult, bool) {
	progress.phase("quic " + check)
	benign, waited, cleared := p.awaitQUICResidual(ctx, attempt, progress)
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

// quicFakeTTL returns the TTL of the fake of the fake check: the UDP hop
// count minus 1, at least 1, as spoofdpi's. It dies before the server only
// when the hop count was measured. reason says why there is none.
func quicFakeTTL(udp UDPResult) (ttl int, reason string) {
	switch {
	case udp.Status != UDPMeasured:
		return 0, "hop count unknown"
	case udp.Hops == 0:
		return 0, "server on local link"
	}
	return max(udp.Hops-1, 1), ""
}

// quicFakeResult classifies the outcome of the fake check. A server that
// answered the fake got it although its TTL should have stopped it, which
// says nothing about the DPI.
func quicFakeResult(r quicAttemptResult) FakeVariantResult {
	switch {
	case r.answeredFake:
		return FakeVariantResult{State: StepDone, Reason: "fake reached server"}
	case r.outcome.answered():
		return FakeVariantResult{State: StepDone, Pass: true}
	case r.outcome == quicLocalError:
		return FakeVariantResult{State: StepDone, Reason: r.localErrorReason()}
	}
	return FakeVariantResult{State: StepDone}
}

// quicServerResult classifies the outcome of the server check. Whether the
// server answered the fake does not matter: it has a connection ID of its
// own, so the server may take it for another connection.
func quicServerResult(r quicAttemptResult) QUICServerResult {
	switch r.outcome {
	case quicReply:
		return QUICServerResult{State: StepDone, OK: true}
	case quicVersionNegotiation:
		return QUICServerResult{State: StepDone, Reason: "no QUIC v1"}
	case quicLocalError:
		return QUICServerResult{State: StepDone, Reason: r.localErrorReason()}
	case quicPortUnreachable:
		return QUICServerResult{State: StepDone, Break: "port unreachable"}
	case quicUnreachable:
		return QUICServerResult{State: StepDone, Break: "unreachable"}
	}
	return QUICServerResult{State: StepDone, Break: "no reply"}
}
