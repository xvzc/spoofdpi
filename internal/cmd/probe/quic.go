package probe

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"syscall"
	"time"

	"github.com/xvzc/spoofdpi/internal/proto"
)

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

// quicInitialCIDLen is the length of the connection IDs of the Initial.
const quicInitialCIDLen = 8

// newQUICInitial returns a client Initial of proto.QUICMinInitialSize
// bytes, with fresh random connection IDs dcid and scid and packet number
// 0, that carries the ClientHello for host in one CRYPTO frame.
func newQUICInitial(host string) (pkt, dcid, scid []byte, err error) {
	dcid = make([]byte, quicInitialCIDLen)
	scid = make([]byte, quicInitialCIDLen)
	_, _ = rand.Read(dcid)
	_, _ = rand.Read(scid)

	// The key exchange is pinned to X25519, so that the ClientHello fits
	// one Initial packet.
	hello, err := proto.BuildQUICClientHello(host, scid, []tls.CurveID{tls.X25519})
	if err != nil {
		return nil, nil, nil, err
	}
	keys, err := proto.QUICInitialKeysFor(dcid, false)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("QUIC Initial keys: %w", err)
	}
	pkt, err = proto.SealQUICInitial(proto.QUICInitialPacket{
		DCID:    dcid,
		SCID:    scid,
		PNLen:   2,
		Payload: proto.AppendQUICCryptoFrame(nil, 0, hello),
	}, keys, proto.QUICMinInitialSize)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("seal QUIC Initial: %w", err)
	}
	// A ClientHello that does not fit would need a second Initial, which
	// the QUIC check does not send.
	if len(pkt) > proto.QUICMinInitialSize {
		return nil, nil, nil, fmt.Errorf(
			"QUIC ClientHello of %d bytes does not fit one Initial", len(hello))
	}
	return pkt, dcid, scid, nil
}

// quicFakeSNI is the server name of the fake Initials, spoofdpi's default
// safe-sni.
const quicFakeSNI = "www.google.com"

// newQUICFakeInitial returns a fake client Initial for quicFakeSNI, of the
// version, connection ID lengths and size of a client Initial of
// newQUICInitial of size bytes, as spoofdpi crafts its fake Initials, and
// its connection IDs dcid and scid.
func newQUICFakeInitial(size int) (pkt, dcid, scid []byte, err error) {
	pkt, err = proto.NewQUICFakeInitial(proto.QUICFakeSpec{
		Version: proto.QUICVersion1,
		SNI:     quicFakeSNI,
		DCIDLen: quicInitialCIDLen,
		SCIDLen: quicInitialCIDLen,
		PadTo:   size,
	})
	if err != nil {
		return nil, nil, nil, err
	}
	h, err := proto.ParseQUICLongHeader(pkt)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("parse fake QUIC Initial: %w", err)
	}
	return pkt, h.DCID, h.SCID, nil
}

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
