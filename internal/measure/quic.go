package measure

import (
	"context"
	"net"
	"net/netip"
	"time"

	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/proto"
)

// quicTries is the most Initials SendQUICInitial sends: each unanswered
// one costs a whole timeout, and three make it unlikely that lost packets
// alone report a site as censored.
const quicTries = 3

// QUICKind is how a server, or the path to it, answered a QUIC Initial.
// The values are in the order of how much they tell, least first.
type QUICKind int

const (
	// QUICNoReply: nothing came back.
	QUICNoReply QUICKind = iota
	// QUICHostUnreachable: an ICMP host or network unreachable came back.
	QUICHostUnreachable
	// QUICPortUnreachable: an ICMP port unreachable came back, from the
	// server's host.
	QUICPortUnreachable
	// QUICLocal: building or sending the Initial failed on this host.
	QUICLocal
	// QUICVersionNegotiation: the server answered with a Version
	// Negotiation packet: it does not speak QUIC v1.
	QUICVersionNegotiation
	// QUICReply: the server answered with a QUIC v1 Initial, Handshake or
	// Retry packet.
	QUICReply
)

// answered reports whether the server answered the Initial.
func (k QUICKind) answered() bool {
	return k == QUICReply || k == QUICVersionNegotiation
}

// QUICAnswer is the answer to a QUIC Initial.
type QUICAnswer struct {
	Kind QUICKind
	// Reason is the reason of QUICLocal, such as
	// "local error: too many open files".
	Reason string
	// AnsweredOther is set when the server answered one of the other
	// Initials QUICInitial.Before sent.
	AnsweredOther bool
}

// localQUICAnswer is the answer of an Initial that failed on this host for
// reason.
func localQUICAnswer(reason string) QUICAnswer {
	return QUICAnswer{Kind: QUICLocal, Reason: "local error: " + reason}
}

// QUICInitial is a QUIC v1 client Initial SendQUICInitial sends.
type QUICInitial struct {
	// SNI is the server name of the Initial.
	SNI string
	// Before, if not nil, runs on the connected socket before the Initial
	// is written, and returns the other Initials it sent. A reason other
	// than "" is a failure on this host; err is taken as a failed write.
	// An other Initial whose long header does not parse is a failure on
	// this host too, since an answer to it could not be recognized.
	Before func(conn net.Conn, initial []byte) (others [][]byte, reason string, err error)
	// IgnoreUnreachable is set when an ICMP host or network unreachable
	// says nothing about the Initial, as for others that die on the way:
	// it does not end the attempt, and the Initial is written again once
	// if its write fails with one, since macOS and FreeBSD report an ICMP
	// error on a connected UDP socket in the next call on it.
	IgnoreUnreachable bool
	// Linger is how long to read on after the answer to the Initial, for
	// an answer to one of the others, which may come later.
	Linger time.Duration
}

// SendQUICInitial sends the Initial q describes to server, from a socket of
// its own, and waits up to the timeout for the answer to it. It tries up
// to three times, until the server answers or a local error stops it, and
// returns the answer that tells the most, with AnsweredOther set when any
// try had it.
func SendQUICInitial(
	ctx context.Context,
	cfg Config,
	server netip.AddrPort,
	q QUICInitial,
) QUICAnswer {
	return quicTry(ctx, func() QUICAnswer { return quicAttempt(ctx, cfg, server, q) })
}

// quicTry makes attempt up to quicTries times, until the server answers or
// a local error stops it, and returns the answer that tells the most, with
// AnsweredOther set when any attempt had it.
func quicTry(ctx context.Context, attempt func() QUICAnswer) QUICAnswer {
	var best QUICAnswer
	answeredOther := false
	for i := range quicTries {
		a := attempt()
		answeredOther = answeredOther || a.AnsweredOther
		if i == 0 || a.Kind > best.Kind {
			best = a
		}
		if a.Kind >= QUICLocal || ctx.Err() != nil {
			break
		}
	}
	best.AnsweredOther = answeredOther
	return best
}

// quicIDs are the connection IDs of an Initial.
type quicIDs struct {
	dcid, scid []byte
}

// quicAttempt sends the Initial of q to server once, from a socket of its
// own, and waits up to the timeout for the answer to it.
func quicAttempt(
	ctx context.Context,
	cfg Config,
	server netip.AddrPort,
	q QUICInitial,
) QUICAnswer {
	pkt, dcid, scid, err := proto.NewQUICClientInitial(q.SNI)
	if err != nil {
		return localQUICAnswer(err.Error())
	}

	ctx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()
	conn, err := cfg.dialUDP()(ctx, 0, server)
	if err != nil {
		return quicFailure(err)
	}
	defer func() { _ = conn.Close() }()
	// Unblock the read when ctx ends, by its deadline or a cancel.
	stop := context.AfterFunc(ctx, func() { _ = conn.SetReadDeadline(time.Now()) })
	defer stop()

	var others []quicIDs
	if q.Before != nil {
		sent, reason, err := q.Before(conn, pkt)
		if reason != "" {
			return localQUICAnswer(reason)
		}
		if err != nil {
			return quicFailure(err)
		}
		for _, o := range sent {
			h, err := proto.ParseQUICLongHeader(o)
			if err != nil {
				return localQUICAnswer("parse other QUIC Initial: " + err.Error())
			}
			others = append(others, quicIDs{dcid: h.DCID, scid: h.SCID})
		}
	}
	_, err = conn.Write(pkt)
	// The Initial did not leave when its write failed with the ICMP error
	// of an earlier datagram, so it is written again.
	if err != nil && q.IgnoreUnreachable && quicFailure(err).Kind == QUICHostUnreachable {
		_, err = conn.Write(pkt)
	}
	if err != nil {
		return quicFailure(err)
	}

	answeredOther := false
	var answer QUICKind
	answered := false
	buf := make([]byte, 2048)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			if answered {
				// The linger for an answer to the others ended.
				return QUICAnswer{Kind: answer, AnsweredOther: answeredOther}
			}
			a := quicFailure(err)
			// The ICMP error of another Initial, which macOS and FreeBSD
			// report on the socket as unreachable, says nothing about
			// this one. Linux does not report it without IP_RECVERR.
			if q.IgnoreUnreachable && a.Kind == QUICHostUnreachable && ctx.Err() == nil {
				continue
			}
			a.AnsweredOther = answeredOther
			return a
		}
		if !answered {
			if k, ok := quicAnswerKind(buf[:n], dcid, scid); ok {
				if q.Linger == 0 || answeredOther {
					return QUICAnswer{Kind: k, AnsweredOther: answeredOther}
				}
				// Another Initial that reached the server may be answered
				// after this one.
				answer, answered = k, true
				grace := q.Linger
				if deadline, ok := ctx.Deadline(); ok {
					grace = min(grace, time.Until(deadline))
				}
				_ = conn.SetReadDeadline(time.Now().Add(grace))
				continue
			}
		}
		for _, o := range others {
			if _, ok := quicAnswerKind(buf[:n], o.dcid, o.scid); ok {
				answeredOther = true
				if answered {
					return QUICAnswer{Kind: answer, AnsweredOther: true}
				}
				break
			}
		}
	}
}

// quicAnswerKind returns the kind of answer a datagram b is to an Initial
// with the connection IDs dcid and scid, and false when it does not answer
// it.
func quicAnswerKind(b, dcid, scid []byte) (QUICKind, bool) {
	switch proto.ClassifyQUICAnswer(b, dcid, scid) {
	case proto.QUICAnswerVersionNegotiation:
		return QUICVersionNegotiation, true
	case proto.QUICAnswerReply:
		return QUICReply, true
	}
	return 0, false
}

// quicFailure classifies the error of a QUIC attempt, as udpFailure does
// for the UDP hop scan.
func quicFailure(err error) QUICAnswer {
	r := udpFailure(err)
	switch r.outcome {
	case udpLocalError:
		return QUICAnswer{Kind: QUICLocal, Reason: localErrorReason(r.localErr)}
	case udpPortUnreachable:
		return QUICAnswer{Kind: QUICPortUnreachable}
	case udpUnreachable:
		return QUICAnswer{Kind: QUICHostUnreachable}
	}
	return QUICAnswer{Kind: QUICNoReply}
}

// QUICVerdict is the verdict of a QUIC censorship scan.
type QUICVerdict int

const (
	// QUICUnknown: the scan has no verdict; QUICCensorship.Reason says
	// why.
	QUICUnknown QUICVerdict = iota
	// QUICClear: the server answered the Initial for the site.
	QUICClear
	// QUICCensored: the server answered the Initial for the benign name,
	// but not the one for the site.
	QUICCensored
	// QUICUnreachable: both Initials got an ICMP host or network
	// unreachable.
	QUICUnreachable
)

// QUICCensorship is what a QUIC censorship scan found.
type QUICCensorship struct {
	Verdict QUICVerdict
	// Reason is the reason of QUICUnknown: "no reply", "no QUIC",
	// "no QUIC v1" or "local error: <error>".
	Reason string
	// Waited is how long the residual wait took, 0 when the first benign
	// Initial was answered.
	Waited time.Duration
	// Residual is set when the residual block did not clear within the
	// residual limit; there is no verdict then.
	Residual bool
}

// ScanQUICCensorship checks whether a QUIC v1 Initial for host to server is
// answered: it sends an Initial for the benign name, then one for host, as
// SendQUICInitial does, and compares the answers. The benign one goes
// first, so that a block the one for host sets off cannot spoil it. With
// residual, a check before may have left a residual block: the benign
// Initial is then sent as WaitQUICResidual does. ok is false when ctx
// ended; c must not be used then.
func ScanQUICCensorship(
	ctx context.Context,
	cfg Config,
	server netip.AddrPort,
	host string,
	residual bool,
) (c QUICCensorship, ok bool) {
	cfg.step("censorship")
	var benign QUICAnswer
	if !residual {
		benign = SendQUICInitial(ctx, cfg, server, QUICInitial{SNI: BenignSNI})
	} else {
		var cleared bool
		benign, c.Waited, cleared = WaitQUICResidual(ctx, cfg, server)
		if ctx.Err() != nil {
			return QUICCensorship{}, false
		}
		if !cleared {
			return QUICCensorship{Residual: true}, true
		}
		if c.Waited > 0 {
			cfg.step("censorship")
		}
	}
	if ctx.Err() != nil {
		return QUICCensorship{}, false
	}
	site := SendQUICInitial(ctx, cfg, server, QUICInitial{SNI: host})
	if ctx.Err() != nil {
		return QUICCensorship{}, false
	}
	c.Verdict, c.Reason = judgeQUIC(benign, site)
	return c, true
}

// WaitQUICResidual sends the Initial for the benign name to server until
// the server answers it, every cfg.Recheck for up to cfg.Limit, and returns
// that answer. It returns how long it waited when the first Initial was
// not answered, and whether one was. A local error ends the wait with
// that answer, as it says nothing about a block.
func WaitQUICResidual(
	ctx context.Context,
	cfg Config,
	server netip.AddrPort,
) (benign QUICAnswer, waited time.Duration, cleared bool) {
	start := time.Now()
	for first := true; ; first = false {
		benign = quicAttempt(ctx, cfg, server, QUICInitial{SNI: BenignSNI})
		if ctx.Err() != nil {
			return benign, 0, false
		}
		if benign.Kind.answered() || benign.Kind == QUICLocal {
			if !first {
				waited = time.Since(start)
			}
			return benign, waited, true
		}
		if time.Since(start) >= cfg.Limit {
			return benign, 0, false
		}
		cfg.waiting(start, cfg.Limit)
		timer := time.NewTimer(cfg.Recheck)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return benign, 0, false
		}
	}
}

// judgeQUIC returns the verdict from the answers to the Initials for the
// benign name and for the site. A site Initial that is not answered,
// silently or with any ICMP error, is censored only when the benign one is
// answered.
func judgeQUIC(benign, site QUICAnswer) (QUICVerdict, string) {
	switch {
	case site.Kind == QUICReply:
		return QUICClear, ""
	case site.Kind == QUICVersionNegotiation:
		return QUICUnknown, "no QUIC v1"
	case site.Kind == QUICLocal:
		return QUICUnknown, site.Reason
	case benign.Kind.answered():
		return QUICCensored, ""
	case benign.Kind == QUICLocal:
		return QUICUnknown, benign.Reason
	case benign.Kind == QUICPortUnreachable:
		return QUICUnknown, "no QUIC"
	case benign.Kind == QUICHostUnreachable && site.Kind == QUICHostUnreachable:
		return QUICUnreachable, ""
	}
	return QUICUnknown, "no reply"
}

// quicSupportTries is the number of Initials ScanQUICSupport sends.
const quicSupportTries = 2

// ScanQUICSupport reports whether addr answers one of up to two QUIC v1
// Initials for the benign name, each with its share of timeout, with a
// QUIC v1 packet. It dials over "udp", so addr may be IPv6 too.
func ScanQUICSupport(
	ctx context.Context,
	addr netip.AddrPort,
	timeout time.Duration,
) bool {
	for range quicSupportTries {
		if ctx.Err() != nil {
			return false
		}
		if quicAnswers(ctx, addr.String(), timeout/quicSupportTries) {
			return true
		}
	}
	return false
}

// quicAnswers sends one QUIC v1 Initial for the benign name to addr and
// reports whether a QUIC v1 answer arrives within timeout.
func quicAnswers(ctx context.Context, addr string, timeout time.Duration) bool {
	initial, dcid, scid, err := proto.NewQUICClientInitial(BenignSNI)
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
	// A closed port then ends the read at once instead of at the timeout;
	// without it, the check only takes longer, so a failure is ignored.
	_ = netutil.ReportPortUnreachable(conn.(*net.UDPConn))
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
