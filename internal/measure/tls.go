package measure

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"syscall"
	"time"

	"github.com/xvzc/spoofdpi/internal/proto"
)

// connectTries is the most attempts of the connect that starts a TLS
// censorship scan.
const connectTries = 5

// TLSKind is how a server, or a DPI in front of it, answered a ClientHello.
// The zero value is no answer taken.
type TLSKind int

const (
	// TLSPass: the server answered with a ServerHello, including a
	// HelloRetryRequest; the ClientHello got through.
	TLSPass TLSKind = iota + 1
	// TLSReset: the connection was reset.
	TLSReset
	// TLSSilent: nothing came back before the wait ended.
	TLSSilent
	// TLSOther: any other answer; Detail says which, such as "TLS alert 40"
	// or "closed".
	TLSOther
	// TLSLocal: the attempt failed on this host, such as when the
	// ClientHello could not be built or the TTL could not be set; Detail
	// says why. It says nothing about the path.
	TLSLocal
)

// TLSAnswer is the answer to one ClientHello.
type TLSAnswer struct {
	Kind   TLSKind
	Detail string
	// ServerReplied is set when the server answered with TLS, such as an
	// alert, which a DPI does not inject.
	ServerReplied bool
	// AnsweredOther is set when the server answered with a ServerHello
	// that echoes the session ID of one of TLSHello.Others.
	AnsweredOther bool
}

// answered is the class of an answer of the server with TLS.
const answered = "answered"

// Class is the class of the answer that residual block checks compare: a
// ServerHello and a TLS alert are both the server answering, "answered";
// otherwise "RST", "silent" or Detail.
func (a TLSAnswer) Class() string {
	switch {
	case a.Kind == TLSPass, a.ServerReplied:
		return answered
	case a.Kind == TLSReset:
		return "RST"
	case a.Kind == TLSSilent:
		return "silent"
	}
	return a.Detail
}

// localAnswer is the answer of an attempt that failed on this host for
// reason.
func localAnswer(reason string) TLSAnswer {
	return TLSAnswer{Kind: TLSLocal, Detail: reason}
}

// TLSHello is a ClientHello SendTLSHello sends.
type TLSHello struct {
	// SNI is the server name of the ClientHello. An IP literal gets none,
	// as in browsers.
	SNI string
	// Wait bounds the wait for the answer, from before the connect.
	Wait time.Duration
	// Send, if not nil, sends hello on conn in place of one write of it.
	// A reason other than "" is a failure on this host; err is taken as a
	// failed write.
	Send func(
		ctx context.Context,
		conn net.Conn,
		hello *proto.TLSMessage,
	) (reason string, err error)
	// Others, if not nil, returns the other ClientHello records Send put
	// on the connection. It is called once Send has returned, for a caller
	// that only knows them inside Send. With none, a ServerHello passes at
	// once.
	Others func() [][]byte
	// Linger, with Others, is how long to read on after a ServerHello that
	// echoes no session ID of the ClientHellos sent, for an alert, a reset
	// or a close: a server that took another ClientHello rejects the real
	// one that follows it.
	Linger time.Duration
}

// SendTLSHello connects to server at the default TTL, sends the
// ClientHello h describes, and reads the answer.
func SendTLSHello(
	ctx context.Context,
	cfg Config,
	server netip.AddrPort,
	h TLSHello,
) TLSAnswer {
	msg, err := buildClientHello(h.SNI)
	if err != nil {
		return localAnswer(err.Error())
	}
	// No later than the deadline dialForHello sets.
	deadline := time.Now().Add(h.Wait)
	conn, closeConn, err := dialForHello(ctx, cfg, server, h.Wait)
	if err != nil {
		return errAnswer(err)
	}
	defer closeConn()
	if h.Send != nil {
		reason, err := h.Send(ctx, conn, msg)
		if reason != "" {
			return localAnswer(reason)
		}
		if err != nil {
			return errAnswer(err)
		}
	} else if _, err := conn.Write(msg.Raw()); err != nil {
		return errAnswer(err)
	}
	var others [][]byte
	if h.Others != nil {
		others = h.Others()
	}
	if len(others) == 0 {
		return readHello(context.Background(), conn, nil)
	}
	check := &helloCheck{
		real:     sessionID(msg.Raw()),
		linger:   h.Linger,
		deadline: deadline,
	}
	for _, o := range others {
		check.others = append(check.others, sessionID(o))
	}
	return readHello(ctx, conn, check)
}

// outcome is the answer to an attempt, with how its connection went.
type outcome struct {
	answer TLSAnswer
	// connectFailed is set when the connection itself failed, for a
	// reason other than a local error.
	connectFailed bool
	// rtt is the time the connection took to complete.
	rtt time.Duration
}

// connectAttempt connects to server at the default TTL. Its answer passes
// when the connection completes, with the time it took.
func connectAttempt(ctx context.Context, cfg Config, server netip.AddrPort) outcome {
	start := time.Now()
	conn, err := dialTCPAttempt(ctx, cfg, 0, server)
	if err != nil {
		return dialOutcome(err)
	}
	rtt := time.Since(start)
	closeReset(conn)
	return outcome{answer: TLSAnswer{Kind: TLSPass}, rtt: rtt}
}

// dialForHello connects to server at the default TTL, with a deadline wait
// from now that ctx ending moves to the past. closeConn closes the
// connection with an RST.
func dialForHello(
	ctx context.Context,
	cfg Config,
	server netip.AddrPort,
	wait time.Duration,
) (conn net.Conn, closeConn func(), err error) {
	conn, err = dialTCPAttempt(ctx, cfg, 0, server)
	if err != nil {
		return nil, nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(wait))
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	return conn, func() {
		stop()
		closeReset(conn)
	}, nil
}

// errFirstFlight stops the TLS handshake once the ClientHello is written.
var errFirstFlight = errors.New("first flight captured")

// helloRecorder is a net.Conn that records what the TLS client writes and
// fails every call, so that the handshake stops after the ClientHello.
type helloRecorder struct {
	buf bytes.Buffer
}

func (c *helloRecorder) Write(b []byte) (int, error) {
	c.buf.Write(b)
	return 0, errFirstFlight
}

func (c *helloRecorder) Read([]byte) (int, error)         { return 0, errFirstFlight }
func (c *helloRecorder) Close() error                     { return nil }
func (c *helloRecorder) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *helloRecorder) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *helloRecorder) SetDeadline(time.Time) error      { return nil }
func (c *helloRecorder) SetReadDeadline(time.Time) error  { return nil }
func (c *helloRecorder) SetWriteDeadline(time.Time) error { return nil }

// buildClientHello returns the ClientHello Go's TLS client sends to host,
// with fresh random values and key shares. An IP literal host gets no SNI,
// as in browsers. The key exchanges are pinned, so that the size does not
// change with the Go version.
func buildClientHello(host string) (*proto.TLSMessage, error) {
	rec := &helloRecorder{}
	conn := tls.Client(rec, &tls.Config{
		ServerName: host,
		NextProtos: []string{"h2", "http/1.1"},
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768, tls.X25519, tls.CurveP256,
		},
	})
	err := conn.HandshakeContext(context.Background())
	if !errors.Is(err, errFirstFlight) {
		return nil, fmt.Errorf("build ClientHello: %w", err)
	}
	msg, err := proto.ReadTLSMessage(bytes.NewReader(rec.buf.Bytes()))
	if err != nil {
		return nil, fmt.Errorf("build ClientHello: %w", err)
	}
	if !msg.IsClientHello() {
		return nil, errors.New("build ClientHello: not a ClientHello")
	}
	return msg, nil
}

// sessionIDOffset is the offset of the session ID length in a record
// holding a ClientHello or a ServerHello: record header 5, handshake
// header 4, version 2 and random 32.
const sessionIDOffset = 43

// sessionID returns the session ID of the ClientHello record raw, or nil
// if raw is too short.
func sessionID(raw []byte) []byte {
	if len(raw) <= sessionIDOffset {
		return nil
	}
	end := sessionIDOffset + 1 + int(raw[sessionIDOffset])
	if len(raw) < end {
		return nil
	}
	return raw[sessionIDOffset+1 : end]
}

// TLS record types and the handshake type of a ServerHello.
const (
	tlsRecordHandshake  = 0x16
	tlsRecordAlert      = 0x15
	tlsServerHelloType  = 0x02
	tlsRecordHeaderLen  = 5
	tlsAlertRecordBytes = 7
	// helloFixedLen is the length of a ServerHello from its handshake
	// length to its session ID length: handshake length 3, version 2,
	// random 32 and session ID length 1.
	helloFixedLen = 38
)

// helloCheck is what tells which ClientHello of an attempt that sent
// others a ServerHello answers.
type helloCheck struct {
	// real and others are the session IDs of the real ClientHello and of
	// the others. A TLS 1.3 server echoes the one it answers.
	real   []byte
	others [][]byte
	// linger is how long to keep reading after a ServerHello that echoes
	// none, but not past deadline, the attempt's own.
	linger   time.Duration
	deadline time.Time
}

// readHello reads the server's answer on conn, until the deadline set on
// it: a ServerHello, including a HelloRetryRequest, passes when check is
// nil. Otherwise a ServerHello that echoes the real session ID passes,
// and one that echoes the session ID of another ClientHello answered that
// one. One that echoes neither, as a TLS 1.2 server does, passes unless
// an alert, a reset or a close follows within the linger: a server that
// took another ClientHello rejects the real one that follows it. The
// linger ends when ctx does.
func readHello(ctx context.Context, conn net.Conn, check *helloCheck) TLSAnswer {
	var buf [tlsAlertRecordBytes - 1]byte
	n, err := io.ReadFull(conn, buf[:])
	got := buf[:n]
	switch {
	case n == len(buf) && got[0] == tlsRecordHandshake && got[5] == tlsServerHelloType:
		if check == nil {
			return TLSAnswer{Kind: TLSPass}
		}
		recordLen := int(binary.BigEndian.Uint16(got[3:tlsRecordHeaderLen]))
		return readServerHello(ctx, conn, recordLen, check)
	case n > 0 && got[0] == tlsRecordAlert:
		return alertAnswer(conn, n == len(buf))
	case n > 0:
		return TLSAnswer{Kind: TLSOther, Detail: "unexpected reply"}
	}
	return errAnswer(err)
}

// alertAnswer reads the description of an alert whose record has been
// read up to it, if whole.
func alertAnswer(conn net.Conn, whole bool) TLSAnswer {
	a := TLSAnswer{Kind: TLSOther, Detail: "TLS alert", ServerReplied: true}
	if !whole {
		return a
	}
	var desc [1]byte
	if _, err := io.ReadFull(conn, desc[:]); err == nil {
		a.Detail = fmt.Sprintf("TLS alert %d", desc[0])
	}
	return a
}

// readServerHello reads the session ID of a ServerHello of recordLen
// bytes whose record has been read up to its handshake type.
func readServerHello(
	ctx context.Context,
	conn net.Conn,
	recordLen int,
	check *helloCheck,
) TLSAnswer {
	var fixed [helloFixedLen]byte
	if _, err := io.ReadFull(conn, fixed[:]); err != nil {
		return afterHelloAnswer(err)
	}
	sid := make([]byte, fixed[helloFixedLen-1])
	if _, err := io.ReadFull(conn, sid); err != nil {
		return afterHelloAnswer(err)
	}
	if bytes.Equal(sid, check.real) {
		return TLSAnswer{Kind: TLSPass}
	}
	for _, other := range check.others {
		if bytes.Equal(sid, other) {
			return TLSAnswer{
				Kind:          TLSOther,
				Detail:        "answered other ClientHello",
				ServerReplied: true,
				AnsweredOther: true,
			}
		}
	}
	read := 1 + helloFixedLen + len(sid)
	return lingerAfterHello(ctx, conn, recordLen-read, check)
}

// lingerAfterHello skips the rest of a ServerHello record, skip bytes,
// and the records after it, for up to check.linger, until an alert or an
// error.
func lingerAfterHello(
	ctx context.Context,
	conn net.Conn,
	skip int,
	check *helloCheck,
) TLSAnswer {
	until := time.Now().Add(check.linger)
	if !check.deadline.IsZero() && check.deadline.Before(until) {
		until = check.deadline
	}
	_ = conn.SetReadDeadline(until)
	// A ctx that ended before the deadline was set had its past deadline
	// overwritten; one that ends later moves it to the past again.
	if ctx.Err() != nil {
		_ = conn.SetReadDeadline(time.Unix(1, 0))
	}
	if _, err := io.CopyN(io.Discard, conn, int64(max(skip, 0))); err != nil {
		return afterHelloAnswer(err)
	}
	for {
		var header [tlsRecordHeaderLen]byte
		if _, err := io.ReadFull(conn, header[:]); err != nil {
			return afterHelloAnswer(err)
		}
		if header[0] == tlsRecordAlert {
			var level [1]byte
			_, err := io.ReadFull(conn, level[:])
			return alertAnswer(conn, err == nil)
		}
		length := int64(binary.BigEndian.Uint16(header[3:]))
		if _, err := io.CopyN(io.Discard, conn, length); err != nil {
			return afterHelloAnswer(err)
		}
	}
}

// afterHelloAnswer returns the answer of a read after a ServerHello that
// failed with err. A timeout is the server waiting for the client's next
// message, which passes.
func afterHelloAnswer(err error) TLSAnswer {
	a := errAnswer(err)
	if a.Kind == TLSSilent {
		return TLSAnswer{Kind: TLSPass}
	}
	return a
}

// errAnswer returns the answer of an attempt that failed with err, on
// connecting, writing or reading.
func errAnswer(err error) TLSAnswer {
	var netErr net.Error
	var errno syscall.Errno
	if errno, ok := localError(err); ok {
		return localAnswer("local error " + LocalErrorName(errno.Error()))
	}
	switch {
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.ECONNREFUSED),
		errors.Is(err, syscall.EPIPE):
		return TLSAnswer{Kind: TLSReset}
	case errors.Is(err, context.DeadlineExceeded),
		errors.As(err, &netErr) && netErr.Timeout():
		return TLSAnswer{Kind: TLSSilent}
	case errors.Is(err, io.EOF):
		return TLSAnswer{Kind: TLSOther, Detail: "closed"}
	case errors.As(err, &errno):
		return TLSAnswer{Kind: TLSOther, Detail: errno.Error()}
	}
	return TLSAnswer{Kind: TLSOther, Detail: err.Error()}
}

// dialOutcome returns the outcome of a connection that failed with err.
// A local error does not count as a failed connection.
func dialOutcome(err error) outcome {
	a := errAnswer(err)
	return outcome{answer: a, connectFailed: a.Kind != TLSLocal}
}

// TLSCensorship is what a TLS censorship scan found.
type TLSCensorship struct {
	// Connect is the answer of the connect to the server: TLSPass when it
	// completed. The scan ends otherwise.
	Connect TLSAnswer
	// Baseline is the answer to the benign ClientHello before the site's,
	// and Waited how long the residual wait took, 0 when the first benign
	// ClientHello was answered with TLS.
	Baseline TLSAnswer
	Waited   time.Duration
	// Residual is set when the residual block did not clear within the
	// residual limit; Baseline and Block are then not taken.
	Residual bool
	// Block is the answer to the site's ClientHello sent in one write.
	Block TLSAnswer
	// AnswerWait is how long an attempt to the server waits for an answer
	// when it can be shorter than the timeout: four round trips of the
	// connect plus some slack, from 500ms up to the timeout.
	AnswerWait time.Duration
}

// ScanTLSCensorship checks how a ClientHello for host to server is
// answered: it connects, up to five times, so that one lost SYN does not
// report a reachable server as unreachable, then sends a benign
// ClientHello, and then the one for host in one write. With residual, a
// check before may have left a residual block: the benign ClientHello is
// then sent as WaitTLSResidual does. ok is false when ctx ended; c must
// not be used then.
func ScanTLSCensorship(
	ctx context.Context,
	cfg Config,
	server netip.AddrPort,
	host string,
	residual bool,
) (c TLSCensorship, ok bool) {
	cfg.step("connect")
	var conn outcome
	for range connectTries {
		conn = connectAttempt(ctx, cfg, server)
		if ctx.Err() != nil {
			return TLSCensorship{}, false
		}
		if conn.answer.Kind == TLSPass || conn.answer.Kind == TLSLocal {
			break
		}
	}
	c.Connect = conn.answer
	if c.Connect.Kind != TLSPass {
		return c, true
	}
	c.AnswerWait = positionWait(conn.rtt, cfg.Timeout)

	if residual {
		var cleared bool
		c.Baseline, c.Waited, cleared = WaitTLSResidual(ctx, cfg, server)
		if ctx.Err() != nil {
			return TLSCensorship{}, false
		}
		if !cleared {
			c.Residual = true
			return c, true
		}
	} else {
		cfg.step("baseline")
		c.Baseline = SendTLSHello(
			ctx,
			cfg,
			server,
			TLSHello{SNI: BenignSNI, Wait: cfg.Timeout},
		)
		if ctx.Err() != nil {
			return TLSCensorship{}, false
		}
	}

	cfg.step("block")
	c.Block = SendTLSHello(ctx, cfg, server, TLSHello{SNI: host, Wait: cfg.Timeout})
	if ctx.Err() != nil {
		return TLSCensorship{}, false
	}
	return c, true
}

// WaitTLSResidual sends the benign ClientHello to server until the server
// answers it with TLS, every cfg.Recheck for up to cfg.Limit, and returns
// that answer. It returns how long it waited when the first one was not
// answered, and whether one was. It suits only a server that answers the
// benign ClientHello with TLS when there is no block: for one whose
// answer is another class, it would wait out the limit.
func WaitTLSResidual(
	ctx context.Context,
	cfg Config,
	server netip.AddrPort,
) (benign TLSAnswer, waited time.Duration, cleared bool) {
	start := time.Now()
	cfg.step("residual check")
	for {
		a := SendTLSHello(ctx, cfg, server, TLSHello{SNI: BenignSNI, Wait: cfg.Timeout})
		if ctx.Err() != nil {
			return TLSAnswer{}, 0, false
		}
		if a.Class() == answered {
			if waited = time.Since(start); waited < cfg.Recheck {
				waited = 0
			}
			return a, waited, true
		}
		if time.Since(start) >= cfg.Limit {
			return TLSAnswer{}, 0, false
		}
		cfg.waiting(start, cfg.Limit)
		timer := time.NewTimer(cfg.Recheck)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return TLSAnswer{}, 0, false
		}
	}
}
