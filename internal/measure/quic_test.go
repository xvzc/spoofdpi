package measure

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/proto"
)

func quicConfig() Config {
	cfg := testConfig()
	cfg.Timeout = 2 * time.Second
	return cfg
}

// answerQUIC answers a client Initial with a QUIC v1 packet of type
// typ to its source connection ID, after a datagram that does not answer
// it.
func answerQUIC(typ proto.QUICPacketType) func(req []byte) [][]byte {
	return func(req []byte) [][]byte {
		h, err := proto.ParseQUICLongHeader(req)
		if err != nil {
			return nil
		}
		reply := []byte{0xc0 | byte(typ)<<4, 0, 0, 0, 1, byte(len(h.SCID))}
		reply = append(reply, h.SCID...)
		reply = append(reply, 4, 1, 2, 3, 4, 0, 0x40, 0x20)
		reply = append(reply, make([]byte, 32)...)
		other := []byte{0xc0, 0, 0, 0, 1, 1, 0xee, 0, 0, 0x40, 0x20}
		return [][]byte{other, reply}
	}
}

// quicSNI returns the SNI of the ClientHello of the client Initial
// datagram. It runs on the fake server's goroutines, so it reports errors
// with t.Error.
func quicSNI(t *testing.T, datagram []byte) string {
	opened, err := proto.OpenQUICClientInitials(datagram)
	if err != nil || len(opened) == 0 {
		t.Errorf("no client Initial: %v", err)
		return ""
	}
	frames, err := proto.QUICInitialCryptoFrames(opened[0].Payload)
	if err != nil {
		t.Error(err)
		return ""
	}
	stream := proto.NewQUICCryptoStream(1 << 16)
	for _, f := range frames {
		if err := stream.Add(f); err != nil {
			t.Error(err)
			return ""
		}
	}
	hello := stream.Prefix()
	start, end, err := proto.ClientHelloSNIOffset(hello)
	if err != nil {
		t.Error(err)
		return ""
	}
	return string(hello[start:end])
}

// sniQUIC is a QUIC server that answers each client Initial as answer
// says for its server name and the number of Initials for it so far, from
// 1, and records the names in order.
type sniQUIC struct {
	mu     sync.Mutex
	sent   []string
	answer func(sni string, n int) bool
}

func (s *sniQUIC) start(t *testing.T) netip.AddrPort {
	return quicServer(t, func(req []byte) [][]byte {
		sni := quicSNI(t, req)
		s.mu.Lock()
		s.sent = append(s.sent, sni)
		n := 0
		for _, sent := range s.sent {
			if sent == sni {
				n++
			}
		}
		s.mu.Unlock()
		if !s.answer(sni, n) {
			return nil
		}
		return answerQUIC(proto.QUICInitial)(req)
	})
}

func (s *sniQUIC) names() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.sent)
}

func (s *sniQUIC) count(sni string) int {
	n := 0
	for _, sent := range s.names() {
		if sent == sni {
			n++
		}
	}
	return n
}

func TestJudgeQUIC(t *testing.T) {
	out := func(k QUICKind) QUICAnswer { return QUICAnswer{Kind: k} }
	emfile := QUICAnswer{Kind: QUICLocal, Reason: localErrorReason(syscall.EMFILE)}
	built := localQUICAnswer("build QUIC ClientHello: boom")
	type verdict struct {
		v      QUICVerdict
		reason string
	}
	judge := func(benign, site QUICAnswer) verdict {
		v, reason := judgeQUIC(benign, site)
		return verdict{v, reason}
	}
	unknown := func(reason string) verdict { return verdict{QUICUnknown, reason} }
	all := []QUICKind{
		QUICNoReply, QUICHostUnreachable, QUICPortUnreachable,
		QUICLocal, QUICVersionNegotiation, QUICReply,
	}
	for _, benign := range all {
		assert.Equal(t, verdict{QUICClear, ""},
			judge(out(benign), out(QUICReply)), "real reply, benign %d", benign)
		assert.Equal(t, unknown("no QUIC v1"),
			judge(out(benign), out(QUICVersionNegotiation)), "real VN")
		assert.Equal(t, unknown("local error: "+syscall.EMFILE.Error()),
			judge(out(benign), emfile), "real local error")
	}

	for _, site := range []QUICKind{QUICNoReply, QUICHostUnreachable, QUICPortUnreachable} {
		for _, tc := range []struct {
			benign QUICAnswer
			want   verdict
		}{
			{out(QUICReply), verdict{QUICCensored, ""}},
			{out(QUICVersionNegotiation), verdict{QUICCensored, ""}},
			{built, unknown("local error: build QUIC ClientHello: boom")},
			{out(QUICPortUnreachable), unknown("no QUIC")},
			{out(QUICNoReply), unknown("no reply")},
		} {
			assert.Equal(t, tc.want, judge(tc.benign, out(site)),
				"benign %d, real %d", tc.benign.Kind, site)
		}
	}

	assert.Equal(t, verdict{QUICUnreachable, ""},
		judge(out(QUICHostUnreachable), out(QUICHostUnreachable)))
	assert.Equal(
		t,
		unknown("no reply"),
		judge(out(QUICHostUnreachable), out(QUICNoReply)),
	)
	assert.Equal(
		t,
		unknown("no reply"),
		judge(out(QUICNoReply), out(QUICHostUnreachable)),
	)
}

func TestQUICTry(t *testing.T) {
	for _, tc := range []struct {
		name   string
		script []QUICKind
		want   QUICKind
		tries  int
	}{
		{"first reply", []QUICKind{QUICReply}, QUICReply, 1},
		{"reply on the third", []QUICKind{QUICNoReply, QUICNoReply, QUICReply}, QUICReply, 3},
		{
			"VN stops",
			[]QUICKind{QUICNoReply, QUICVersionNegotiation},
			QUICVersionNegotiation,
			2,
		},
		{"local error stops", []QUICKind{QUICNoReply, QUICLocal}, QUICLocal, 2},
		{"never answered", []QUICKind{QUICNoReply}, QUICNoReply, quicTries},
		{
			"ICMP tells more than silence",
			[]QUICKind{QUICHostUnreachable, QUICNoReply, QUICNoReply},
			QUICHostUnreachable,
			quicTries,
		},
		{
			"port unreachable tells more than unreachable",
			[]QUICKind{QUICHostUnreachable, QUICPortUnreachable, QUICNoReply},
			QUICPortUnreachable,
			quicTries,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tries := 0
			got := quicTry(context.Background(), func() QUICAnswer {
				k := tc.script[min(tries, len(tc.script)-1)]
				tries++
				return QUICAnswer{Kind: k}
			})
			assert.Equal(t, tc.want, got.Kind)
			assert.Equal(t, tc.tries, tries)
		})
	}

	t.Run("answered other", func(t *testing.T) {
		tries := 0
		got := quicTry(context.Background(), func() QUICAnswer {
			tries++
			if tries == 1 {
				return QUICAnswer{Kind: QUICNoReply, AnsweredOther: true}
			}
			return QUICAnswer{Kind: QUICReply}
		})
		assert.Equal(t, QUICAnswer{Kind: QUICReply, AnsweredOther: true}, got,
			"when any try had it")
		assert.Equal(t, 2, tries, "stops at the first answer")
	})
}

func TestQUICAttempt(t *testing.T) {
	for _, tc := range []struct {
		name   string
		server func(t *testing.T) netip.AddrPort
		want   QUICKind
	}{
		{
			name: "Initial",
			server: func(t *testing.T) netip.AddrPort {
				return quicServer(t, answerQUIC(proto.QUICInitial))
			},
			want: QUICReply,
		},
		{
			name: "Retry",
			server: func(t *testing.T) netip.AddrPort {
				return quicServer(t, answerQUIC(proto.QUICRetry))
			},
			want: QUICReply,
		},
		{
			name: "Version Negotiation",
			server: func(t *testing.T) netip.AddrPort {
				return quicServer(t, func(req []byte) [][]byte {
					h, err := proto.ParseQUICLongHeader(req)
					if err != nil {
						return nil
					}
					return [][]byte{
						versionNegotiation(h.SCID, []byte{9}, 0x6b3343cf),
						versionNegotiation(h.SCID, h.DCID, 0x6b3343cf),
					}
				})
			},
			want: QUICVersionNegotiation,
		},
		{
			name: "silence",
			server: func(t *testing.T) netip.AddrPort {
				return quicServer(t, func([]byte) [][]byte { return nil })
			},
			want: QUICNoReply,
		},
		{name: "closed port", server: closedUDPPort, want: QUICPortUnreachable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := quicConfig()
			if tc.want == QUICNoReply {
				// The timeout is the answer, so do not wait long for it.
				cfg.Timeout = 100 * time.Millisecond
			}
			got := quicAttempt(context.Background(), cfg, tc.server(t),
				QUICInitial{SNI: "a.test"})
			assert.Equal(t, QUICAnswer{Kind: tc.want}, got)
		})
	}
}

func TestQUICAnswerKind(t *testing.T) {
	dcid, scid := []byte{1, 2, 3, 4}, []byte{5, 6, 7, 8}
	k, ok := quicAnswerKind(versionNegotiation(scid, dcid, 0x6b3343cf), dcid, scid)
	assert.True(t, ok)
	assert.Equal(t, QUICVersionNegotiation, k)

	_, ok = quicAnswerKind(
		versionNegotiation(scid, dcid, 0x6b3343cf, proto.QUICVersion1), dcid, scid)
	assert.False(t, ok, "a Version Negotiation that lists version 1 is ignored")
	_, ok = quicAnswerKind(versionNegotiation(dcid, scid, 0x6b3343cf), dcid, scid)
	assert.False(t, ok, "IDs not echoed")
}

func TestQUICAttempt_IgnoresVersionNegotiationListingV1(t *testing.T) {
	addr := quicServer(t, func(req []byte) [][]byte {
		h, err := proto.ParseQUICLongHeader(req)
		if err != nil {
			return nil
		}
		return [][]byte{versionNegotiation(h.SCID, h.DCID, proto.QUICVersion1)}
	})
	cfg := quicConfig()
	cfg.Timeout = 100 * time.Millisecond
	got := quicAttempt(context.Background(), cfg, addr, QUICInitial{SNI: "a.test"})
	assert.Equal(t, QUICNoReply, got.Kind)
}

func TestQUICAttempt_SendsInitial(t *testing.T) {
	got := make(chan []byte, 1)
	addr := quicServer(t, func(req []byte) [][]byte {
		select {
		case got <- append([]byte(nil), req...):
		default:
		}
		return nil
	})
	cfg := quicConfig()
	cfg.Timeout = 100 * time.Millisecond
	quicAttempt(context.Background(), cfg, addr, QUICInitial{SNI: "a.test"})

	req := <-got
	assert.Len(t, req, proto.QUICMinInitialSize)
	h, err := proto.ParseQUICLongHeader(req)
	require.NoError(t, err)
	assert.Equal(t, proto.QUICInitial, h.Type)
	assert.Equal(t, proto.QUICVersion1, h.Version)
	assert.Equal(t, "a.test", quicSNI(t, req))
}

// recordQUIC returns a server that records the datagrams it gets, in
// order, and answers those reply picks with a QUIC v1 Initial.
func recordQUIC(
	t *testing.T,
	reply func(i int) bool,
) (netip.AddrPort, func() [][]byte) {
	t.Helper()
	var mu sync.Mutex
	var got [][]byte
	addr := quicServer(t, func(req []byte) [][]byte {
		mu.Lock()
		got = append(got, bytes.Clone(req))
		i := len(got) - 1
		mu.Unlock()
		if !reply(i) {
			return nil
		}
		return answerQUIC(proto.QUICInitial)(req)
	})
	return addr, func() [][]byte {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(got)
	}
}

// sendOther is a QUICInitial.Before that sends a client Initial for
// other.test first, of the size of the Initial.
func sendOther(t *testing.T) func(net.Conn, []byte) ([][]byte, string, error) {
	return func(conn net.Conn, initial []byte) ([][]byte, string, error) {
		other, _, _, err := proto.NewQUICClientInitial("other.test")
		require.NoError(t, err)
		if _, err := conn.Write(other); err != nil {
			return nil, "", err
		}
		return [][]byte{other}, "", nil
	}
}

func TestQUICAttempt_Before(t *testing.T) {
	addr, received := recordQUIC(t, func(i int) bool { return i == 1 })
	got := quicAttempt(context.Background(), quicConfig(), addr,
		QUICInitial{SNI: "a.test", Before: sendOther(t)})
	assert.Equal(t, QUICAnswer{Kind: QUICReply}, got)

	dgrams := received()
	require.Len(t, dgrams, 2)
	assert.Equal(t, "other.test", quicSNI(t, dgrams[0]), "the other first")
	assert.Equal(t, "a.test", quicSNI(t, dgrams[1]))

	for _, tc := range []struct {
		name   string
		others [][]byte
		reason string
		err    error
		want   QUICAnswer
	}{
		{
			name:   "local failure",
			reason: "cannot set TTL",
			want:   QUICAnswer{Kind: QUICLocal, Reason: "local error: cannot set TTL"},
		},
		{
			name:   "other that does not parse",
			others: [][]byte{{0x40}},
			want: QUICAnswer{
				Kind:   QUICLocal,
				Reason: "local error: parse other QUIC Initial: ",
			},
		},
		{
			name: "failed write",
			err:  &net.OpError{Op: "write", Err: os.NewSyscallError("write", syscall.ECONNREFUSED)},
			want: QUICAnswer{Kind: QUICPortUnreachable},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr, received := recordQUIC(t, func(int) bool { return true })
			got := quicAttempt(context.Background(), quicConfig(), addr, QUICInitial{
				SNI: "a.test",
				Before: func(net.Conn, []byte) ([][]byte, string, error) {
					return tc.others, tc.reason, tc.err
				},
			})
			assert.Equal(t, tc.want.Kind, got.Kind)
			assert.True(t, strings.HasPrefix(got.Reason, tc.want.Reason), got.Reason)
			assert.Empty(t, received(), "the Initial is not sent")
		})
	}
}

func TestQUICAttempt_AnsweredOther(t *testing.T) {
	for _, tc := range []struct {
		name  string
		q     QUICInitial
		reply func(i int) bool
		want  QUICKind
		// timeout is long where the attempt returns on the answers, and
		// shorter where it ends on the timeout.
		timeout time.Duration
	}{
		{
			name:    "both answered",
			q:       QUICInitial{IgnoreUnreachable: true, Linger: time.Second},
			reply:   func(int) bool { return true },
			want:    QUICReply,
			timeout: 5 * time.Second,
		},
		{
			name:    "only the other answered",
			q:       QUICInitial{IgnoreUnreachable: true, Linger: time.Second},
			reply:   func(i int) bool { return i == 0 },
			want:    QUICNoReply,
			timeout: time.Second,
		},
		{
			name:    "only the other answered, without a linger",
			reply:   func(i int) bool { return i == 0 },
			want:    QUICNoReply,
			timeout: time.Second,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr, _ := recordQUIC(t, tc.reply)
			cfg := quicConfig()
			cfg.Timeout = tc.timeout
			q := tc.q
			q.SNI, q.Before = "a.test", sendOther(t)
			got := quicAttempt(context.Background(), cfg, addr, q)
			assert.Equal(t, QUICAnswer{Kind: tc.want, AnsweredOther: true}, got)
		})
	}
}

func TestQUICAttempt_OtherAnsweredAfterInitial(t *testing.T) {
	var mu sync.Mutex
	var other []byte
	addr := quicServer(t, func(req []byte) [][]byte {
		mu.Lock()
		defer mu.Unlock()
		if other == nil {
			other = bytes.Clone(req)
			return nil
		}
		// The Initial is answered first, then the other.
		return append(
			answerQUIC(proto.QUICInitial)(req),
			answerQUIC(proto.QUICInitial)(other)...)
	})
	cfg := quicConfig()
	cfg.Timeout = 5 * time.Second
	got := quicAttempt(context.Background(), cfg, addr, QUICInitial{
		SNI:    "a.test",
		Before: sendOther(t),
		Linger: 2 * time.Second,
	})
	assert.Equal(t, QUICAnswer{Kind: QUICReply, AnsweredOther: true}, got,
		"the linger after the answer")
}

// scriptedConn is a UDP socket whose writes are recorded, and whose write
// errors and reads come from scripts, in order. A read past its script
// times out.
type scriptedConn struct {
	*net.UDPConn
	writeErrs []error
	reads     []func(writes [][]byte) ([]byte, error)
	writes    [][]byte
}

func (c *scriptedConn) Write(b []byte) (int, error) {
	if len(c.writeErrs) > 0 {
		err := c.writeErrs[0]
		c.writeErrs = c.writeErrs[1:]
		if err != nil {
			return 0, err
		}
	}
	c.writes = append(c.writes, bytes.Clone(b))
	return len(b), nil
}

func (c *scriptedConn) Read(b []byte) (int, error) {
	if len(c.reads) == 0 {
		return 0, os.ErrDeadlineExceeded
	}
	read := c.reads[0]
	c.reads = c.reads[1:]
	d, err := read(c.writes)
	return copy(b, d), err
}

// readErr is a read of a scriptedConn that fails with err.
func readErr(err error) func([][]byte) ([]byte, error) {
	return func([][]byte) ([]byte, error) { return nil, err }
}

// readAnswer is a read of a scriptedConn that answers the i-th write, or
// the last one when i is negative.
func readAnswer(i int) func([][]byte) ([]byte, error) {
	return func(writes [][]byte) ([]byte, error) {
		if i < 0 {
			i = len(writes) - 1
		}
		return answerQUIC(proto.QUICInitial)(writes[i])[1], nil
	}
}

func TestQUICAttempt_ScriptedSocket(t *testing.T) {
	// A Before that sends another Initial meant to die on the way, and one
	// that is meant to reach the server.
	dying := QUICInitial{IgnoreUnreachable: true, Linger: 200 * time.Millisecond}
	reaching := QUICInitial{}
	for _, tc := range []struct {
		name          string
		q             QUICInitial
		noOther       bool
		writeErrs     []error
		reads         []func([][]byte) ([]byte, error)
		want          QUICKind
		answeredOther bool
		writes        int
	}{
		{
			name: "unreachable after a dying other is skipped",
			q:    dying,
			reads: []func([][]byte) ([]byte, error){
				readErr(syscall.EHOSTUNREACH), readAnswer(1),
			},
			want:   QUICReply,
			writes: 2,
		},
		{
			name: "unreachable after another that reaches the server",
			q:    reaching,
			reads: []func([][]byte) ([]byte, error){
				readErr(syscall.EHOSTUNREACH), readAnswer(1),
			},
			want:   QUICHostUnreachable,
			writes: 2,
		},
		{
			name:    "unreachable without another",
			noOther: true,
			reads: []func([][]byte) ([]byte, error){
				readErr(syscall.EHOSTUNREACH), readAnswer(0),
			},
			want:   QUICHostUnreachable,
			writes: 1,
		},
		{
			name:          "other answered after the Initial",
			q:             dying,
			reads:         []func([][]byte) ([]byte, error){readAnswer(1), readAnswer(0)},
			want:          QUICReply,
			answeredOther: true,
			writes:        2,
		},
		{
			name:      "Initial written again after a dying other's ICMP",
			q:         dying,
			writeErrs: []error{nil, syscall.EHOSTUNREACH},
			reads:     []func([][]byte) ([]byte, error){readAnswer(-1)},
			want:      QUICReply,
			writes:    2,
		},
		{
			name:      "Initial not written again after another that reaches the server",
			q:         reaching,
			writeErrs: []error{nil, syscall.EHOSTUNREACH},
			want:      QUICHostUnreachable,
			writes:    1,
		},
		{
			name:      "written again once",
			q:         dying,
			writeErrs: []error{nil, syscall.EHOSTUNREACH, syscall.ENETUNREACH},
			want:      QUICHostUnreachable,
			writes:    1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn := &scriptedConn{writeErrs: tc.writeErrs, reads: tc.reads}
			cfg := quicConfig()
			cfg.Timeout = time.Second
			cfg.DialUDP = func(ctx context.Context, ttl int, addr netip.AddrPort) (net.Conn, error) {
				c, err := dialer("udp4")(ctx, ttl, addr)
				if err != nil {
					return nil, err
				}
				conn.UDPConn = c.(*net.UDPConn)
				return conn, nil
			}
			q := tc.q
			q.SNI = "a.test"
			if !tc.noOther {
				q.Before = sendOther(t)
			}
			got := quicAttempt(context.Background(), cfg,
				netip.MustParseAddrPort("127.0.0.1:9"), q)
			assert.Equal(t, tc.want, got.Kind)
			assert.Equal(t, tc.answeredOther, got.AnsweredOther)
			assert.Len(t, conn.writes, tc.writes)
		})
	}
}

func TestSendQUICInitial(t *testing.T) {
	s := &sniQUIC{answer: func(_ string, n int) bool { return n == 2 }}
	cfg := quicConfig()
	cfg.Timeout = time.Second
	got := SendQUICInitial(
		context.Background(),
		cfg,
		s.start(t),
		QUICInitial{SNI: "a.test"},
	)
	assert.Equal(t, QUICAnswer{Kind: QUICReply}, got)
	assert.Equal(t, []string{"a.test", "a.test"}, s.names(), "until it is answered")
}

// censoring answers the Initials for the benign name from the benign-th
// on, from 1, and never those for any other name.
func censoring(benign int) func(sni string, n int) bool {
	return func(sni string, n int) bool { return sni == BenignSNI && n >= benign }
}

func TestScanQUICCensorship(t *testing.T) {
	s := &sniQUIC{answer: censoring(1)}
	cfg := quicConfig()
	cfg.Timeout = time.Second
	steps := recordSteps(&cfg)
	c, ok := ScanQUICCensorship(context.Background(), cfg, s.start(t), "a.test", false)
	require.True(t, ok)
	assert.Equal(t, QUICCensorship{Verdict: QUICCensored}, c)
	assert.Equal(t, []string{BenignSNI, "a.test", "a.test", "a.test"}, s.names(),
		"the benign Initial first")
	assert.Equal(t, []string{"censorship"}, *steps)

	s = &sniQUIC{answer: func(string, int) bool { return true }}
	c, ok = ScanQUICCensorship(context.Background(), cfg, s.start(t), "a.test", false)
	require.True(t, ok)
	assert.Equal(t, QUICCensorship{Verdict: QUICClear}, c)
}

func TestScanQUICCensorship_Residual(t *testing.T) {
	cfg := quicConfig()
	cfg.Timeout = 500 * time.Millisecond
	cfg.Recheck, cfg.Limit = 50*time.Millisecond, 10*time.Second

	t.Run("cleared at once", func(t *testing.T) {
		s := &sniQUIC{answer: censoring(1)}
		c, ok := ScanQUICCensorship(context.Background(), cfg, s.start(t), "a.test", true)
		require.True(t, ok)
		assert.Equal(t, QUICCensorship{Verdict: QUICCensored}, c, "no wait")
		assert.Equal(t, 1, s.count(BenignSNI), "one benign Initial")
	})

	t.Run("cleared after waiting", func(t *testing.T) {
		s := &sniQUIC{answer: censoring(3)}
		cfg := cfg
		steps := recordSteps(&cfg)
		c, ok := ScanQUICCensorship(context.Background(), cfg, s.start(t), "a.test", true)
		require.True(t, ok)
		assert.Equal(t, QUICCensored, c.Verdict)
		assert.GreaterOrEqual(t, c.Waited, 2*cfg.Recheck)
		assert.Equal(t, 3, s.count(BenignSNI), "one benign Initial per round")
		assert.Equal(t,
			[]string{"censorship", "waiting", "waiting", "censorship"}, *steps,
			"back to the scan after the wait")
	})

	t.Run("not cleared", func(t *testing.T) {
		s := &sniQUIC{answer: censoring(1000)}
		cfg := cfg
		cfg.Timeout = 50 * time.Millisecond // silent, so do not wait long
		cfg.Limit = 200 * time.Millisecond
		c, ok := ScanQUICCensorship(context.Background(), cfg, s.start(t), "a.test", true)
		require.True(t, ok)
		assert.Equal(t, QUICCensorship{Residual: true}, c)
		assert.Zero(t, s.count("a.test"), "the Initial for the site is not sent")
	})

	t.Run("local error ends the wait", func(t *testing.T) {
		cfg := cfg
		dials := 0
		cfg.DialUDP = func(context.Context, int, netip.AddrPort) (net.Conn, error) {
			dials++
			return nil, &net.OpError{
				Op:  "dial",
				Err: os.NewSyscallError("socket", syscall.EMFILE),
			}
		}
		c, ok := ScanQUICCensorship(context.Background(), cfg, testServer, "a.test", true)
		require.True(t, ok)
		assert.Equal(t, QUICCensorship{
			Verdict: QUICUnknown,
			Reason:  localErrorReason(syscall.EMFILE),
		}, c)
		assert.Equal(t, 2, dials, "one benign Initial, and one for the site")
	})
}

func TestScanQUICCensorship_Interrupted(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cfg := quicConfig()
	cfg.DialUDP = func(context.Context, int, netip.AddrPort) (net.Conn, error) {
		cancel()
		return nil, context.Canceled
	}
	_, ok := ScanQUICCensorship(ctx, cfg, testServer, "a.test", false)
	assert.False(t, ok)
}

func TestWaitQUICResidual(t *testing.T) {
	s := &sniQUIC{answer: censoring(2)}
	cfg := quicConfig()
	cfg.Timeout = 500 * time.Millisecond
	cfg.Recheck, cfg.Limit = 10*time.Millisecond, 10*time.Second
	benign, waited, cleared := WaitQUICResidual(context.Background(), cfg, s.start(t))
	assert.True(t, cleared)
	assert.Equal(t, QUICAnswer{Kind: QUICReply}, benign)
	assert.Positive(t, waited)
	assert.Equal(t, []string{BenignSNI, BenignSNI}, s.names(), "one Initial per round")

	// A first answer that takes longer than the recheck is no wait either.
	slow := &sniQUIC{answer: func(string, int) bool {
		time.Sleep(3 * cfg.Recheck)
		return true
	}}
	benign, waited, cleared = WaitQUICResidual(context.Background(), cfg, slow.start(t))
	assert.True(t, cleared)
	assert.Equal(t, QUICAnswer{Kind: QUICReply}, benign)
	assert.Zero(t, waited)
	assert.Equal(t, []string{BenignSNI}, slow.names())
}

func TestScanQUICSupport(t *testing.T) {
	tcs := []struct {
		name   string
		answer func(n int, p []byte) [][]byte
		want   bool
		// wantInitials is the number of Initials sent.
		wantInitials int
	}{
		{
			name:         "server initial",
			answer:       func(_ int, p []byte) [][]byte { return answerQUIC(proto.QUICInitial)(p) },
			want:         true,
			wantInitials: 1,
		},
		{
			name: "answer to the second initial",
			answer: func(n int, p []byte) [][]byte {
				if n == 1 {
					return nil
				}
				return answerQUIC(proto.QUICInitial)(p)
			},
			want:         true,
			wantInitials: 2,
		},
		{
			name:         "no answer",
			answer:       func(int, []byte) [][]byte { return nil },
			wantInitials: 2,
		},
		{
			name: "version negotiation",
			answer: func(_ int, p []byte) [][]byte {
				h, err := proto.ParseQUICLongHeader(p)
				if err != nil {
					return nil
				}
				return [][]byte{versionNegotiation(h.SCID, h.DCID, 0x6b3343cf)}
			},
			wantInitials: 2,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var snis []string
			addr := quicServer(t, func(p []byte) [][]byte {
				mu.Lock()
				snis = append(snis, quicSNI(t, p))
				n := len(snis)
				mu.Unlock()
				return tc.answer(n, p)
			})
			// Long where the answer must arrive in time, short where the
			// timeout is the answer.
			timeout := 2 * time.Second
			if !tc.want {
				timeout = 400 * time.Millisecond
			}

			start := time.Now()
			assert.Equal(t, tc.want, ScanQUICSupport(context.Background(), addr, timeout))
			assert.Less(
				t,
				time.Since(start),
				timeout+time.Second,
				"the timeout bounds the check",
			)

			assert.Eventually(t, func() bool {
				mu.Lock()
				defer mu.Unlock()
				return len(snis) == tc.wantInitials
			}, time.Second, 10*time.Millisecond)
			mu.Lock()
			defer mu.Unlock()
			for _, sni := range snis {
				assert.Equal(t, BenignSNI, sni, "a benign name")
			}
		})
	}

	t.Run("nothing listens", func(t *testing.T) {
		start := time.Now()
		assert.False(
			t,
			ScanQUICSupport(context.Background(), closedUDPPort(t), time.Second),
		)
		assert.Less(t, time.Since(start), 500*time.Millisecond,
			"the port unreachable ends each try before its timeout")
	})

	t.Run("cancelled", func(t *testing.T) {
		addr := quicServer(t, func([]byte) [][]byte { return nil })
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		start := time.Now()
		assert.False(t, ScanQUICSupport(ctx, addr, 5*time.Second))
		assert.Less(t, time.Since(start), time.Second)
	})
}
