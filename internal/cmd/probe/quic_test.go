package probe

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/proto"
)

func TestNewQUICRequest(t *testing.T) {
	req, dcid, scid := newQUICRequest()
	require.Len(t, req, 1200)
	assert.Equal(t, byte(0xC0), req[0])
	version := binary.BigEndian.Uint32(req[1:5])
	assert.Equal(
		t,
		uint32(0x0A0A0A0A),
		version&0x0F0F0F0F,
		"reserved version %#x",
		version,
	)
	assert.Equal(t, byte(8), req[5])
	assert.Equal(t, dcid, req[6:14])
	assert.Equal(t, byte(8), req[14])
	assert.Equal(t, scid, req[15:23])
	assert.Equal(t, make([]byte, 1200-23), req[23:], "zero padding")

	req2, dcid2, scid2 := newQUICRequest()
	assert.NotEqual(t, dcid, dcid2)
	assert.NotEqual(t, scid, scid2)
	assert.NotEqual(t, req, req2)
}

func TestIsVersionNegotiation(t *testing.T) {
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	scid := []byte{9, 10, 11, 12, 13, 14, 15, 16}
	other := []byte{0, 0, 0, 0, 0, 0, 0, 1}

	valid := versionNegotiation(scid, dcid, 1, 0x6b3343cf)
	assert.True(t, isVersionNegotiation(valid, dcid, scid))

	nonZero := bytes.Clone(valid)
	nonZero[4] = 1
	for name, b := range map[string][]byte{
		"wrong destination":  versionNegotiation(other, dcid, 1),
		"wrong source":       versionNegotiation(scid, other, 1),
		"CIDs not swapped":   versionNegotiation(dcid, scid, 1),
		"no versions":        versionNegotiation(scid, dcid),
		"partial version":    append(versionNegotiation(scid, dcid, 1), 0, 0),
		"non-zero version":   nonZero,
		"short header":       {0x80, 0, 0, 0},
		"short packet":       valid[:10],
		"truncated CID":      valid[:6+4],
		"short header bit 0": append([]byte{0x40}, valid[1:]...),
		"empty":              nil,
	} {
		assert.False(t, isVersionNegotiation(b, dcid, scid), name)
	}
}

func TestNewQUICInitial(t *testing.T) {
	pkt, dcid, scid, err := newQUICInitial("www.example.org")
	require.NoError(t, err)
	assert.Len(t, pkt, proto.QUICMinInitialSize)
	h, err := proto.ParseQUICLongHeader(pkt)
	require.NoError(t, err)
	assert.Equal(t, proto.QUICInitial, h.Type)
	assert.Equal(t, proto.QUICVersion1, h.Version)
	assert.Equal(t, dcid, h.DCID)
	assert.Equal(t, scid, h.SCID)
	assert.Len(t, dcid, quicInitialCIDLen)
	assert.Len(t, scid, quicInitialCIDLen)

	_, dcid2, scid2, err := newQUICInitial("www.example.org")
	require.NoError(t, err)
	assert.False(t, bytes.Equal(dcid, dcid2), "fresh DCIDs")
	assert.False(t, bytes.Equal(scid, scid2), "fresh SCIDs")
}

func TestNewQUICInitial_LongName(t *testing.T) {
	// A host name of 253 bytes still fits one Initial.
	label := bytes.Repeat([]byte("a"), 63)
	host := string(bytes.Join([][]byte{label, label, label, label[:61]}, []byte(".")))
	require.Len(t, host, 253)
	pkt, _, _, err := newQUICInitial(host)
	require.NoError(t, err)
	assert.Len(t, pkt, proto.QUICMinInitialSize)
}

func TestNewQUICFakeInitial(t *testing.T) {
	real, realDCID, _, err := newQUICInitial("www.example.org")
	require.NoError(t, err)
	pkt, dcid, scid, err := newQUICFakeInitial(len(real))
	require.NoError(t, err)
	assert.Len(t, pkt, len(real))

	h, ok := proto.IsQUICClientInitial(pkt)
	require.True(t, ok, "a client Initial")
	assert.Equal(t, proto.QUICVersion1, h.Version)
	assert.Equal(t, dcid, h.DCID)
	assert.Equal(t, scid, h.SCID)
	assert.Len(t, dcid, quicInitialCIDLen)
	assert.Len(t, scid, quicInitialCIDLen)
	assert.False(t, bytes.Equal(dcid, realDCID), "a connection ID of its own")

	opened, err := proto.OpenQUICClientInitials(pkt)
	require.NoError(t, err)
	require.Len(t, opened, 1)
	assert.True(t, bytes.Contains(opened[0].Payload, []byte(quicFakeSNI)))
}

func quicOut(o quicOutcome) quicAttemptResult { return quicAttemptResult{outcome: o} }

func TestJudgeQUIC(t *testing.T) {
	emfile := quicAttemptResult{outcome: quicLocalError, localErr: syscall.EMFILE}
	built := quicAttemptResult{
		outcome: quicLocalError,
		detail:  "build QUIC ClientHello: boom",
	}
	unknown := func(reason string) QUICResult {
		return QUICResult{Status: QUICUnknown, Reason: reason}
	}
	all := []quicOutcome{
		quicNoReply, quicUnreachable, quicPortUnreachable,
		quicLocalError, quicVersionNegotiation, quicReply,
	}
	for _, benign := range all {
		assert.Equal(t, QUICResult{Status: QUICClear},
			judgeQUIC(quicOut(benign), quicOut(quicReply)), "real reply, benign %d", benign)
		assert.Equal(t, unknown("no QUIC v1"),
			judgeQUIC(quicOut(benign), quicOut(quicVersionNegotiation)), "real VN")
		assert.Equal(t, unknown("local error: "+syscall.EMFILE.Error()),
			judgeQUIC(quicOut(benign), emfile), "real local error")
	}

	for _, site := range []quicOutcome{quicNoReply, quicUnreachable, quicPortUnreachable} {
		for _, tc := range []struct {
			benign quicAttemptResult
			want   QUICResult
		}{
			{quicOut(quicReply), QUICResult{Status: QUICCensored}},
			{quicOut(quicVersionNegotiation), QUICResult{Status: QUICCensored}},
			{built, unknown("local error: build QUIC ClientHello: boom")},
			{quicOut(quicPortUnreachable), unknown("no QUIC")},
			{quicOut(quicNoReply), unknown("no reply")},
		} {
			assert.Equal(t, tc.want, judgeQUIC(tc.benign, quicOut(site)),
				"benign %d, real %d", tc.benign.outcome, site)
		}
	}

	assert.Equal(t, QUICResult{Status: QUICUnreachable},
		judgeQUIC(quicOut(quicUnreachable), quicOut(quicUnreachable)))
	assert.Equal(t, unknown("no reply"),
		judgeQUIC(quicOut(quicUnreachable), quicOut(quicNoReply)))
	assert.Equal(t, unknown("no reply"),
		judgeQUIC(quicOut(quicNoReply), quicOut(quicUnreachable)))
}

// scriptedQUIC answers the Initials of the QUIC checks from scripts of
// outcomes per quicSend key, the last one repeating, and records the keys.
type scriptedQUIC struct {
	mu      sync.Mutex
	scripts map[string][]quicOutcome
	// answersFake is set when the server answers the fake Initials.
	answersFake bool
	sent        []string
	servers     []netip.AddrPort
}

func (s *scriptedQUIC) attempts(server netip.AddrPort) quicAttemptFunc {
	s.mu.Lock()
	s.servers = append(s.servers, server)
	s.mu.Unlock()
	return func(_ context.Context, q quicSend) quicAttemptResult {
		s.mu.Lock()
		defer s.mu.Unlock()
		key := q.key()
		s.sent = append(s.sent, key)
		script := s.scripts[key]
		o := script[0]
		if len(script) > 1 {
			s.scripts[key] = script[1:]
		}
		r := quicOut(o)
		r.answeredFake = q.fakeTTL > 0 && s.answersFake
		return r
	}
}

// key is the key of the script of q: its server name, after "fake <TTL> "
// when it sends a fake Initial.
func (q quicSend) key() string {
	if q.fakeTTL == 0 {
		return q.sni
	}
	return fmt.Sprintf("fake %d %s", q.fakeTTL, q.sni)
}

func (s *scriptedQUIC) count(sni string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, sent := range s.sent {
		if sent == sni {
			n++
		}
	}
	return n
}

func TestQUICTry(t *testing.T) {
	for _, tc := range []struct {
		name   string
		script []quicOutcome
		want   quicOutcome
		tries  int
	}{
		{"first reply", []quicOutcome{quicReply}, quicReply, 1},
		{"reply on the third", []quicOutcome{quicNoReply, quicNoReply, quicReply}, quicReply, 3},
		{"VN stops", []quicOutcome{quicNoReply, quicVersionNegotiation}, quicVersionNegotiation, 2},
		{"local error stops", []quicOutcome{quicNoReply, quicLocalError}, quicLocalError, 2},
		{"never answered", []quicOutcome{quicNoReply}, quicNoReply, quicTries},
		{
			"ICMP tells more than silence",
			[]quicOutcome{quicUnreachable, quicNoReply, quicNoReply},
			quicUnreachable,
			quicTries,
		},
		{
			"port unreachable tells more than unreachable",
			[]quicOutcome{quicUnreachable, quicPortUnreachable, quicNoReply},
			quicPortUnreachable,
			quicTries,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &scriptedQUIC{scripts: map[string][]quicOutcome{"a.test": tc.script}}
			got := quicTry(
				context.Background(), s.attempts(netip.AddrPort{}), quicSend{sni: "a.test"})
			assert.Equal(t, tc.want, got.outcome)
			assert.Equal(t, tc.tries, s.count("a.test"))
		})
	}
}

func quicProber(s *scriptedQUIC) *Prober {
	p := testProber(nil, nil)
	p.quicAttempts = s.attempts
	p.residual = residualWait{
		recheck: 20 * time.Millisecond,
		limit:   100 * time.Millisecond,
	}
	return p
}

// fakeBenign is the key of the server check's Initials of a censored site.
var fakeBenign = fmt.Sprintf("fake %d %s", restoredTTL, benignSNI)

func TestMeasureQUIC(t *testing.T) {
	addr := netip.MustParseAddr("203.0.113.1")
	s := &scriptedQUIC{scripts: map[string][]quicOutcome{
		benignSNI:  {quicReply},
		"a.test":   {quicNoReply},
		fakeBenign: {quicReply},
	}}
	got := quicProber(s).measureQUIC(
		context.Background(), target(t, "a.test"), addr, UDPResult{}, "", targetProgress{})
	assert.Equal(t, QUICResult{
		Status: QUICCensored,
		DPI: QUICDPIResult{
			Fake: FakeVariantResult{State: StepDone, Reason: "hop count unknown"},
		},
		Server: QUICServerResult{State: StepDone, OK: true},
	}, got)
	assert.Equal(t,
		[]string{benignSNI, "a.test", "a.test", "a.test", benignSNI, fakeBenign},
		s.sent, "benign first; the server check after its residual check")
	assert.Equal(t, []netip.AddrPort{netip.AddrPortFrom(addr, 443)}, s.servers)
}

func TestMeasureQUIC_Residual(t *testing.T) {
	addr := netip.MustParseAddr("203.0.113.1")
	fakeSite := fmt.Sprintf("fake %d a.test", restoredTTL)
	t.Run("cleared at once", func(t *testing.T) {
		s := &scriptedQUIC{scripts: map[string][]quicOutcome{
			benignSNI: {quicReply},
			"a.test":  {quicReply},
			fakeSite:  {quicReply},
		}}
		got := quicProber(s).measureQUIC(
			context.Background(),
			target(t, "a.test"), addr, UDPResult{}, "b.test", targetProgress{})
		assert.Equal(t, QUICResult{
			Status: QUICClear,
			Server: QUICServerResult{State: StepDone, OK: true},
		}, got, "no note")
	})

	t.Run("cleared after waiting", func(t *testing.T) {
		s := &scriptedQUIC{scripts: map[string][]quicOutcome{
			benignSNI: {quicNoReply, quicNoReply, quicReply},
			"a.test":  {quicReply},
			fakeSite:  {quicReply},
		}}
		var mu sync.Mutex
		var phases []string
		progress := targetProgress{report: func(e progressEvent) {
			mu.Lock()
			defer mu.Unlock()
			phases = append(phases, e.phase)
		}}
		got := quicProber(s).measureQUIC(
			context.Background(), target(t, "a.test"), addr, UDPResult{}, "b.test", progress)
		assert.Equal(t, QUICClear, got.Status)
		require.Len(t, got.Notes, 1)
		assert.Regexp(t, `^waited \d+s for residual block from b.test$`, got.Notes[0])
		assert.Equal(t, 4, s.count(benignSNI),
			"one benign Initial per round, and one before the server check")
		last := slices.Index(phases, "quic server") - 1
		require.Positive(t, last)
		assert.Equal(t, "waiting for residual block", phases[last-1])
		assert.Equal(t, "quic", phases[last], "back to the check after the wait")
	})

	t.Run("not cleared", func(t *testing.T) {
		s := &scriptedQUIC{scripts: map[string][]quicOutcome{
			benignSNI: {quicNoReply},
			"a.test":  {quicReply},
		}}
		got := quicProber(s).measureQUIC(
			context.Background(),
			target(t, "a.test"), addr, UDPResult{}, "b.test", targetProgress{})
		assert.Equal(t, QUICResult{
			Status: QUICSkipped,
			Notes:  []string{"residual block from b.test (not cleared after 0s)"},
		}, got)
		assert.Zero(t, s.count("a.test"), "the real Initial is not sent")
	})

	t.Run("local error ends the wait", func(t *testing.T) {
		s := &scriptedQUIC{scripts: map[string][]quicOutcome{
			benignSNI: {quicLocalError},
			"a.test":  {quicNoReply},
		}}
		got := quicProber(s).measureQUIC(
			context.Background(),
			target(t, "a.test"), addr, UDPResult{}, "b.test", targetProgress{})
		assert.Equal(t, QUICUnknown, got.Status)
		assert.Equal(t, 1, s.count(benignSNI))
	})
}

func TestMeasureQUIC_Interrupted(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	p := testProber(nil, nil)
	p.quicAttempts = func(netip.AddrPort) quicAttemptFunc {
		return func(context.Context, quicSend) quicAttemptResult {
			cancel()
			return quicOut(quicNoReply)
		}
	}
	got := p.measureQUIC(ctx, target(t, "a.test"),
		netip.MustParseAddr("203.0.113.1"), UDPResult{}, "", targetProgress{})
	assert.Equal(t, QUICResult{}, got)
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

func TestQUICAttempt(t *testing.T) {
	p := testProber(nil, dialer("udp4"))
	p.cfg.Timeout = 300 * time.Millisecond

	for _, tc := range []struct {
		name   string
		server func(t *testing.T) netip.AddrPort
		want   quicOutcome
	}{
		{
			name:   "Initial",
			server: func(t *testing.T) netip.AddrPort { return quicServer(t, answerQUIC(proto.QUICInitial)) },
			want:   quicReply,
		},
		{
			name:   "Retry",
			server: func(t *testing.T) netip.AddrPort { return quicServer(t, answerQUIC(proto.QUICRetry)) },
			want:   quicReply,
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
			want: quicVersionNegotiation,
		},
		{
			name: "silence",
			server: func(t *testing.T) netip.AddrPort {
				return quicServer(t, func([]byte) [][]byte { return nil })
			},
			want: quicNoReply,
		},
		{name: "closed port", server: closedUDPPort, want: quicPortUnreachable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := p.quicAttempt(tc.server(t))(context.Background(), quicSend{sni: "a.test"})
			assert.Equal(t, tc.want, got.outcome)
		})
	}
}

func TestQUICAnswer(t *testing.T) {
	dcid, scid := []byte{1, 2, 3, 4}, []byte{5, 6, 7, 8}
	o, ok := quicAnswer(versionNegotiation(scid, dcid, 0x6b3343cf), dcid, scid)
	assert.True(t, ok)
	assert.Equal(t, quicVersionNegotiation, o)

	_, ok = quicAnswer(
		versionNegotiation(scid, dcid, 0x6b3343cf, proto.QUICVersion1), dcid, scid)
	assert.False(t, ok, "a Version Negotiation that lists version 1 is ignored")
	_, ok = quicAnswer(versionNegotiation(dcid, scid, 0x6b3343cf), dcid, scid)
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
	p := testProber(nil, dialer("udp4"))
	p.cfg.Timeout = 100 * time.Millisecond
	got := p.quicAttempt(addr)(context.Background(), quicSend{sni: "a.test"})
	assert.Equal(t, quicNoReply, got.outcome)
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
	p := testProber(nil, dialer("udp4"))
	p.cfg.Timeout = 100 * time.Millisecond
	p.quicAttempt(addr)(context.Background(), quicSend{sni: "a.test"})

	req := <-got
	assert.Len(t, req, proto.QUICMinInitialSize)
	h, err := proto.ParseQUICLongHeader(req)
	require.NoError(t, err)
	assert.Equal(t, proto.QUICInitial, h.Type)
	assert.Equal(t, proto.QUICVersion1, h.Version)
}

func TestQUICTry_AnsweredFake(t *testing.T) {
	s := &scriptedQUIC{
		scripts:     map[string][]quicOutcome{"fake 5 a.test": {quicNoReply, quicReply}},
		answersFake: true,
	}
	got := quicTry(context.Background(), s.attempts(netip.AddrPort{}),
		quicSend{sni: "a.test", fakeTTL: 5})
	assert.Equal(t, quicReply, got.outcome)
	assert.True(t, got.answeredFake)
	assert.Equal(t, 2, s.count("fake 5 a.test"), "stops at the first answer")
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

func TestQUICAttempt_SendsFakeFirst(t *testing.T) {
	addr, received := recordQUIC(t, func(i int) bool { return i == 1 })
	p := testProber(nil, dialer("udp4"))
	p.cfg.Timeout = 300 * time.Millisecond
	// Loopback is 0 hops away, so the fake with TTL 1 arrives too.
	got := p.quicAttempt(addr)(context.Background(), quicSend{sni: "a.test", fakeTTL: 1})
	assert.Equal(t, quicReply, got.outcome)
	assert.False(t, got.answeredFake)

	dgrams := received()
	require.Len(t, dgrams, 2)
	fake, real := dgrams[0], dgrams[1]
	assert.Len(t, fake, len(real), "the fake has the size of the real Initial")
	fh, ok := proto.IsQUICClientInitial(fake)
	require.True(t, ok)
	rh, ok := proto.IsQUICClientInitial(real)
	require.True(t, ok)
	assert.NotEqual(t, rh.DCID, fh.DCID)
	assert.Len(t, fh.DCID, len(rh.DCID))
	assert.Len(t, fh.SCID, len(rh.SCID))
	open := func(b []byte) []byte {
		opened, err := proto.OpenQUICClientInitials(b)
		require.NoError(t, err)
		require.Len(t, opened, 1)
		return opened[0].Payload
	}
	assert.True(t, bytes.Contains(open(fake), []byte(quicFakeSNI)))
	assert.True(t, bytes.Contains(open(real), []byte("a.test")))
}

func TestQUICAttempt_AnsweredFake(t *testing.T) {
	for _, tc := range []struct {
		name    string
		fakeTTL int
		reply   func(i int) bool
		want    quicOutcome
	}{
		{"both answered", 1, func(int) bool { return true }, quicReply},
		{"only the fake answered", 1, func(i int) bool { return i == 0 }, quicNoReply},
		{"fake that should reach the server", restoredTTL, func(i int) bool { return i == 0 }, quicNoReply},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr, _ := recordQUIC(t, tc.reply)
			p := testProber(nil, dialer("udp4"))
			p.cfg.Timeout = 200 * time.Millisecond
			got := p.quicAttempt(addr)(context.Background(),
				quicSend{sni: "a.test", fakeTTL: tc.fakeTTL})
			assert.Equal(t, tc.want, got.outcome)
			assert.True(t, got.answeredFake)
		})
	}
}

func TestQUICAttempt_FakeAnsweredAfterReal(t *testing.T) {
	var mu sync.Mutex
	var fake []byte
	addr := quicServer(t, func(req []byte) [][]byte {
		mu.Lock()
		defer mu.Unlock()
		if fake == nil {
			fake = bytes.Clone(req)
			return nil
		}
		// The real Initial is answered first, then the fake.
		return append(
			answerQUIC(proto.QUICInitial)(req),
			answerQUIC(proto.QUICInitial)(fake)...)
	})
	p := testProber(nil, dialer("udp4"))
	p.cfg.Timeout = time.Second
	got := p.quicAttempt(addr)(context.Background(), quicSend{sni: "a.test", fakeTTL: 1})
	assert.Equal(t, quicReply, got.outcome)
	assert.True(t, got.answeredFake, "the grace after the real answer")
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
	for _, tc := range []struct {
		name         string
		fakeTTL      int
		writeErrs    []error
		reads        []func([][]byte) ([]byte, error)
		want         quicOutcome
		answeredFake bool
		writes       int
	}{
		{
			name:    "unreachable after a dying fake is skipped",
			fakeTTL: 3,
			reads:   []func([][]byte) ([]byte, error){readErr(syscall.EHOSTUNREACH), readAnswer(1)},
			want:    quicReply,
			writes:  2,
		},
		{
			name:    "unreachable after a fake that reaches the server",
			fakeTTL: restoredTTL,
			reads:   []func([][]byte) ([]byte, error){readErr(syscall.EHOSTUNREACH), readAnswer(1)},
			want:    quicUnreachable,
			writes:  2,
		},
		{
			name:   "unreachable without a fake",
			reads:  []func([][]byte) ([]byte, error){readErr(syscall.EHOSTUNREACH), readAnswer(0)},
			want:   quicUnreachable,
			writes: 1,
		},
		{
			name:         "fake answered after the real Initial",
			fakeTTL:      3,
			reads:        []func([][]byte) ([]byte, error){readAnswer(1), readAnswer(0)},
			want:         quicReply,
			answeredFake: true,
			writes:       2,
		},
		{
			name:      "real Initial written again after a dying fake's ICMP",
			fakeTTL:   3,
			writeErrs: []error{nil, syscall.EHOSTUNREACH},
			reads:     []func([][]byte) ([]byte, error){readAnswer(-1)},
			want:      quicReply,
			writes:    2,
		},
		{
			name:      "real Initial not written again after a fake that reaches the server",
			fakeTTL:   restoredTTL,
			writeErrs: []error{nil, syscall.EHOSTUNREACH},
			want:      quicUnreachable,
			writes:    1,
		},
		{
			name:      "written again once",
			fakeTTL:   3,
			writeErrs: []error{nil, syscall.EHOSTUNREACH, syscall.ENETUNREACH},
			want:      quicUnreachable,
			writes:    1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn := &scriptedConn{writeErrs: tc.writeErrs, reads: tc.reads}
			p := testProber(
				nil,
				func(ctx context.Context, ttl int, addr netip.AddrPort) (net.Conn, error) {
					c, err := dialer("udp4")(ctx, ttl, addr)
					if err != nil {
						return nil, err
					}
					conn.UDPConn = c.(*net.UDPConn)
					return conn, nil
				},
			)
			p.cfg.Timeout = time.Second
			got := p.quicAttempt(netip.MustParseAddrPort("127.0.0.1:9"))(
				context.Background(), quicSend{sni: "a.test", fakeTTL: tc.fakeTTL})
			assert.Equal(t, tc.want, got.outcome)
			assert.Equal(t, tc.answeredFake, got.answeredFake)
			assert.Len(t, conn.writes, tc.writes)
		})
	}
}

// measuredUDP is a measured UDP hop count of hops.
func measuredUDP(hops int) UDPResult {
	return UDPResult{Status: UDPMeasured, Hops: hops}
}

// censoredQUIC returns the scripts of a site a.test whose Initial is
// blocked, with the given scripts added.
func censoredQUIC(extra map[string][]quicOutcome) map[string][]quicOutcome {
	scripts := map[string][]quicOutcome{
		benignSNI:  {quicReply},
		"a.test":   {quicNoReply},
		fakeBenign: {quicReply},
	}
	for k, v := range extra {
		scripts[k] = v
	}
	return scripts
}

func TestQUICFakeTTL(t *testing.T) {
	for _, tc := range []struct {
		name       string
		udp        UDPResult
		wantTTL    int
		wantReason string
	}{
		{"hop count minus 1", measuredUDP(10), 9, ""},
		{"at least 1", measuredUDP(1), 1, ""},
		{"local link", measuredUDP(0), 0, "server on local link"},
		{"above max", UDPResult{Status: UDPAboveMax, Hops: 31}, 0, "hop count unknown"},
		{"no reply", UDPResult{Status: UDPNoReply}, 0, "hop count unknown"},
		{"not measured", UDPResult{}, 0, "hop count unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ttl, reason := quicFakeTTL(tc.udp)
			assert.Equal(t, tc.wantTTL, ttl)
			assert.Equal(t, tc.wantReason, reason)
		})
	}
}

func TestMeasureQUIC_Fake(t *testing.T) {
	addr := netip.MustParseAddr("203.0.113.1")
	for _, tc := range []struct {
		name        string
		udp         UDPResult
		fake        []quicOutcome
		answersFake bool
		want        FakeVariantResult
		// sent is the number of fake Initials sent, with TTL ttl.
		ttl, sent int
	}{
		{
			name: "passes",
			udp:  measuredUDP(10),
			fake: []quicOutcome{quicReply},
			want: FakeVariantResult{State: StepDone, Pass: true},
			ttl:  9, sent: 1,
		},
		{
			name: "passes on the second try",
			udp:  measuredUDP(10),
			fake: []quicOutcome{quicNoReply, quicReply},
			want: FakeVariantResult{State: StepDone, Pass: true},
			ttl:  9, sent: 2,
		},
		{
			name: "blocked",
			udp:  measuredUDP(10),
			fake: []quicOutcome{quicNoReply},
			want: FakeVariantResult{State: StepDone},
			ttl:  9, sent: quicTries,
		},
		{
			name: "blocked with ICMP",
			udp:  measuredUDP(10),
			fake: []quicOutcome{quicUnreachable},
			want: FakeVariantResult{State: StepDone},
			ttl:  9, sent: quicTries,
		},
		{
			name:        "fake reached server",
			udp:         measuredUDP(10),
			fake:        []quicOutcome{quicReply},
			answersFake: true,
			want:        FakeVariantResult{State: StepDone, Reason: "fake reached server"},
			ttl:         9, sent: 1,
		},
		{
			name: "TTL at least 1",
			udp:  measuredUDP(1),
			fake: []quicOutcome{quicReply},
			want: FakeVariantResult{State: StepDone, Pass: true},
			ttl:  1, sent: 1,
		},
		{
			name: "hop count unknown",
			udp:  UDPResult{Status: UDPNoReply, Reason: "no reply"},
			want: FakeVariantResult{State: StepDone, Reason: "hop count unknown"},
		},
		{
			name: "server on local link",
			udp:  measuredUDP(0),
			want: FakeVariantResult{State: StepDone, Reason: "server on local link"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key := fmt.Sprintf("fake %d a.test", tc.ttl)
			s := &scriptedQUIC{
				scripts:     censoredQUIC(map[string][]quicOutcome{key: tc.fake}),
				answersFake: tc.answersFake,
			}
			got := quicProber(s).measureQUIC(context.Background(),
				target(t, "a.test"), addr, tc.udp, "", targetProgress{})
			assert.Equal(t, QUICCensored, got.Status)
			assert.Equal(t, tc.want, got.DPI.Fake)
			assert.Empty(t, got.Notes)
			if tc.sent > 0 {
				assert.Equal(t, tc.sent, s.count(key))
			}
			// The QUIC check, and one residual check before each of the
			// fake and server checks, or before the server check alone.
			wantBenign := 2
			if tc.sent > 0 {
				wantBenign = 3
			}
			assert.Equal(t, wantBenign, s.count(benignSNI))
		})
	}
}

func TestMeasureQUIC_FakeAndServerOnlyAfterVerdict(t *testing.T) {
	addr := netip.MustParseAddr("203.0.113.1")
	fakeSite := fmt.Sprintf("fake %d a.test", restoredTTL)
	for _, tc := range []struct {
		name       string
		scripts    map[string][]quicOutcome
		wantStatus QUICStatus
		wantServer bool
	}{
		{
			name: "clear",
			scripts: map[string][]quicOutcome{
				benignSNI: {quicReply}, "a.test": {quicReply}, fakeSite: {quicReply},
			},
			wantStatus: QUICClear,
			wantServer: true,
		},
		{
			name:       "unknown",
			scripts:    map[string][]quicOutcome{benignSNI: {quicNoReply}, "a.test": {quicNoReply}},
			wantStatus: QUICUnknown,
		},
		{
			name: "unreachable",
			scripts: map[string][]quicOutcome{
				benignSNI: {quicUnreachable}, "a.test": {quicUnreachable},
			},
			wantStatus: QUICUnreachable,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &scriptedQUIC{scripts: tc.scripts}
			got := quicProber(s).measureQUIC(context.Background(),
				target(t, "a.test"), addr, measuredUDP(10), "", targetProgress{})
			assert.Equal(t, tc.wantStatus, got.Status)
			assert.Equal(t, QUICDPIResult{}, got.DPI, "no fake check")
			assert.Zero(t, s.count("fake 9 a.test"))
			if tc.wantServer {
				assert.Equal(t, QUICServerResult{State: StepDone, OK: true}, got.Server)
			} else {
				assert.Equal(t, QUICServerResult{}, got.Server)
				assert.Zero(t, s.count(fakeSite)+s.count(fakeBenign))
			}
		})
	}
}

func TestMeasureQUIC_Server(t *testing.T) {
	addr := netip.MustParseAddr("203.0.113.1")
	fakeSite := fmt.Sprintf("fake %d a.test", restoredTTL)
	clear := func(fake ...quicOutcome) map[string][]quicOutcome {
		return map[string][]quicOutcome{
			benignSNI: {quicReply}, "a.test": {quicReply}, fakeSite: fake,
		}
	}
	for _, tc := range []struct {
		name    string
		scripts map[string][]quicOutcome
		want    QUICServerResult
		// key is the key of the server check's Initials, and sent how
		// many there are.
		key  string
		sent int
	}{
		{
			name:    "clear site: its own Initial",
			scripts: clear(quicReply),
			want:    QUICServerResult{State: StepDone, OK: true},
			key:     fakeSite, sent: 1,
		},
		{
			name:    "breaks",
			scripts: clear(quicNoReply),
			want:    QUICServerResult{State: StepDone, Break: "no reply"},
			key:     fakeSite, sent: quicTries,
		},
		{
			name:    "breaks with ICMP",
			scripts: clear(quicUnreachable, quicPortUnreachable),
			want:    QUICServerResult{State: StepDone, Break: "port unreachable"},
			key:     fakeSite, sent: quicTries,
		},
		{
			name:    "Version Negotiation",
			scripts: clear(quicVersionNegotiation),
			want:    QUICServerResult{State: StepDone, Reason: "no QUIC v1"},
			key:     fakeSite, sent: 1,
		},
		{
			name:    "censored site: the benign Initial",
			scripts: censoredQUIC(nil),
			want:    QUICServerResult{State: StepDone, OK: true},
			key:     fakeBenign, sent: 1,
		},
		{
			name: "censored site without QUIC v1 for the benign name",
			scripts: censoredQUIC(map[string][]quicOutcome{
				benignSNI: {quicVersionNegotiation},
			}),
			want: QUICServerResult{State: StepDone, Reason: "no QUIC v1"},
			key:  fakeBenign, sent: 0,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &scriptedQUIC{scripts: tc.scripts, answersFake: true}
			got := quicProber(s).measureQUIC(context.Background(),
				target(t, "a.test"), addr, UDPResult{}, "", targetProgress{})
			assert.Equal(
				t,
				tc.want,
				got.Server,
				"whether the fake is answered does not matter",
			)
			assert.Equal(t, tc.sent, s.count(tc.key))
			assert.Empty(t, got.Notes)
		})
	}
}

func TestMeasureQUIC_FakeAndServerResidual(t *testing.T) {
	addr := netip.MustParseAddr("203.0.113.1")
	t.Run("not cleared", func(t *testing.T) {
		s := &scriptedQUIC{scripts: censoredQUIC(map[string][]quicOutcome{
			benignSNI:       {quicReply, quicNoReply},
			"fake 9 a.test": {quicReply},
		})}
		got := quicProber(s).measureQUIC(context.Background(),
			target(t, "a.test"), addr, measuredUDP(10), "", targetProgress{})
		assert.Equal(t, QUICResult{
			Status: QUICCensored,
			Notes: []string{
				"residual block before the fake check (not cleared after 0s)",
				"residual block before the server check (not cleared after 0s)",
			},
			DPI:    QUICDPIResult{Fake: FakeVariantResult{State: StepSkipped}},
			Server: QUICServerResult{State: StepSkipped},
		}, got)
		assert.Zero(t, s.count("fake 9 a.test")+s.count(fakeBenign), "no fake is sent")
	})

	t.Run("cleared after waiting", func(t *testing.T) {
		s := &scriptedQUIC{scripts: censoredQUIC(map[string][]quicOutcome{
			benignSNI:       {quicReply, quicNoReply, quicReply},
			"fake 9 a.test": {quicReply},
		})}
		got := quicProber(s).measureQUIC(context.Background(),
			target(t, "a.test"), addr, measuredUDP(10), "", targetProgress{})
		assert.Equal(t, FakeVariantResult{State: StepDone, Pass: true}, got.DPI.Fake)
		assert.Equal(t, QUICServerResult{State: StepDone, OK: true}, got.Server)
		require.Len(t, got.Notes, 1)
		assert.Regexp(
			t,
			`^waited \d+s for residual block before the fake check$`,
			got.Notes[0],
		)
	})
}

func TestMeasureQUIC_InterruptedDuringFake(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	p := testProber(nil, nil)
	p.quicAttempts = func(netip.AddrPort) quicAttemptFunc {
		return func(_ context.Context, q quicSend) quicAttemptResult {
			switch {
			case q.fakeTTL > 0:
				cancel()
				return quicOut(quicNoReply)
			case q.sni == "a.test":
				return quicOut(quicNoReply)
			}
			return quicOut(quicReply)
		}
	}
	got := p.measureQUIC(ctx, target(t, "a.test"),
		netip.MustParseAddr("203.0.113.1"), measuredUDP(10), "", targetProgress{})
	assert.Equal(t, QUICResult{}, got)
}
