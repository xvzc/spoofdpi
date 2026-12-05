package probe

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/measure"
	"github.com/xvzc/spoofdpi/internal/proto"
)

func TestNewQUICFakeInitial(t *testing.T) {
	real, realDCID, _, err := proto.NewQUICClientInitial("www.example.org")
	require.NoError(t, err)
	pkt, err := newQUICFakeInitial("safe.example", len(real))
	require.NoError(t, err)
	assert.Len(t, pkt, len(real))

	h, ok := proto.IsQUICClientInitial(pkt)
	require.True(t, ok, "a client Initial")
	assert.Equal(t, proto.QUICVersion1, h.Version)
	assert.Len(t, h.DCID, proto.QUICClientCIDLen)
	assert.Len(t, h.SCID, proto.QUICClientCIDLen)
	assert.False(t, bytes.Equal(h.DCID, realDCID), "a connection ID of its own")

	opened, err := proto.OpenQUICClientInitials(pkt)
	require.NoError(t, err)
	require.Len(t, opened, 1)
	assert.True(t, bytes.Contains(opened[0].Payload, []byte("safe.example")))
}

func quicProber(s *scriptedQUIC) *Prober {
	p := testProber(nil, nil)
	p.quicAttempts = s.attempts
	p.scans = scans{scanQUIC: s.scanQUIC, waitQUIC: s.waitQUIC}
	p.residual = residualWait{
		recheck: 20 * time.Millisecond,
		limit:   100 * time.Millisecond,
	}
	return p
}

var (
	censoredScan = measure.QUICCensorship{Verdict: measure.QUICCensored}
	clearScan    = measure.QUICCensorship{Verdict: measure.QUICClear}
	// fakeBenign is the key of the server check's Initials of a censored
	// site.
	fakeBenign = fmt.Sprintf("fake %d %s", restoredTTL, measure.BenignSNI)
	// fakeSite is the key of the server check's Initials of a clear site,
	// a.test.
	fakeSite = fmt.Sprintf("fake %d a.test", restoredTTL)
)

func TestMeasureQUIC(t *testing.T) {
	addr := netip.MustParseAddr("203.0.113.1")
	s := &scriptedQUIC{scan: censoredScan}
	got := quicProber(s).measureQUIC(
		context.Background(), target(t, "a.test"), addr, UDPResult{}, "", targetProgress{})
	assert.Equal(t, QUICResult{
		Status: QUICCensored,
		DPI: QUICDPIResult{
			Fake: FakeVariantResult{State: StepDone, Reason: "hop count unknown"},
		},
		Server: QUICServerResult{State: StepDone, OK: true},
	}, got)
	assert.Equal(t, []bool{false}, s.scans, "no residual wait")
	assert.Equal(t, []string{measure.BenignSNI, fakeBenign}, s.sent,
		"the server check after its residual check")
	assert.Equal(t, []netip.AddrPort{netip.AddrPortFrom(addr, 443)}, s.servers)
}

func TestMeasureQUIC_Verdicts(t *testing.T) {
	for _, tc := range []struct {
		scan measure.QUICCensorship
		want QUICResult
	}{
		{
			scan: measure.QUICCensorship{Verdict: measure.QUICUnknown, Reason: "no QUIC"},
			want: QUICResult{Status: QUICUnknown, Reason: "no QUIC"},
		},
		{
			scan: measure.QUICCensorship{Verdict: measure.QUICUnreachable},
			want: QUICResult{Status: QUICUnreachable},
		},
		{
			scan: clearScan,
			want: QUICResult{
				Status: QUICClear, Server: QUICServerResult{State: StepDone, OK: true},
			},
		},
	} {
		got := quicProber(&scriptedQUIC{scan: tc.scan}).measureQUIC(context.Background(),
			target(t, "a.test"), netip.MustParseAddr("203.0.113.1"), UDPResult{}, "",
			targetProgress{})
		assert.Equal(t, tc.want, got)
	}
}

func TestMeasureQUIC_Residual(t *testing.T) {
	addr := netip.MustParseAddr("203.0.113.1")
	t.Run("cleared at once", func(t *testing.T) {
		s := &scriptedQUIC{scan: clearScan}
		got := quicProber(s).measureQUIC(
			context.Background(),
			target(t, "a.test"), addr, UDPResult{}, "b.test", targetProgress{})
		assert.Equal(t, QUICResult{
			Status: QUICClear,
			Server: QUICServerResult{State: StepDone, OK: true},
		}, got, "no note")
		assert.Equal(t, []bool{true}, s.scans, "the scan waits for the residual block")
	})

	t.Run("cleared after waiting", func(t *testing.T) {
		s := &scriptedQUIC{scan: measure.QUICCensorship{
			Verdict: measure.QUICClear, Waited: 2 * time.Second,
		}}
		got := quicProber(s).measureQUIC(
			context.Background(), target(t, "a.test"), addr, UDPResult{}, "b.test",
			targetProgress{})
		assert.Equal(t, QUICClear, got.Status)
		assert.Equal(t, []string{"waited 2s for residual block from b.test"}, got.Notes)
	})

	t.Run("not cleared", func(t *testing.T) {
		s := &scriptedQUIC{scan: measure.QUICCensorship{Residual: true}}
		got := quicProber(s).measureQUIC(
			context.Background(),
			target(t, "a.test"), addr, UDPResult{}, "b.test", targetProgress{})
		assert.Equal(t, QUICResult{
			Status: QUICSkipped,
			Notes:  []string{"residual block from b.test (not cleared after 0s)"},
		}, got)
		assert.Empty(t, s.sent, "no other check")
	})
}

// TestMeasureQUIC_Steps checks that the steps and residual waits of the
// scan are reported as the phase "quic" and as waits.
func TestMeasureQUIC_Steps(t *testing.T) {
	p := quicProber(&scriptedQUIC{})
	p.scanQUIC = func(
		_ context.Context, cfg measure.Config, _ netip.AddrPort, _ string, _ bool,
	) (measure.QUICCensorship, bool) {
		cfg.Step("censorship")
		cfg.Waiting(time.Now(), cfg.Limit)
		cfg.Step("censorship")
		return measure.QUICCensorship{
			Verdict: measure.QUICUnknown,
			Reason:  "no reply",
		}, true
	}
	var events []progressEvent
	progress := targetProgress{
		report: func(e progressEvent) { events = append(events, e) },
	}
	p.measureQUIC(context.Background(), target(t, "a.test"),
		netip.MustParseAddr("203.0.113.1"), UDPResult{}, "b.test", progress)
	require.Len(t, events, 3)
	assert.Equal(t, "quic", events[0].phase)
	assert.Equal(t, "waiting for residual block", events[1].phase)
	assert.Equal(t, 100*time.Millisecond, events[1].waitLimit)
	assert.Equal(t, "quic", events[2].phase, "back to the check after the wait")
}

func TestMeasureQUIC_Interrupted(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got := quicProber(
		&scriptedQUIC{scan: censoredScan},
	).measureQUIC(ctx, target(t, "a.test"),
		netip.MustParseAddr("203.0.113.1"), UDPResult{}, "", targetProgress{})
	assert.Equal(t, QUICResult{}, got)
}

// answerQUIC answers a client Initial with a QUIC v1 Initial to its source
// connection ID.
func answerQUIC(req []byte) [][]byte {
	h, err := proto.ParseQUICLongHeader(req)
	if err != nil {
		return nil
	}
	reply := []byte{0xc0 | byte(proto.QUICInitial)<<4, 0, 0, 0, 1, byte(len(h.SCID))}
	reply = append(reply, h.SCID...)
	reply = append(reply, 4, 1, 2, 3, 4, 0, 0x40, 0x20)
	return [][]byte{append(reply, make([]byte, 32)...)}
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
		return answerQUIC(req)
	})
	return addr, func() [][]byte {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(got)
	}
}

// TestQUICFakeBefore checks the hook of a fake Initial: it sends the fake
// first, of the size of the client Initial, and restores the TTL.
func TestQUICFakeBefore(t *testing.T) {
	addr, received := recordQUIC(t, func(int) bool { return false })
	conn, err := udpDial(context.Background(), 0, addr)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	initial, _, _, err := proto.NewQUICClientInitial("a.test")
	require.NoError(t, err)

	others, reason, err := quicFakeBefore("safe.example", 3)(conn, initial)
	require.NoError(t, err)
	assert.Empty(t, reason)
	require.Len(t, others, 1)
	assert.Len(t, others[0], len(initial), "the fake has the size of the Initial")
	assert.Equal(t, restoredTTL, socketTTL(t, conn.(*net.UDPConn)), "the TTL is restored")

	require.Eventually(t, func() bool { return len(received()) == 1 },
		time.Second, 5*time.Millisecond)
	assert.Equal(t, others[0], received()[0], "the fake is sent")
	opened, err := proto.OpenQUICClientInitials(others[0])
	require.NoError(t, err)
	require.Len(t, opened, 1)
	assert.True(t, bytes.Contains(opened[0].Payload, []byte("safe.example")))

	client, server := net.Pipe()
	defer func() { _ = client.Close(); _ = server.Close() }()
	_, reason, err = quicFakeBefore("safe.example", 3)(client, initial)
	assert.NoError(t, err)
	assert.Equal(t, "cannot set TTL", reason, "not a socket")
}

func TestQUICAttempt_SendsFakeFirst(t *testing.T) {
	addr, received := recordQUIC(t, func(i int) bool { return i == 1 })
	p := testProber(nil, nil)
	p.cfg.Timeout = 300 * time.Millisecond
	p.safeSNI = "safe.example"
	// Loopback is 0 hops away, so the fake with TTL 1 arrives too.
	got := p.quicAttempt(addr)(context.Background(), quicSend{sni: "a.test", fakeTTL: 1})
	assert.Equal(t, reply, got)

	dgrams := received()
	require.Len(t, dgrams, 2)
	fake, real := dgrams[0], dgrams[1]
	assert.Len(t, fake, len(real), "the fake has the size of the real Initial")
	fh, ok := proto.IsQUICClientInitial(fake)
	require.True(t, ok)
	rh, ok := proto.IsQUICClientInitial(real)
	require.True(t, ok)
	assert.NotEqual(t, rh.DCID, fh.DCID)
	opened, err := proto.OpenQUICClientInitials(fake)
	require.NoError(t, err)
	require.Len(t, opened, 1)
	assert.True(t, bytes.Contains(opened[0].Payload, []byte("safe.example")),
		"the fake is for p.safeSNI")
}

func TestQUICAttempt_AnsweredFake(t *testing.T) {
	for _, tc := range []struct {
		name    string
		fakeTTL int
		reply   func(i int) bool
		want    measure.QUICKind
	}{
		{"both answered", 1, func(int) bool { return true }, measure.QUICReply},
		{"only the fake answered", 1, func(i int) bool { return i%2 == 0 }, measure.QUICNoReply},
		{
			"fake that should reach the server",
			restoredTTL,
			func(i int) bool { return i%2 == 0 },
			measure.QUICNoReply,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr, _ := recordQUIC(t, tc.reply)
			p := testProber(nil, nil)
			p.cfg.Timeout = 200 * time.Millisecond
			got := p.quicAttempt(addr)(context.Background(),
				quicSend{sni: "a.test", fakeTTL: tc.fakeTTL})
			assert.Equal(t, measure.QUICAnswer{Kind: tc.want, AnsweredOther: true}, got)
		})
	}
}

func TestQUICAttempt_WithoutFake(t *testing.T) {
	addr, received := recordQUIC(t, func(int) bool { return true })
	got := testProber(nil, nil).quicAttempt(addr)(context.Background(),
		quicSend{sni: "a.test"})
	assert.Equal(t, reply, got)
	assert.Len(t, received(), 1, "the client Initial alone")
}

// measuredUDP is a measured UDP hop count of hops.
func measuredUDP(hops int) UDPResult {
	return UDPResult{Status: UDPMeasured, Hops: hops}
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
		fake        []measure.QUICKind
		answersFake bool
		want        FakeVariantResult
		// ttl is the TTL of the fake Initials sent, if any.
		ttl int
	}{
		{
			name: "passes",
			udp:  measuredUDP(10),
			fake: []measure.QUICKind{measure.QUICReply},
			want: FakeVariantResult{State: StepDone, Pass: true},
			ttl:  9,
		},
		{
			name: "blocked",
			udp:  measuredUDP(10),
			fake: []measure.QUICKind{measure.QUICNoReply},
			want: FakeVariantResult{State: StepDone},
			ttl:  9,
		},
		{
			name: "blocked with ICMP",
			udp:  measuredUDP(10),
			fake: []measure.QUICKind{measure.QUICHostUnreachable},
			want: FakeVariantResult{State: StepDone},
			ttl:  9,
		},
		{
			name:        "fake reached server",
			udp:         measuredUDP(10),
			fake:        []measure.QUICKind{measure.QUICReply},
			answersFake: true,
			want:        FakeVariantResult{State: StepDone, Reason: "fake reached server"},
			ttl:         9,
		},
		{
			name: "local error",
			udp:  measuredUDP(10),
			fake: []measure.QUICKind{measure.QUICLocal},
			want: FakeVariantResult{State: StepDone},
			ttl:  9,
		},
		{
			name: "TTL at least 1",
			udp:  measuredUDP(1),
			fake: []measure.QUICKind{measure.QUICReply},
			want: FakeVariantResult{State: StepDone, Pass: true},
			ttl:  1,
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
				scan:        censoredScan,
				scripts:     map[string][]measure.QUICKind{key: tc.fake},
				answersFake: tc.answersFake,
			}
			got := quicProber(s).measureQUIC(context.Background(),
				target(t, "a.test"), addr, tc.udp, "", targetProgress{})
			assert.Equal(t, QUICCensored, got.Status)
			assert.Equal(t, tc.want, got.DPI.Fake)
			assert.Empty(t, got.Notes)
			// One residual check before each of the fake and server checks,
			// or before the server check alone.
			wantBenign := 1
			if tc.ttl > 0 {
				assert.Equal(t, 1, s.count(key), "one attempt of the fake check")
				wantBenign = 2
			}
			assert.Equal(t, wantBenign, s.count(measure.BenignSNI))
		})
	}
}

func TestQUICFakeResult(t *testing.T) {
	assert.Equal(t,
		FakeVariantResult{State: StepDone, Reason: "local error: cannot set TTL"},
		quicFakeResult(measure.QUICAnswer{
			Kind: measure.QUICLocal, Reason: "local error: cannot set TTL",
		}))
	assert.Equal(t, FakeVariantResult{State: StepDone, Pass: true},
		quicFakeResult(measure.QUICAnswer{Kind: measure.QUICVersionNegotiation}))
}

func TestMeasureQUIC_FakeAndServerOnlyAfterVerdict(t *testing.T) {
	addr := netip.MustParseAddr("203.0.113.1")
	for _, tc := range []struct {
		name       string
		scan       measure.QUICCensorship
		wantStatus QUICStatus
		wantServer bool
	}{
		{name: "clear", scan: clearScan, wantStatus: QUICClear, wantServer: true},
		{
			name:       "unknown",
			scan:       measure.QUICCensorship{Reason: "no reply"},
			wantStatus: QUICUnknown,
		},
		{
			name:       "unreachable",
			scan:       measure.QUICCensorship{Verdict: measure.QUICUnreachable},
			wantStatus: QUICUnreachable,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &scriptedQUIC{scan: tc.scan}
			got := quicProber(s).measureQUIC(context.Background(),
				target(t, "a.test"), addr, measuredUDP(10), "", targetProgress{})
			assert.Equal(t, tc.wantStatus, got.Status)
			assert.Equal(t, QUICDPIResult{}, got.DPI, "no fake check")
			assert.Zero(t, s.count("fake 9 a.test"))
			if tc.wantServer {
				assert.Equal(t, QUICServerResult{State: StepDone, OK: true}, got.Server)
			} else {
				assert.Equal(t, QUICServerResult{}, got.Server)
				assert.Empty(t, s.sent)
			}
		})
	}
}

func TestMeasureQUIC_Server(t *testing.T) {
	addr := netip.MustParseAddr("203.0.113.1")
	for _, tc := range []struct {
		name    string
		scan    measure.QUICCensorship
		scripts map[string][]measure.QUICKind
		want    QUICServerResult
		// key is the key of the server check's Initials, and sent how
		// many attempts there are.
		key  string
		sent int
	}{
		{
			name:    "clear site: its own Initial",
			scan:    clearScan,
			scripts: map[string][]measure.QUICKind{fakeSite: {measure.QUICReply}},
			want:    QUICServerResult{State: StepDone, OK: true},
			key:     fakeSite, sent: 1,
		},
		{
			name:    "breaks",
			scan:    clearScan,
			scripts: map[string][]measure.QUICKind{fakeSite: {measure.QUICNoReply}},
			want:    QUICServerResult{State: StepDone, Break: "no reply"},
			key:     fakeSite, sent: 1,
		},
		{
			name:    "breaks with ICMP",
			scan:    clearScan,
			scripts: map[string][]measure.QUICKind{fakeSite: {measure.QUICPortUnreachable}},
			want:    QUICServerResult{State: StepDone, Break: "port unreachable"},
			key:     fakeSite, sent: 1,
		},
		{
			name:    "breaks with an unreachable",
			scan:    clearScan,
			scripts: map[string][]measure.QUICKind{fakeSite: {measure.QUICHostUnreachable}},
			want:    QUICServerResult{State: StepDone, Break: "unreachable"},
			key:     fakeSite, sent: 1,
		},
		{
			name: "Version Negotiation",
			scan: clearScan,
			scripts: map[string][]measure.QUICKind{
				fakeSite: {measure.QUICVersionNegotiation},
			},
			want: QUICServerResult{State: StepDone, Reason: "no QUIC v1"},
			key:  fakeSite, sent: 1,
		},
		{
			name: "censored site: the benign Initial",
			scan: censoredScan,
			want: QUICServerResult{State: StepDone, OK: true},
			key:  fakeBenign, sent: 1,
		},
		{
			name: "censored site without QUIC v1 for the benign name",
			scan: censoredScan,
			scripts: map[string][]measure.QUICKind{
				measure.BenignSNI: {measure.QUICVersionNegotiation},
			},
			want: QUICServerResult{State: StepDone, Reason: "no QUIC v1"},
			key:  fakeBenign, sent: 0,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &scriptedQUIC{scan: tc.scan, scripts: tc.scripts, answersFake: true}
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

func TestQUICServerResult_Local(t *testing.T) {
	assert.Equal(t,
		QUICServerResult{State: StepDone, Reason: "local error: too many open files"},
		quicServerResult(measure.QUICAnswer{
			Kind: measure.QUICLocal, Reason: "local error: too many open files",
		}))
}

func TestMeasureQUIC_FakeAndServerResidual(t *testing.T) {
	addr := netip.MustParseAddr("203.0.113.1")
	t.Run("not cleared", func(t *testing.T) {
		s := &scriptedQUIC{scan: censoredScan, scripts: map[string][]measure.QUICKind{
			measure.BenignSNI: {measure.QUICNoReply},
		}}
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
		s := &scriptedQUIC{scan: censoredScan, scripts: map[string][]measure.QUICKind{
			measure.BenignSNI: {measure.QUICNoReply, measure.QUICReply},
		}}
		var events []progressEvent
		progress := targetProgress{
			report: func(e progressEvent) { events = append(events, e) },
		}
		p := quicProber(s)
		p.residual.recheck = time.Second
		got := p.measureQUIC(context.Background(),
			target(t, "a.test"), addr, measuredUDP(10), "", progress)
		assert.Equal(t, FakeVariantResult{State: StepDone, Pass: true}, got.DPI.Fake)
		assert.Equal(t, QUICServerResult{State: StepDone, OK: true}, got.Server)
		assert.Equal(t,
			[]string{"waited 1s for residual block before the fake check"}, got.Notes)
		var phases []string
		for _, e := range events {
			phases = append(phases, e.phase)
		}
		assert.Equal(t, []string{
			"quic", "quic fake", "waiting for residual block", "quic fake", "quic server",
		}, phases)
	})
}

func TestMeasureQUIC_InterruptedDuringFake(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	p := quicProber(&scriptedQUIC{scan: censoredScan})
	p.quicAttempts = func(netip.AddrPort) quicAttemptFunc {
		return func(context.Context, quicSend) measure.QUICAnswer {
			cancel()
			return measure.QUICAnswer{}
		}
	}
	got := p.measureQUIC(ctx, target(t, "a.test"),
		netip.MustParseAddr("203.0.113.1"), measuredUDP(10), "", targetProgress{})
	assert.Equal(t, QUICResult{}, got)
}
