package probe

import (
	"context"
	"fmt"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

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
