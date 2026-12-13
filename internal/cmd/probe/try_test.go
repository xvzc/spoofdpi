package probe

import (
	"bytes"
	"context"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/xvzc/spoofdpi/internal/cmd/livetest"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/measure"
)

// censoredAt returns the result of host at addr, censored with an RST,
// that recommends splitting the ClientHello into chunks of passAt bytes.
func censoredAt(t *testing.T, host, addr string, passAt int) Result {
	return Result{
		Target: target(t, host),
		Addr:   netip.MustParseAddr(addr),
		DPI: DPIResult{
			Measured: true,
			Block:    BlockResult{State: StepDone, Kind: BlockRST},
			Chunks: ChunksResult{
				State: StepDone, Reassembled: true, PassAt: passAt,
			},
		},
	}
}

func TestRecommendedCases(t *testing.T) {
	t.Setenv("SPOOFDPI_CONFIG", filepath.Join(t.TempDir(), "nonexistent.toml"))
	withQUIC := func(r Result) Result {
		r.QUIC = QUICResult{Status: QUICCensored, DPI: QUICDPIResult{Fake: passedFake}}
		return r
	}
	got := recommendedCases([]Result{
		withQUIC(censoredAt(t, "a.test", "203.0.113.10", 8)),
		{Target: target(t, "clear.test"), Addr: netip.MustParseAddr("203.0.113.11")},
		censoredAt(t, "B.test:8443", "203.0.113.10", 5),
		censoredAt(t, "c.test", "203.0.113.10", 8),
		withQUIC(censoredAt(t, "203.0.113.12", "203.0.113.12", 8)),
		censoredAt(t, "a.test:8443", "203.0.113.10", 8),
		censoredAt(t, "c.test.", "203.0.113.10", 8),
	})

	assert.Equal(t, []livetest.Case{
		{
			Rule: `match.domains=["a.test", "c.test"], match.cidrs=["203.0.113.12/32"], ` +
				`tls-split="mode=chunk:size=8"`,
			Targets: []livetest.Target{
				{Host: "a.test", Port: 443, HTTPS: true},
				{Host: "c.test", Port: 443, HTTPS: true},
				{Host: "203.0.113.12", Port: 443, HTTPS: true},
				{Host: "a.test", Port: 8443, HTTPS: true},
				{Host: "c.test.", Port: 443, HTTPS: true},
			},
		},
		{
			Rule: `match.domains=["a.test"], match.cidrs=["203.0.113.12/32"], ` +
				`quic-fake-preflight=2`,
			Targets: []livetest.Target{
				{Host: "a.test", Port: 443, QUIC: true},
				{Host: "203.0.113.12", Port: 443, QUIC: true},
			},
		},
		{
			Rule:    `match.domains=["b.test"], tls-split="mode=chunk:size=5"`,
			Targets: []livetest.Target{{Host: "b.test", Port: 8443, HTTPS: true}},
		},
	}, got, "each rule once, in the order it first appears, matching and requesting "+
		"the targets that recommend it, over HTTPS for a TLS rule and QUIC for a QUIC "+
		"one; two ports of one host, or a host with and without a trailing dot, are "+
		"one domain; a clear target is in no case")
	assert.Empty(t, recommendedCases(nil))

	for _, c := range got {
		_, err := config.LoadArgs(context.Background(),
			[]string{"--clean", "--desync-rule=" + c.Rule})
		assert.NoError(t, err, "the server takes the rule %q", c.Rule)
	}
}

// targetNames returns the targets of results as the report shows them.
func targetNames(results []Result) []string {
	names := make([]string, len(results))
	for i, r := range results {
		names[i] = r.Target.String()
	}
	return names
}

func TestProber_ClearedHosts(t *testing.T) {
	addr1 := netip.MustParseAddr("203.0.113.1")
	addr2 := netip.MustParseAddr("203.0.113.2")
	quicCensored := censoredAt(t, "b.test", addr2.String(), 8)
	quicCensored.QUIC = QUICResult{Status: QUICCensored}
	results := []Result{
		censoredAt(t, "a.test", addr1.String(), 8),
		censoredAt(t, "a-alias.test", addr1.String(), 8),
		{Target: target(t, "clear.test:8443"), Addr: addr1},
		quicCensored,
		{Target: target(t, "missing.test"), AddrNote: "resolve: no such host"},
	}

	var mu sync.Mutex
	benign := map[netip.AddrPort]int{}
	quicBenign := map[netip.AddrPort]int{}
	p := &Prober{
		cfg: Config{Timeout: time.Second},
		scans: scans{
			waitTLS: func(
				_ context.Context, cfg measure.Config, server netip.AddrPort,
			) (measure.TLSAnswer, time.Duration, bool) {
				mu.Lock()
				defer mu.Unlock()
				benign[server]++
				// The block at addr1 clears after a wait.
				if server.Addr() == addr1 {
					cfg.Waiting(time.Now(), cfg.Limit)
				}
				return pass, 0, true
			},
			waitQUIC: func(
				_ context.Context, cfg measure.Config, server netip.AddrPort,
			) (measure.QUICAnswer, time.Duration, bool) {
				mu.Lock()
				defer mu.Unlock()
				quicBenign[server]++
				// The QUIC block at addr2 does not clear.
				cfg.Waiting(time.Now(), cfg.Limit)
				return measure.QUICAnswer{}, 0, false
			},
		},
		residual: residualWait{
			recheck: 10 * time.Millisecond,
			limit:   50 * time.Millisecond,
		},
	}

	var stderr bytes.Buffer
	got := p.clearedResults(context.Background(), results, &syncWriter{w: &stderr})

	assert.Equal(t, []string{"a.test", "a-alias.test", "clear.test:8443", "missing.test"},
		targetNames(got), "b.test is dropped; the others are kept, with their ports")
	server1 := netip.AddrPortFrom(addr1, 443)
	assert.Equal(t,
		map[netip.AddrPort]int{server1: 1, netip.AddrPortFrom(addr2, 443): 1}, benign,
		"one wait per server of a target with recommended cases")
	assert.Zero(t, quicBenign[server1], "QUIC was not censored at addr1")
	assert.Equal(t, 1, quicBenign[netip.AddrPortFrom(addr2, 443)],
		"QUIC was censored at addr2")
	assert.Equal(t, ""+
		"probe: waiting up to 0s for the residual block at 203.0.113.1:443 (a.test, a-alias.test) to clear\n"+
		"probe: waiting up to 0s for the residual block at 203.0.113.2:443 (b.test) to clear\n"+
		"probe: warning: the residual block at 203.0.113.2:443 did not clear within 0s; "+
		"not trying b.test\n",
		sortedLines(stderr.String()))

	t.Run("port of the target", func(t *testing.T) {
		benign = map[netip.AddrPort]int{}
		got := p.clearedResults(context.Background(),
			[]Result{censoredAt(t, "a.test:8443", addr1.String(), 8)}, &bytes.Buffer{})
		assert.Equal(t, []string{"a.test:8443"}, targetNames(got))
		assert.Equal(t, map[netip.AddrPort]int{netip.AddrPortFrom(addr1, 8443): 1}, benign,
			"the wait goes to the target's port")
	})

	t.Run("unanswered baseline", func(t *testing.T) {
		benign = map[netip.AddrPort]int{}
		rst := censoredAt(t, "a.test", addr1.String(), 8)
		rst.DPI.Baseline = "RST"
		var stderr bytes.Buffer
		got := p.clearedResults(
			context.Background(),
			[]Result{rst},
			&syncWriter{w: &stderr},
		)
		assert.Equal(t, []string{"a.test"}, targetNames(got), "a.test is kept")
		assert.Empty(t, benign, "no wait over TLS")
		assert.Empty(t, stderr.String())
	})

	t.Run("QUIC checks only", func(t *testing.T) {
		benign = map[netip.AddrPort]int{}
		quicBenign = map[netip.AddrPort]int{}
		quicOnly := Result{
			Target: target(t, "quic://c.test"),
			Addr:   addr1,
			QUIC: QUICResult{
				Status: QUICCensored, DPI: QUICDPIResult{Fake: passedFake},
			},
		}
		p.clearedResults(context.Background(), []Result{quicOnly}, &bytes.Buffer{})
		assert.Empty(t, benign, "no wait over TLS, whose checks did not run")
		assert.Equal(t, map[netip.AddrPort]int{server1: 1}, quicBenign)
	})

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	assert.Nil(t, p.clearedResults(ctx, results, &bytes.Buffer{}), "ctx ended")
}

// sortedLines returns the lines of s in sorted order, for output written
// from concurrent goroutines.
func sortedLines(s string) string {
	lines := strings.SplitAfter(s, "\n")
	slices.Sort(lines)
	return strings.Join(lines, "")
}
