package probe

import (
	"bytes"
	"context"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/cmd/livetest"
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
	got := recommendedCases([]Result{
		censoredAt(t, "a.test", "203.0.113.10", 8),
		{Target: target(t, "clear.test"), Addr: netip.MustParseAddr("203.0.113.11")},
		censoredAt(t, "B.test:8443", "203.0.113.10", 5),
		censoredAt(t, "c.test", "203.0.113.10", 8),
	})

	assert.Equal(t, []livetest.Case{
		{
			Args:  []string{"--desync-tls-split", "mode=chunk:size=8"},
			Hosts: []string{"a.test", "c.test"},
		},
		{
			Args:  []string{"--desync-tls-split", "mode=chunk:size=5"},
			Hosts: []string{"b.test:8443"},
		},
	}, got, "each set of options once, in the order they first appear, against the "+
		"hosts that recommend it")
	assert.Empty(t, recommendedCases(nil))
}

func TestLivetestHosts(t *testing.T) {
	withQUIC := func(r Result, status QUICStatus) Result {
		r.QUIC.Status = status
		return r
	}
	addr := netip.MustParseAddr("203.0.113.10")
	results := []Result{
		withQUIC(censoredAt(t, "a.test", addr.String(), 8), QUICCensored),
		withQUIC(Result{Target: target(t, "Clear.test:8443"), Addr: addr}, QUICClear),
		withQUIC(censoredAt(t, "skipped.test", addr.String(), 8), QUICSkipped),
		withQUIC(censoredAt(t, "unknown.test", addr.String(), 8), QUICUnknown),
		withQUIC(censoredAt(t, "unreachable.test", addr.String(), 8), QUICUnreachable),
		censoredAt(t, "not-run.test", addr.String(), 8),
	}

	assert.Equal(t, []string{
		"a.test", "clear.test:8443", "skipped.test", "unknown.test", "unreachable.test",
		"not-run.test",
	}, livetestHosts(results), "every target, with its port")
	assert.Equal(t, []string{"a.test", "clear.test:8443"}, livetestQUICHosts(results),
		"only the targets whose QUIC is clear or censored")
	got := livetestQUICHosts(results[2:])
	assert.NotNil(t, got, "no QUIC host is not nil, so livetest checks none")
	assert.Empty(t, got)

	cases := recommendedCases(results)
	require.Len(t, cases, 1)
	assert.NotContains(t, cases[0].Hosts, "clear.test:8443",
		"a clear target is in no case, only in the hosts")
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
		livetestHosts(got), "b.test is dropped; the others are kept, with their ports")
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
		assert.Equal(t, []string{"a.test:8443"}, livetestHosts(got))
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
		assert.Equal(t, []string{"a.test"}, livetestHosts(got), "a.test is kept")
		assert.Empty(t, benign, "no wait over TLS")
		assert.Empty(t, stderr.String())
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
