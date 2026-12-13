package probe

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"github.com/xvzc/spoofdpi/internal/cmd/livetest"
)

// recommendedCases returns a livetest case for each rule that recommend
// returns for results, by its body, once, in the order they first appear:
// its rule matches the targets that recommend it, which the case requests,
// over HTTPS for a rule of TLS options and over QUIC for one of QUIC
// options.
func recommendedCases(results []Result) []livetest.Case {
	var recs []recommendation
	var targets [][]Target
	for _, r := range results {
		for _, rec := range recommend(r) {
			i := slices.Index(recs, rec)
			if i < 0 {
				i = len(recs)
				recs = append(recs, rec)
				targets = append(targets, nil)
			}
			if !slices.Contains(targets[i], r.Target) {
				targets[i] = append(targets[i], r.Target)
			}
		}
	}
	cases := make([]livetest.Case, len(recs))
	for i, rec := range recs {
		cases[i].Rule = ruleValue(targets[i], rec.body)
		for _, t := range targets[i] {
			cases[i].Targets = append(cases[i].Targets, livetest.Target{
				Host: t.Host, Port: t.Port, HTTPS: !rec.quic, QUIC: rec.quic,
			})
		}
	}
	return cases
}

// residualSite is a server whose targets' checks may have left a residual
// block.
type residualSite struct {
	server netip.AddrPort
	// names name the targets at server.
	names []string
	// tls is set when the TLS checks of a target at server ran.
	tls bool
	// tlsUnclear is set when the benign ClientHello to server had a
	// baseline other than answered: the residual check cannot tell a block
	// from the server's own answer then.
	tlsUnclear bool
	// quic is set when the QUIC Initial of a target at server was
	// censored.
	quic bool
}

// clearedResults returns results without those of the targets at a server
// where a residual block did not clear, with a warning on stderr for each
// such server. It waits for the residual blocks that the checks of the
// targets with recommended cases may have left at their servers to clear,
// at all the servers at once, for up to the residual limit. A server is
// waited on over TLS only when the TLS checks of a target at it ran, and
// not when the benign ClientHello was not answered with TLS before them: a
// residual block there cannot be told apart. The waits write to stderr
// concurrently. It returns nil when ctx ends.
func (p *Prober) clearedResults(
	ctx context.Context,
	results []Result,
	stderr io.Writer,
) []Result {
	var sites []*residualSite
	byServer := map[netip.AddrPort]*residualSite{}
	for _, r := range results {
		if !r.Addr.IsValid() || len(recommend(r)) == 0 {
			continue
		}
		server := r.Target.addrPort(r.Addr)
		s, ok := byServer[server]
		if !ok {
			s = &residualSite{server: server}
			byServer[server] = s
			sites = append(sites, s)
		}
		s.names = append(s.names, r.Target.String())
		s.tls = s.tls || r.DPI.Measured
		s.quic = s.quic || r.QUIC.Status == QUICCensored
		if b := r.DPI.Baseline; b != "" && b != answered {
			s.tlsUnclear = true
		}
	}

	cleared := make([]bool, len(sites))
	var wg sync.WaitGroup
	for i, s := range sites {
		wg.Go(func() { cleared[i] = p.awaitResidualClear(ctx, s, stderr) })
	}
	wg.Wait()
	if ctx.Err() != nil {
		return nil
	}

	blocked := map[netip.AddrPort]bool{}
	for i, s := range sites {
		if cleared[i] {
			continue
		}
		blocked[s.server] = true
		_, _ = fmt.Fprintf(stderr,
			"probe: warning: the residual block at %s did not clear within %s; "+
				"not trying %s\n",
			s.server, seconds(p.residual.limit), strings.Join(s.names, ", "))
	}
	var kept []Result
	for _, r := range results {
		if r.Addr.IsValid() && blocked[r.Target.addrPort(r.Addr)] {
			continue
		}
		kept = append(kept, r)
	}
	return kept
}

// awaitResidualClear waits for the residual block at s.server to clear, as
// the DPI checks of a target after a blocked one do, when s.tls is set and
// s.tlsUnclear is not, and over QUIC when s.quic is set, and reports
// whether it did. A line on stderr says that it waits, once the first
// check finds a block.
func (p *Prober) awaitResidualClear(
	ctx context.Context,
	s *residualSite,
	stderr io.Writer,
) bool {
	var waiting sync.Once
	progress := targetProgress{report: func(e progressEvent) {
		if e.waitLimit == 0 {
			return
		}
		waiting.Do(func() {
			_, _ = fmt.Fprintf(stderr,
				"probe: waiting up to %s for the residual block at %s (%s) to clear\n",
				seconds(p.residual.limit), s.server, strings.Join(s.names, ", "))
		})
	}}

	cfg := p.measureConfig()
	cfg.Waiting = progress.residualWaiting
	tlsCleared, quicCleared := true, true
	var wg sync.WaitGroup
	if s.tls && !s.tlsUnclear {
		wg.Go(func() { _, _, tlsCleared = p.waitTLS(ctx, cfg, s.server) })
	}
	if s.quic {
		wg.Go(func() { _, _, quicCleared = p.waitQUIC(ctx, cfg, s.server) })
	}
	wg.Wait()
	return tlsCleared && quicCleared
}
