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

// recommendedCases returns the cases recommend returns for results, each
// set of options once, in the order they first appear, with the hosts of
// the targets that recommend it.
func recommendedCases(results []Result) []livetest.Case {
	var cases []livetest.Case
	for _, r := range results {
		for _, args := range recommend(r) {
			i := slices.IndexFunc(cases, func(c livetest.Case) bool {
				return slices.Equal(c.Args, args)
			})
			if i < 0 {
				i = len(cases)
				cases = append(cases, livetest.Case{Args: args})
			}
			cases[i].Hosts = append(cases[i].Hosts, livetestHost(r.Target))
		}
	}
	return cases
}

// livetestHosts returns the targets of results as host[:port] values.
func livetestHosts(results []Result) []string {
	hosts := make([]string, len(results))
	for i, r := range results {
		hosts[i] = livetestHost(r.Target)
	}
	return hosts
}

// livetestQUICHosts returns, as host[:port] values, the targets of results
// whose QUIC check found them clear or censored: the ones whose servers
// speak QUIC. It is not nil, even when there is none.
func livetestQUICHosts(results []Result) []string {
	hosts := []string{}
	for _, r := range results {
		if r.QUIC.Status == QUICClear || r.QUIC.Status == QUICCensored {
			hosts = append(hosts, livetestHost(r.Target))
		}
	}
	return hosts
}

// livetestHost returns t as a host[:port] value of livetest.
func livetestHost(t Target) string { return livetest.JoinHost(t.Host, t.Port) }

// residualSite is a server whose targets' checks may have left a residual
// block.
type residualSite struct {
	server netip.AddrPort
	// host is the host of the first target at server.
	host string
	// names name the targets at server.
	names []string
	// tls is set unless the benign ClientHello to server had a baseline
	// other than answered: the residual check cannot tell a block from
	// the server's own answer then.
	tls bool
	// quic is set when the QUIC Initial of a target at server was
	// censored.
	quic bool
}

// clearedResults returns results without those of the targets at a server
// where a residual block did not clear, with a warning on stderr for each
// such server. It waits for the residual blocks
// that the checks of the targets with recommended cases may have left at
// their servers to clear, at all the servers at once, for up to the
// residual limit. A server where the benign ClientHello was not answered
// with TLS before the DPI checks is not waited on over TLS: a residual
// block there cannot be told apart. The waits write to stderr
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
			s = &residualSite{server: server, host: r.Target.Host, tls: true}
			byServer[server] = s
			sites = append(sites, s)
		}
		s.names = append(s.names, r.Target.String())
		s.quic = s.quic || r.QUIC.Status == QUICCensored
		if b := r.DPI.Baseline; b != "" && b != answered {
			s.tls = false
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
// the DPI checks of a target after a blocked one do, when s.tls is set,
// and over QUIC when s.quic is set, and reports whether it did. A line on stderr says
// that it waits, once the first check finds a block.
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

	attempts := p.attempts
	if attempts == nil {
		attempts = p.dpiAttempts
	}
	tls := dpiRunner{
		timeout:  p.cfg.Timeout,
		attempt:  attempts(s.server, s.host),
		residual: p.residual,
		progress: progress,
	}
	tlsCleared, quicCleared := true, true
	var wg sync.WaitGroup
	if s.tls {
		wg.Go(func() { _, tlsCleared = tls.awaitResidual(ctx) })
	}
	if s.quic {
		quicAttempts := p.quicAttempts
		if quicAttempts == nil {
			quicAttempts = p.quicAttempt
		}
		wg.Go(func() {
			_, _, quicCleared = p.awaitQUICResidual(
				ctx, quicAttempts(s.server), progress)
		})
	}
	wg.Wait()
	return tlsCleared && quicCleared
}
