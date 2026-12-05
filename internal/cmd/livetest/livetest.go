// Package livetest runs a spoofdpi binary against real sites and reports
// how many requests through it succeed, so that DPI bypass options can be
// checked on a live network.
//
// Each case starts spoofdpi with its own arguments, sends requests to every
// host through it, and stops it. Run it as root (for example with
// sudo) so that spoofdpi can send fake packets; one sudo then covers every
// case.
package livetest

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

// Options configures a livetest run.
type Options struct {
	// Bin is the spoofdpi binary to run.
	Bin string
	// Hosts are the sites every case requests, as given to --host
	// (host[:port]).
	Hosts []string
	// QUICHosts are the sites of Hosts that every case checks over QUIC,
	// as given to --quic-host. nil means the sites whose servers Run
	// finds to speak QUIC.
	QUICHosts []string
	// Adds are the cases to test, as given to --add: the spoofdpi options
	// of each, in the order they run.
	Adds []string
	// CommonArgs are spoofdpi options that every case, the baseline
	// included, runs with, except those a case sets itself. They must be
	// options a case may set.
	CommonArgs []string
	// Repeat is the number of requests, or QUIC checks, per host and case.
	Repeat int
	// Timeout is the timeout of each request or QUIC check.
	Timeout time.Duration
	// CaseFlags are the server flags a case may set. Other flags are
	// dropped from the arguments of a case, with a warning.
	CaseFlags CaseFlags
	// UserAgent is the User-Agent header of each request.
	UserAgent string
	// OutDir, if set, is the directory each case's log is written to.
	OutDir string

	// listen is the address spoofdpi's SOCKS5 proxy listens on; empty
	// means a free port of 127.0.0.1, picked by Run.
	listen string
	// startTimeout is the time to wait for spoofdpi to start; zero means
	// defaultStartTimeout, which run fills in.
	startTimeout time.Duration
	// stopGrace is how long spoofdpi has to exit after an interrupt before
	// it is killed; zero means defaultStopGrace.
	stopGrace time.Duration
	// supportsQUIC reports whether the server of s speaks QUIC on its
	// port; nil means quicSupported, within Timeout, with the resolver of
	// quicResolver.
	supportsQUIC func(ctx context.Context, s site) bool
	// rootCAs are the certificates the requests trust; nil means the
	// system's.
	rootCAs *x509.CertPool
}

const (
	// defaultStartTimeout is the time spoofdpi has to start. It starts in
	// well under a second, but it may wait for its network setup.
	defaultStartTimeout = 30 * time.Second
	defaultStopGrace    = 5 * time.Second
)

// InterruptedError reports that a livetest run was stopped before it
// finished.
type InterruptedError struct {
	// Signal is the signal that stopped the test, or nil if its context
	// was cancelled.
	Signal os.Signal
}

func (e *InterruptedError) Error() string {
	if e.Signal == nil {
		return "interrupted"
	}
	return "interrupted by " + signalName(e.Signal)
}

// signalName returns the conventional name of sig, such as "SIGINT", or
// its description for a signal without one.
func signalName(sig os.Signal) string {
	switch sig {
	case syscall.SIGINT:
		return "SIGINT"
	case syscall.SIGTERM:
		return "SIGTERM"
	case syscall.SIGHUP:
		return "SIGHUP"
	}
	return sig.String()
}

// ExitStatus is the conventional exit status of a program stopped by
// e.Signal: 128 plus the signal number, or 130, as for SIGINT, if there
// is no signal.
func (e *InterruptedError) ExitStatus() int {
	if sig, ok := e.Signal.(syscall.Signal); ok {
		return 128 + int(sig)
	}
	return 128 + int(syscall.SIGINT)
}

// DefaultUserAgent is the User-Agent of a desktop Chrome. Some sites answer
// Go's default User-Agent with an error page.
const DefaultUserAgent = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) " +
	"AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

// Run tests every case against every host and writes to stdout the
// results of each case as it finishes, then the best case for each host.
// Unless opts.QUICHosts is set, it first checks, directly, which hosts'
// servers speak QUIC on their port; every case also checks those hosts,
// or the ones of opts.QUICHosts, over QUIC through spoofdpi.
// Progress, the arguments dropped from cases and the cases that fail to
// run go to stderr.
// It returns an error when the test cannot run, for example because opts is
// invalid; the results of the cases do not change it. SIGINT, SIGTERM and
// SIGHUP, or cancelling ctx, stop the running case; Run then reports the
// results so far and returns an *InterruptedError.
func Run(ctx context.Context, opts Options, stdout, stderr io.Writer) error {
	sites, quicSites, cases, err := opts.parse()
	if err != nil {
		return err
	}
	return run(ctx, opts, sites, quicSites, cases, stdout, stderr)
}

// run is Run with the sites, the sites to check over QUIC, where nil
// means those whose servers speak QUIC, and the cases to test, in order.
// A case requests the sites of its own, if it has any.
func run(
	ctx context.Context,
	opts Options,
	sites []site,
	speaking []site,
	cases []testCase,
	stdout, stderr io.Writer,
) error {
	if os.Geteuid() != 0 {
		_, _ = fmt.Fprintln(stderr,
			"livetest: warning: not running as root; spoofdpi may not send fake packets")
	}
	for _, c := range cases {
		for _, ignored := range c.ignored {
			_, _ = fmt.Fprintf(stderr, "livetest: case %s: ignored %s\n", c.id, ignored)
		}
	}
	if opts.OutDir != "" {
		if err := os.MkdirAll(opts.OutDir, 0o755); err != nil {
			return err
		}
	}
	if opts.startTimeout == 0 {
		opts.startTimeout = defaultStartTimeout
	}
	if opts.listen == "" {
		listen, err := freeListenAddr()
		if err != nil {
			return fmt.Errorf("pick a port for spoofdpi: %w", err)
		}
		opts.listen = listen
	}

	ctx, stop := stopOnSignal(ctx)
	defer stop()

	if len(opts.CommonArgs) > 0 {
		_, _ = fmt.Fprintf(stderr, "livetest: options of every case: %s\n",
			strings.Join(opts.CommonArgs, " "))
	}

	if speaking == nil {
		speaking = checkQUICSupport(ctx, opts, sites, stderr)
	}
	quic := map[site]bool{}
	for _, s := range speaking {
		quic[s] = true
	}

	l := newLayout(sites, opts.Repeat)
	var results []result
	for _, c := range cases {
		if ctx.Err() != nil {
			break
		}
		caseSites := sites
		if c.sites != nil {
			caseSites = c.sites
		}
		res, err := runCase(ctx, opts, c, caseSites, quic)
		results = append(results, res...)
		if ctx.Err() != nil {
			if len(res) == 0 {
				break
			}
			err = nil
		}
		// Each block is written as soon as its case finishes.
		if err := writeCase(stdout, l, c, res, err, opts.CommonArgs); err != nil {
			return err
		}
	}

	if err := writeBest(stdout, l, results, opts.OutDir); err != nil {
		return err
	}
	if ctx.Err() != nil {
		var interrupted *InterruptedError
		if errors.As(context.Cause(ctx), &interrupted) {
			return interrupted
		}
		return &InterruptedError{}
	}
	return nil
}

// checkQUICSupport returns the sites of sites whose servers speak QUIC on
// their port, checked directly, with the progress on stderr.
func checkQUICSupport(
	ctx context.Context,
	opts Options,
	sites []site,
	stderr io.Writer,
) []site {
	supports := opts.supportsQUIC
	if supports == nil {
		resolver := quicResolver(opts.CommonArgs)
		supports = func(ctx context.Context, s site) bool {
			return quicSupported(ctx, resolver, s.host, s.port, opts.Timeout)
		}
	}
	_, _ = fmt.Fprintf(stderr, "livetest: checking which servers speak QUIC (up to %s)\n",
		quicSupportBound(opts.Timeout))
	speaking := quicSites(ctx, sites, supports)
	if ctx.Err() == nil {
		names := make([]string, 0, len(speaking))
		for _, s := range speaking {
			names = append(names, s.String())
		}
		list := "none"
		if len(names) > 0 {
			list = strings.Join(names, ", ")
		}
		_, _ = fmt.Fprintf(stderr, "livetest: servers that speak QUIC: %s\n", list)
	}
	return speaking
}

// freeListenAddr returns an address of 127.0.0.1 with a port that is free
// now, for spoofdpi to listen on. Another program may take the port before
// spoofdpi does; spoofdpi then fails to start, and the case reports it.
func freeListenAddr() (string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		return "", err
	}
	return addr, nil
}

// notifySignals returns the signals that stop the run: SIGINT, SIGTERM
// and, unless the process ignores it, SIGHUP. Asking to be notified of an
// ignored signal would stop ignoring it.
func notifySignals() []os.Signal {
	signals := []os.Signal{syscall.SIGINT, syscall.SIGTERM}
	if !signal.Ignored(syscall.SIGHUP) {
		signals = append(signals, syscall.SIGHUP)
	}
	return signals
}

// stopOnSignal returns a context that is cancelled, with an
// *InterruptedError as its cause, when the process gets SIGINT, SIGTERM or
// SIGHUP. SIGHUP is left alone when the process ignores it, as under
// nohup.
func stopOnSignal(ctx context.Context) (context.Context, func()) {
	ctx, cancel := context.WithCancelCause(ctx)
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, notifySignals()...)
	go func() {
		select {
		case sig := <-signals:
			cancel(&InterruptedError{Signal: sig})
		case <-ctx.Done():
		}
	}()
	return ctx, func() {
		signal.Stop(signals)
		cancel(nil)
	}
}

// parse validates opts and returns the sites to request, the sites to
// check over QUIC, nil when opts.QUICHosts is, and the cases to run, the
// baseline first.
func (opts Options) parse() (sites, quicSites []site, cases []testCase, err error) {
	switch {
	case len(opts.Hosts) == 0:
		return nil, nil, nil, errors.New("at least one --host is required")
	case len(opts.Adds) == 0:
		return nil, nil, nil, errors.New("at least one --add is required")
	case opts.Repeat < 1:
		return nil, nil, nil, errors.New("--repeat must be at least 1")
	case opts.Timeout <= 0:
		return nil, nil, nil, errors.New("--timeout must be positive")
	case opts.UserAgent == "":
		return nil, nil, nil, errors.New("--user-agent must not be empty")
	case len(opts.CaseFlags.Allowed) == 0:
		return nil, nil, nil, errors.New("no server flags are allowed in cases")
	}
	sites, err = parseHosts(opts.Hosts)
	if err != nil {
		return nil, nil, nil, err
	}
	quicSites, err = parseQUICHosts(opts.QUICHosts, sites)
	if err != nil {
		return nil, nil, nil, err
	}
	added, err := parseAdds(opts.Adds)
	if err != nil {
		return nil, nil, nil, err
	}
	return sites, quicSites, testCases(added, newArgFilter(opts.CaseFlags)), nil
}

// parseQUICHosts parses the --quic-host values, each one of sites, and
// returns their sites, or nil when values is nil.
func parseQUICHosts(values []string, sites []site) ([]site, error) {
	if values == nil {
		return nil, nil
	}
	quicSites, err := matchSites(values, sites)
	if err != nil {
		return nil, fmt.Errorf("--quic-host: %w", err)
	}
	return quicSites, nil
}
