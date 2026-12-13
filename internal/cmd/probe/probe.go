// Package probe measures the hop counts to sites, so that the hop count
// spoofdpi learns, and the TTL of its fake packets, can be checked against
// the real path, and checks how a DPI on the path blocks their TLS and QUIC
// connections.
//
// For each target, a host name or IPv4 address with a port, 443 by
// default, it measures the hop counts of the hops(tcp) line of its https
// section and the hops(udp) line of its quic section, on that port, as
// ACTUAL / LEARNED:
//
//   - TCP ACTUAL: the smallest TTL whose SYN completes a handshake,
//     minus 1.
//   - TCP LEARNED: the hop count spoofdpi learns from the SYN/ACK of
//     a connection at the default TTL, with the same capture and estimate
//     as spoofdpi's TCP sniffer.
//   - UDP ACTUAL: the smallest TTL whose QUIC probe the server
//     answers, with a Version Negotiation packet or an ICMP port
//     unreachable, minus 1.
//   - UDP LEARNED: the hop count spoofdpi learns from the server's
//     UDP reply to the probe at the default TTL, with the same capture and
//     estimate as spoofdpi's UDP sniffer.
//
// It then runs the QUIC check of its quic section (see QUICResult), unless
// the target was given as https://: whether the server answers a QUIC v1
// Initial for the site, compared with one for a benign name. For a censored
// site, the fake check of the quic dpi subsection sends a fake Initial for
// another name, with a TTL that dies before the server, before the site's
// Initial, to see whether it fools the DPI. For a clear or censored site,
// the quic server check sends the fake so that it reaches the server, to
// see whether the server still answers the Initial after it. Then, unless
// the target was given as quic://, it runs the DPI checks of the dpi
// subsection of its https section (see DPIResult): how a ClientHello is
// blocked, whether it gets through in small chunks, with spoofdpi's
// disorder or after spoofdpi's fake packets, and the hop the DPI is at.
// The server check of its server subsection (see ServerResult) then sends
// the fake packets so that they reach the server, to see whether it drops
// them.
//
// The learned hop counts, the hop of a DPI that blocks silently, and the
// fake and server checks of the https section need packet capture, usually
// root. The QUIC fake and server checks send their fake Initials from the
// socket of the real one, so they do not.
//
// Hop counts are numbers of routers, the unit spoofdpi learns them in. Only
// IPv4 is probed.
//
// The measurements that need nothing of spoofdpi, such as the TTL scans
// and the censorship and position scans, are package measure's; probe
// schedules them, sends spoofdpi's fake packets and split ClientHellos
// through its hooks, and opens the captures.
package probe

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/signal"
	"runtime"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/cmd/livetest"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/dns"
	"github.com/xvzc/spoofdpi/internal/measure"
	"github.com/xvzc/spoofdpi/internal/packetio/capture"
)

// Options configures a probe run.
type Options struct {
	// Hosts are the targets, as ParseTarget accepts them. An https:// and
	// a quic:// value of one target make one target with both checks.
	Hosts []string
	Config
	// DNS are the options host names are resolved with.
	DNS config.DNSOptions
	// DNSArgs are the --dns-* flags the user set, as "--name=value".
	DNSArgs []string
	// SafeSNI is the server name of the fake ClientHellos and Initials;
	// empty means one found with measure.FindSafeSNI.
	SafeSNI string
	// TryRecommended runs Livetest with the recommended cases after the
	// report.
	TryRecommended bool
	// Livetest runs livetest with the recommended cases, and with DNSArgs
	// and the safe-sni as the options of every case; it is needed only with
	// TryRecommended.
	Livetest livetest.RunFunc
}

// maxConcurrentTargets is the number of targets probed at a time. Each
// round of a TTL scan opens a socket per TTL, so this bounds the sockets
// open at once.
const maxConcurrentTargets = 4

// deps are what run measures with; tests replace them.
type deps struct {
	resolve resolveFunc
	// dialTCP and dialUDP open the connections of the measurements; nil
	// means the system's.
	dialTCP     dialFunc
	dialUDP     dialFunc
	openCapture openCaptureFunc
	// openFakes opens the fake stack; nil sends no fake packets.
	openFakes openFakesFunc
	stagger   time.Duration
	learnWait time.Duration
	// attempts returns the attempts of the DPI checks of a target; nil
	// means the real ones.
	attempts func(server netip.AddrPort, host string) attemptFunc
	// quicAttempts returns the attempt of the QUIC checks of a target; nil
	// means the real one.
	quicAttempts func(server netip.AddrPort) quicAttemptFunc
	// scans are the scans of the TLS and QUIC checks.
	scans
	residual residualWait
	// status shows the progress; nil shows nothing.
	status statusFunc
	// findSafeSNI finds the safe-sni when Options.SafeSNI is empty.
	findSafeSNI func(ctx context.Context) (string, error)
}

// Run probes every target and writes the report to stdout. Unless
// opts.SafeSNI is given, it first looks for the safe-sni, the server name of
// its fake packets, with measure.FindSafeSNI, and uses the server's default
// safe-sni when none verifies. The DNS and the safe-sni used and warnings go
// to stderr, and, when stderr is a terminal, a status line rewritten in
// place that shows the progress. Up to maxConcurrentTargets targets run at a
// time, except that targets at the same address run one after another: first
// the hop counts of all of them, then, per target, its QUIC checks and its
// DPI checks, each unless the scheme of the target leaves it out. It
// returns an error when the probe cannot run, for example because opts is
// invalid; the measurements do not change it. SIGINT, SIGTERM and SIGHUP,
// or cancelling ctx, stop the probe; Run then reports the targets that
// finished and returns an *InterruptedError.
//
// With opts.TryRecommended, after the report, Run waits for the residual
// blocks at the targets to clear, drops the targets where one does not,
// and runs opts.Livetest with the rules that the targets left recommend,
// each as a case that matches and requests those targets, and with
// opts.DNSArgs and --desync-safe-sni with the safe-sni used, whose error
// it returns. It runs no livetest when it was stopped, or when no case or
// no target is left.
func Run(ctx context.Context, opts Options, stdout, stderr io.Writer) error {
	dnsOpts := opts.DNS
	client := dns.NewClient(zerolog.Nop(), nil)
	return run(ctx, opts, deps{
		resolve: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return client.Resolve(ctx, host, config.IPFamilyIPv4, &dnsOpts)
		},
		openCapture: openCapture,
		openFakes:   openFakeStack,
		stagger:     defaultStagger,
		learnWait:   defaultLearnWait,
		scans:       measureScans,
		residual: residualWait{
			recheck: defaultResidualRecheck,
			limit:   defaultResidualLimit,
		},
		status: terminalStatus,
		findSafeSNI: func(ctx context.Context) (string, error) {
			return measure.FindSafeSNI(
				ctx, measure.SafeSNICandidates, measure.SafeSNITimeout)
		},
	}, stdout, stderr)
}

func run(ctx context.Context, opts Options, d deps, stdout, stderr io.Writer) error {
	targets, err := opts.targets()
	if err != nil {
		return err
	}
	names := make([]string, len(targets))
	for i, t := range targets {
		names[i] = t.String()
	}
	status := d.status
	if status == nil {
		status = noStatus
	}
	// The status is given stderr itself, to tell whether it is a
	// terminal; the lines written meanwhile go through it.
	reportProgress, lines, stopStatus := status(stderr, names)
	defer stopStatus()
	livetestStderr := stderr
	stderr = &syncWriter{w: lines}
	_, _ = fmt.Fprintf(stderr, "probe: dns: %s\n", describeDNS(opts.DNS))

	// livetest handles the signals itself, so it runs on the context given
	// to run.
	livetestCtx := ctx
	ctx, stop := stopOnSignal(ctx)
	defer stop()
	progress := func(i int) targetProgress {
		return targetProgress{report: reportProgress, target: i}
	}
	// The search holds up every target, so the status line says so.
	if opts.SafeSNI == "" {
		for i := range targets {
			progress(i).phase("safe-sni")
		}
	}
	safeSNI := chooseSafeSNI(ctx, opts.SafeSNI, d.findSafeSNI, stderr)
	if ctx.Err() != nil {
		return interruptedError(ctx)
	}

	results := make([]Result, len(targets))
	finished := make([]bool, len(targets))
	addrs := make([]netip.Addr, len(targets))

	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Go(func() {
			progress(i).phase("resolving")
			addr, note := resolveTarget(ctx, d.resolve, t)
			if note == "" {
				addrs[i] = addr
				return
			}
			if ctx.Err() == nil {
				results[i] = Result{Target: t, Addr: addr, AddrNote: note}
				finished[i] = true
				progress(i).done()
			}
		})
	}
	wg.Wait()

	p := &Prober{
		cfg:          opts.Config,
		dialTCP:      d.dialTCP,
		dialUDP:      d.dialUDP,
		stagger:      d.stagger,
		learnWait:    d.learnWait,
		sender:       newHelloSender(),
		attempts:     d.attempts,
		quicAttempts: d.quicAttempts,
		scans:        d.scans,
		residual:     d.residual,
		safeSNI:      safeSNI,
	}
	closeLearners := sync.OnceFunc(startLearners(p, d.openCapture, addrs, stderr))
	defer closeLearners()
	// The fake checks confirm their fakes in the flow capture, so they need
	// it; without it, its warning covers them.
	if p.flows != nil && d.openFakes != nil {
		p.fakes = openFakesOnce(ctx, d.openFakes, validAddrs(addrs), stderr)
	}

	slots := make(chan struct{}, maxConcurrentTargets)
	acquire := func() bool {
		select {
		case slots <- struct{}{}:
			return true
		case <-ctx.Done():
			return false
		}
	}
	probeGroup := func(group []int) {
		// The hop counts of all the targets first: the QUIC and DPI checks
		// of one can leave a residual block that would spoil the TTL scans
		// of the next.
		for _, i := range group {
			if !acquire() {
				return
			}
			progress(i).phase("hops")
			results[i] = p.Probe(ctx, targets[i], addrs[i])
			<-slots
			if ctx.Err() != nil {
				return
			}
			progress(i).phase("queued for checks")
		}
		// Then, per target, the QUIC checks before the DPI checks, whose
		// blocked ClientHellos can escalate a block.
		prevQUIC, prevTLS := "", ""
		for _, i := range group {
			t := targets[i]
			if !acquire() {
				return
			}
			if t.QUIC {
				results[i].QUIC = p.measureQUIC(
					ctx, t, addrs[i], results[i].UDP, prevQUIC, progress(i))
			}
			if ctx.Err() != nil {
				<-slots
				return
			}
			if t.HTTPS {
				results[i].DPI, results[i].Server = p.measureDPI(
					ctx, t, addrs[i], results[i].TCP, prevTLS, progress(i))
			}
			<-slots
			if ctx.Err() != nil {
				return
			}
			// prevQUIC is the last target whose QUIC Initial was blocked,
			// or that a residual block skipped or spoiled: it may still be
			// there. A clear target without one shows that it is gone.
			switch quic := results[i].QUIC; {
			case quic.Status == QUICCensored, quic.Status == QUICSkipped:
				prevQUIC = t.String()
			case quic.Status == QUICClear && quic.Server.State == StepSkipped:
				prevQUIC = t.String()
			case quic.Status == QUICClear:
				prevQUIC = ""
			}
			// prevTLS is the last target whose ClientHello was blocked, or
			// whose server check left a residual block: it may still be
			// there. A clear target without one shows that it is gone.
			switch block := results[i].DPI.Block; {
			case block.State == StepDone &&
				(block.Kind == BlockRST || block.Kind == BlockSilent || block.Kind == BlockOther):
				prevTLS = t.String()
			case block.State == StepDone && block.Kind == BlockClear &&
				results[i].Server.State == StepSkipped:
				prevTLS = t.String()
			case block.State == StepDone && block.Kind == BlockClear:
				prevTLS = ""
			}
			finished[i] = true
			progress(i).done()
		}
	}
	for _, group := range groupByAddr(addrs) {
		wg.Go(func() { probeGroup(group) })
	}
	wg.Wait()
	stopStatus()
	// The spoofdpi that livetest runs opens captures of its own.
	closeLearners()

	var report []Result
	for i, r := range results {
		if finished[i] {
			report = append(report, r)
		}
	}
	if err := WriteReport(stdout, report); err != nil {
		return err
	}
	if ctx.Err() != nil {
		return interruptedError(ctx)
	}
	if !opts.TryRecommended {
		return nil
	}

	if len(recommendedCases(report)) == 0 {
		_, _ = fmt.Fprintln(stderr, "probe: note: no recommended cases to try")
		return nil
	}
	kept := p.clearedResults(ctx, report, stderr)
	if ctx.Err() != nil {
		return interruptedError(ctx)
	}
	if len(kept) == 0 {
		_, _ = fmt.Fprintln(stderr, "probe: note: no hosts left to try")
		return nil
	}
	// Each case matches and requests only the targets left that recommend
	// its rule.
	cases := recommendedCases(kept)
	if len(cases) == 0 {
		_, _ = fmt.Fprintln(stderr, "probe: note: no recommended cases to try")
		return nil
	}
	// From here, livetest handles the signals. One that came before probe
	// stopped handling them still stops the run.
	stop()
	var interrupted *InterruptedError
	if errors.As(context.Cause(ctx), &interrupted) {
		return interrupted
	}
	// Each case's spoofdpi then uses the same safe-sni, without a search.
	commonArgs := append(slices.Clone(opts.DNSArgs), "--desync-safe-sni="+p.safeSNI)
	return opts.Livetest(livetestCtx, commonArgs, cases, stdout, livetestStderr)
}

// chooseSafeSNI returns the safe-sni to use: given, if not empty, or else
// the one find finds, or the server's default safe-sni when it finds none. It
// says which on stderr, unless ctx ended.
func chooseSafeSNI(
	ctx context.Context,
	given string,
	find func(ctx context.Context) (string, error),
	stderr io.Writer,
) string {
	if given != "" {
		_, _ = fmt.Fprintf(stderr, "probe: safe-sni: %s (given)\n", given)
		return given
	}
	name, err := find(ctx)
	switch {
	case ctx.Err() != nil:
		return ""
	case err != nil:
		fallback := config.DefaultConfig().Desync.SafeSNI
		_, _ = fmt.Fprintf(stderr,
			"probe: warning: no safe-sni candidate verified; using %s\n", fallback)
		return fallback
	}
	_, _ = fmt.Fprintf(stderr, "probe: safe-sni: %s\n", name)
	return name
}

// interruptedError returns the *InterruptedError that ended ctx, the
// context of stopOnSignal.
func interruptedError(ctx context.Context) error {
	var interrupted *InterruptedError
	if errors.As(context.Cause(ctx), &interrupted) {
		return interrupted
	}
	return &InterruptedError{}
}

// targets validates opts and returns the parsed targets, in order. An
// https:// and a quic:// value of one target make one target, in the place
// of the first. It rejects a target given twice with the same scheme, or
// both with and without one.
func (opts Options) targets() ([]Target, error) {
	switch {
	case len(opts.Hosts) == 0:
		return nil, errors.New("at least one --host is required")
	case opts.MaxTTL < 1 || opts.MaxTTL > 255:
		return nil, errors.New("--max-ttl must be from 1 to 255")
	case opts.Timeout <= 0:
		return nil, errors.New("--timeout must be positive")
	case opts.TryRecommended && opts.Livetest == nil:
		return nil, errors.New("--try-recommended: no livetest to run")
	}
	var targets []Target
	// given maps the host and port of each target to its values by
	// scheme, and index to its place in targets.
	given := map[string]livetest.HostSchemes{}
	index := map[string]int{}
	for _, h := range opts.Hosts {
		t, scheme, err := ParseTarget(h)
		if err != nil {
			return nil, fmt.Errorf("--host: %w", err)
		}
		key := livetest.JoinHost(t.Host, t.Port)
		i, ok := index[key]
		if !ok {
			given[key] = livetest.HostSchemes{}
		}
		if err := given[key].Add(scheme, h); err != nil {
			return nil, fmt.Errorf("--host: %w", err)
		}
		if !ok {
			index[key] = len(targets)
			targets = append(targets, t)
			continue
		}
		targets[i].HTTPS = targets[i].HTTPS || t.HTTPS
		targets[i].QUIC = targets[i].QUIC || t.QUIC
	}
	return targets, nil
}

// validAddrs returns the valid addresses of addrs, those of the targets
// to probe.
func validAddrs(addrs []netip.Addr) []netip.Addr {
	var valid []netip.Addr
	for _, a := range addrs {
		if a.IsValid() {
			valid = append(valid, a)
		}
	}
	return valid
}

// noCaptureReason is why a check that needs packet capture, as the fake
// and server checks do, is skipped, and noCaptureHint the advice that ends
// the warnings about a capture that does not open.
var noCaptureReason, noCaptureHint = noCaptureAdvice(runtime.GOOS)

// noCaptureAdvice returns noCaptureReason and noCaptureHint on goos: root
// opens a capture, except on Windows, where spoofdpi cannot capture
// packets yet, elevated or not.
func noCaptureAdvice(goos string) (reason, hint string) {
	if goos == "windows" {
		return "not supported on Windows yet",
			"; packet capture is not supported on Windows yet"
	}
	return "needs root", "; run as root"
}

// startLearners opens the captures the targets to probe at addrs need, one
// for SYN/ACKs, one for UDP packets and one for the TCP packets of the DPI
// checks, when there is any target to probe, and sets p's learners and
// flow watch. If a capture cannot be opened, it warns once on stderr and p
// uses none. It returns a function that closes them.
func startLearners(
	p *Prober,
	open openCaptureFunc,
	addrs []netip.Addr,
	stderr io.Writer,
) (closeAll func()) {
	servers := validAddrs(addrs)

	var closers []func()
	closeAll = func() {
		for _, c := range closers {
			c()
		}
	}
	openFor := func(kind captureKind, servers []netip.Addr) (packetSource, error) {
		if len(servers) == 0 {
			return nil, nil
		}
		return open(kind, servers)
	}
	start := func(kind captureKind, parse parseFunc, servers []netip.Addr) (*learner, error) {
		src, err := openFor(kind, servers)
		if src == nil {
			return nil, err
		}
		l := newLearner(src, parse, servers)
		closers = append(closers, l.Close)
		return l, nil
	}

	tcp, err := start(captureSynAcks, parseSynAck, servers)
	var udp *learner
	if err == nil {
		udp, err = start(captureUDP, parseUDP, servers)
	}
	var flows *capture.FlowWatch
	if err == nil {
		var src packetSource
		if src, err = openFor(captureTCPFlows, servers); src != nil {
			flows = capture.NewFlowWatch(src)
			closers = append(closers, flows.Close)
		}
	}
	if err != nil {
		closeAll()
		closers = nil
		_, _ = fmt.Fprintf(
			stderr,
			"probe: warning: packet capture unavailable (%v); learned hop counts, "+
				"the silent DPI position, and the fake and server checks are "+
				"skipped%s\n",
			err,
			noCaptureHint,
		)
		return closeAll
	}
	p.tcpLearner, p.udpLearner, p.flows = tcp, udp, flows
	return closeAll
}

// openFakesOnce returns the function that opens the fake stack with open,
// for connections to servers, the first time it is called, and returns it
// or why there is none. If it cannot be opened, it warns once on stderr.
func openFakesOnce(
	ctx context.Context,
	open openFakesFunc,
	servers []netip.Addr,
	stderr io.Writer,
) func() (fakeStack, string) {
	return sync.OnceValues(func() (fakeStack, string) {
		stack, err := open(ctx, servers)
		if err == nil {
			return stack, ""
		}
		// The flow capture opened, so root can help only when the fake
		// stack's own capture did not.
		reason, hint := "fake packets unavailable", ""
		if errors.Is(err, errFakeCapture) {
			reason, hint = noCaptureReason, noCaptureHint
		}
		if ctx.Err() == nil {
			_, _ = fmt.Fprintf(
				stderr,
				"probe: warning: fake packets unavailable (%v); "+
					"the fake and server checks are skipped%s\n",
				err,
				hint,
			)
		}
		return nil, reason
	})
}

// syncWriter serializes the writes of concurrent targets.
type syncWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (w *syncWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.w.Write(p)
}

// Config sets how hard a Prober tries.
type Config struct {
	// MaxTTL is the highest TTL tried, 1 to 255.
	MaxTTL int
	// Timeout bounds each connection attempt, each wait for a UDP reply,
	// and each wait for an answer in the DPI checks.
	Timeout time.Duration
}

// Prober measures hop counts to targets, and runs the DPI checks.
type Prober struct {
	cfg     Config
	dialTCP dialFunc
	dialUDP dialFunc
	// tcpLearner and udpLearner are nil when packet capture is
	// unavailable.
	tcpLearner *learner
	udpLearner *learner
	// flows is nil when packet capture is unavailable.
	flows     *capture.FlowWatch
	stagger   time.Duration
	learnWait time.Duration

	// sender sends the ClientHellos of the DPI checks.
	sender helloSender
	// fakes returns the stack the fake and server checks send fake
	// packets with, opened on first use, or why there is none. It is nil
	// when packet capture is unavailable.
	fakes func() (fakeStack, string)
	// attempts returns the attempts of the DPI checks of a target; nil
	// means dpiAttempts.
	attempts func(server netip.AddrPort, host string) attemptFunc
	// quicAttempts returns the attempt of the QUIC checks of a target; nil
	// means quicAttempt.
	quicAttempts func(server netip.AddrPort) quicAttemptFunc
	scans
	residual residualWait
	// safeSNI is the server name of the fake ClientHellos and Initials.
	safeSNI string
}

// scanTLSFunc, locateFunc, waitTLSFunc, scanQUICFunc and waitQUICFunc are
// the scans of measure the TLS and QUIC checks run.
type (
	scanTLSFunc func(
		ctx context.Context,
		cfg measure.Config,
		server netip.AddrPort,
		host string,
		residual bool,
	) (measure.TLSCensorship, bool)
	locateFunc func(
		ctx context.Context,
		cfg measure.Config,
		server netip.AddrPort,
		host string,
		c measure.TLSCensorship,
		hops int,
		watch *capture.FlowWatch,
	) (measure.DPILocation, bool)
	waitTLSFunc func(
		ctx context.Context,
		cfg measure.Config,
		server netip.AddrPort,
	) (measure.TLSAnswer, time.Duration, bool)
	scanQUICFunc func(
		ctx context.Context,
		cfg measure.Config,
		server netip.AddrPort,
		host string,
		residual bool,
	) (measure.QUICCensorship, bool)
	waitQUICFunc func(
		ctx context.Context,
		cfg measure.Config,
		server netip.AddrPort,
	) (measure.QUICAnswer, time.Duration, bool)
)

// scans are the scans of measure the TLS and QUIC checks run; tests
// replace them.
type scans struct {
	scanTLS  scanTLSFunc
	locate   locateFunc
	waitTLS  waitTLSFunc
	scanQUIC scanQUICFunc
	waitQUIC waitQUICFunc
}

// measureScans are measure's own scans.
var measureScans = scans{
	scanTLS:  measure.ScanTLSCensorship,
	locate:   measure.ScanDPILocation,
	waitTLS:  measure.WaitTLSResidual,
	scanQUIC: measure.ScanQUICCensorship,
	waitQUIC: measure.WaitQUICResidual,
}

// measureConfig is the configuration of p's measurements, without steps
// or waits to report.
func (p *Prober) measureConfig() measure.Config {
	return measure.Config{
		Timeout: p.cfg.Timeout,
		DialTCP: p.dialTCP,
		DialUDP: p.dialUDP,
		MaxTTL:  p.cfg.MaxTTL,
		Stagger: p.stagger,
		Recheck: p.residual.recheck,
		Limit:   p.residual.limit,
	}
}

// Probe measures the TCP and UDP hop counts of t at addr, an IPv4 address
// of t.Host, on t.Port. The TCP and UDP measurements run concurrently.
func (p *Prober) Probe(ctx context.Context, t Target, addr netip.Addr) Result {
	r := Result{Target: t, Addr: addr}
	var wg sync.WaitGroup
	wg.Go(func() {
		r.TCP, r.TCPLearned = p.measureTCP(ctx, t.addrPort(addr))
	})
	wg.Go(func() {
		r.UDP, r.UDPLearned = p.measureUDP(ctx, t.addrPort(addr))
	})
	wg.Wait()
	return r
}

// measureDPI runs the DPI checks of t at addr, an IPv4 address of t.Host,
// on t.Port, then the server check. tcp is the TCP hop count measured.
// prev names the target checked before at the same address, if any.
func (p *Prober) measureDPI(
	ctx context.Context,
	t Target,
	addr netip.Addr,
	tcp TCPResult,
	prev string,
	progress targetProgress,
) (DPIResult, ServerResult) {
	server := t.addrPort(addr)
	attempts := p.attempts
	if attempts == nil {
		attempts = p.dpiAttempts
	}
	cfg := p.measureConfig()
	cfg.Step = func(name string) { progress.phase("dpi " + name) }
	cfg.Waiting = progress.residualWaiting
	r := dpiRunner{
		cfg:          cfg,
		addr:         server,
		host:         t.Host,
		hops:         dpiHops(tcp, p.cfg.MaxTTL),
		hopsMeasured: tcp.Status == TCPMeasured,
		reachedTCP:   tcp.Status == TCPMeasured || tcp.Status == TCPAboveMax,
		attempt:      attempts(server, t.Host),
		scanTLS:      p.scanTLS,
		locate:       p.locate,
		fakesReady: func() string {
			_, reason := p.fakeStack()
			return reason
		},
		canWatch: p.flows != nil,
		flows:    p.flows,
		progress: progress,
	}
	res := r.run(ctx, prev)
	return res, r.server(ctx, &res)
}

// fakeStack returns the stack fake packets are sent with, or why there is
// none.
func (p *Prober) fakeStack() (fakeStack, string) {
	if p.fakes == nil {
		return nil, noCaptureReason
	}
	return p.fakes()
}

// dpiHops is the hop count the position check scans up to: the TCP hop
// count, or the maximum TTL when it is not known.
func dpiHops(tcp TCPResult, maxTTL int) int {
	if tcp.Status == TCPMeasured {
		return tcp.Hops
	}
	return maxTTL
}

// resolveFunc returns the addresses of host.
type resolveFunc func(ctx context.Context, host string) ([]netip.Addr, error)

// resolveTarget returns the address to probe t at: the first IPv4 address
// of its host. note says why there is none to probe; addr is then
// invalid.
func resolveTarget(
	ctx context.Context,
	resolve resolveFunc,
	t Target,
) (addr netip.Addr, note string) {
	addrs, err := resolve(ctx, t.Host)
	if err != nil {
		return netip.Addr{}, "resolve: " + err.Error()
	}
	for _, a := range addrs {
		if a = a.Unmap(); a.Is4() {
			return a, ""
		}
	}
	return netip.Addr{}, "no IPv4 address"
}

// groupByAddr groups the indexes of addrs by address, in order, skipping
// invalid addresses. Targets at the same address are probed one after
// another, so that their probes do not mix in the server's or the
// network's view, nor in the SYN/ACKs captured from it.
func groupByAddr(addrs []netip.Addr) [][]int {
	var groups [][]int
	index := map[netip.Addr]int{}
	for i, a := range addrs {
		if !a.IsValid() {
			continue
		}
		g, ok := index[a]
		if !ok {
			g = len(groups)
			index[a] = g
			groups = append(groups, nil)
		}
		groups[g] = append(groups[g], i)
	}
	return groups
}

// InterruptedError reports that a probe was stopped before it finished.
type InterruptedError struct {
	// Signal is the signal that stopped the probe, or nil if its context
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
