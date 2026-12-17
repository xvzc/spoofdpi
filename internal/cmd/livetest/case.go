package livetest

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/xvzc/spoofdpi/internal/config"
)

// baselineID is the ID of the baseline case.
const baselineID = "default"

// childLogLevel is the log level spoofdpi runs with, so that its log
// always has the messages the livetest command reads.
const childLogLevel = "debug"

// testCase is a case to run.
type testCase struct {
	// id names the case in the results: baselineID, or the position of
	// the case among the cases given, from 1.
	id string
	// name is the name the case's rule gives, if any.
	name string
	// rule is the --desync-rule value spoofdpi runs with for the case;
	// empty for the baseline.
	rule string
	// targets are the sites the case requests, with the protocols of each.
	targets []target
}

// spoofdpiArgs returns the command line spoofdpi runs with for c: the
// options livetest controls, opts.CommonArgs, then the case's rule. The
// explicit "serve" keeps spoofdpi on the server command whatever the
// options are, and --clean keeps a config file from changing the results.
func spoofdpiArgs(opts Options, c testCase) []string {
	var rules []string
	if c.rule != "" {
		rules = []string{c.rule}
	}
	return append([]string{"serve"}, serverArgs(opts.listen, opts.CommonArgs, rules)...)
}

// serverArgs returns the arguments of the server command, without its
// name, that run it on listen with commonArgs and a --desync-rule for each
// of rules.
func serverArgs(listen string, commonArgs, rules []string) []string {
	args := []string{
		"--no-tui",
		"--log-level", childLogLevel,
		"--app-mode", "socks5",
		"--listen-addr", listen,
		"--auto-configure-network=false",
		"--clean",
	}
	args = append(args, commonArgs...)
	for _, rule := range rules {
		args = append(args, "--desync-rule="+rule)
	}
	return args
}

// checkListenAddr is the address in the arguments ruleNames checks. It is
// never listened on.
const checkListenAddr = "127.0.0.1:1"

// ruleNames checks commonArgs and rules as the server reads them, all the
// rules in one command line, and returns the name of each rule, "" for one
// without a name. Its errors name a rule as the server does, as
// --desync-rule[0] for the first.
func ruleNames(ctx context.Context, commonArgs, rules []string) ([]string, error) {
	cfg, err := config.LoadArgs(ctx, serverArgs(checkListenAddr, commonArgs, rules))
	if err != nil {
		return nil, err
	}
	// A rule is in the rules of every kind of flow it sets options of,
	// and every rule sets some.
	kinds := [][]config.Rule[config.DesyncPatch]{
		cfg.Rules.TLS, cfg.Rules.QUIC, cfg.Rules.UDP,
	}
	names := make([]string, len(rules))
	for j := range rules {
		origin := fmt.Sprintf("--desync-rule[%d]", j)
		for _, kind := range kinds {
			i := slices.IndexFunc(kind, func(r config.Rule[config.DesyncPatch]) bool {
				return r.Origin == origin
			})
			if i >= 0 {
				names[j] = kind[i].Name
				break
			}
		}
	}
	return names, nil
}

var (
	// errExitedEarly reports that spoofdpi exited before its server
	// started.
	errExitedEarly = errors.New("spoofdpi exited before starting")
	// errStartTimeout reports that spoofdpi did not start in time.
	errStartTimeout = errors.New("spoofdpi did not start in time")
)

// runCase starts spoofdpi for c, requests the targets of c through it, and
// stops it.
func runCase(ctx context.Context, opts Options, c testCase) ([]result, error) {
	logPath := ""
	logOut := io.Discard
	if opts.OutDir != "" {
		logPath = filepath.Join(opts.OutDir, c.id+".log")
		logFile, err := os.Create(logPath)
		if err != nil {
			return nil, err
		}
		defer func() { _ = logFile.Close() }()
		logOut = logFile
	}
	seeLog := ""
	if logPath != "" {
		seeLog = fmt.Sprintf(" (see %s)", logPath)
	}

	cmd := exec.Command(opts.Bin, spoofdpiArgs(opts, c)...)
	cmd.SysProcAttr = spoofdpiProcAttr()
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	cmd.Stderr = cmd.Stdout

	// The full command line is the first line of the log, for debugging.
	_, _ = fmt.Fprintln(logOut, strings.Join(cmd.Args, " "))
	if err := cmd.Start(); err != nil {
		return nil, err
	}

	started := make(chan struct{})
	scanDone := make(chan struct{})
	var stats logStats
	go func() {
		stats = scanLog(out, logOut, started)
		close(scanDone)
	}()

	results, err := requestAll(ctx, opts, c, started, scanDone)

	// Interrupt spoofdpi and wait for it to exit, killing it after grace,
	// or at once when it cannot be interrupted. The log is read to the end
	// before Wait, which closes the pipe.
	grace := opts.stopGrace
	if grace == 0 {
		grace = defaultStopGrace
	}
	var interruptErr error
	select {
	case <-scanDone:
		// The output ends when spoofdpi exits, so it is not interrupted:
		// on Windows, the CTRL_BREAK_EVENT of a group that is gone may
		// reach the whole console, livetest included. The kill does
		// nothing to a process that has exited, and ends one that closed
		// its output but runs on.
		_ = cmd.Process.Kill()
	default:
		interruptErr = interruptProcess(cmd.Process)
		// A process that has exited since needs no interrupt and no kill.
		if errors.Is(interruptErr, os.ErrProcessDone) {
			interruptErr = nil
		}
		if interruptErr != nil {
			_ = cmd.Process.Kill()
		}
	}
	select {
	case <-scanDone:
	case <-time.After(grace):
		_ = cmd.Process.Kill()
		<-scanDone
	}
	_ = cmd.Wait()
	if interruptErr != nil {
		_, _ = fmt.Fprintf(logOut, "livetest: interrupt failed, killed spoofdpi: %v\n",
			interruptErr)
	}

	switch {
	case errors.Is(err, errExitedEarly):
		return nil, fmt.Errorf("%w%s: %s", err, seeLog, stats.last)
	case errors.Is(err, errStartTimeout):
		return nil, fmt.Errorf("spoofdpi did not start within %s%s",
			opts.startTimeout, seeLog)
	}
	for i := range results {
		results[i].warns = stats.warns
		results[i].errs = stats.errs
	}
	return results, err
}

// requestAll waits for spoofdpi to start, then requests each target of c
// through it over HTTPS and checks it over QUIC, as the target says, all at
// the same time and the tries of each one after another. scanDone is
// closed when spoofdpi's output ends. If ctx is cancelled, it returns the
// results so far, in the order of the targets, without the targets that
// have none.
func requestAll(
	ctx context.Context,
	opts Options,
	c testCase,
	started, scanDone <-chan struct{},
) ([]result, error) {
	select {
	case <-started:
	case <-scanDone:
		return nil, errExitedEarly
	case <-time.After(opts.startTimeout):
		return nil, errStartTimeout
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	perTarget := make([]result, len(c.targets))
	var wg sync.WaitGroup
	for i, t := range c.targets {
		perTarget[i] = result{caseID: c.id, caseName: c.name, site: t.site}
		if t.https {
			wg.Go(func() { perTarget[i].https = requestURL(ctx, opts, t.site.url()) })
		}
		if t.quic {
			wg.Go(func() { perTarget[i].quic = checkQUIC(ctx, opts, t.site) })
		}
	}
	wg.Wait()

	results := make([]result, 0, len(perTarget))
	for _, res := range perTarget {
		if res.https.tries > 0 || res.quic.tries > 0 {
			results = append(results, res)
		}
	}
	return results, ctx.Err()
}

// requestURL requests u opts.Repeat times, one after another. A request
// cut short by cancelling ctx is not counted, and no more are sent.
func requestURL(ctx context.Context, opts Options, u string) tally {
	var t tally
	for range opts.Repeat {
		o := request(ctx, opts, u)
		if ctx.Err() != nil {
			break
		}
		t.count(o.code())
	}
	return t
}

// logStats summarizes a spoofdpi log.
type logStats struct {
	// warns and errs count the warnings and errors logged after the server
	// started, so that startup messages do not count.
	warns, errs int
	last        string
}

var ansiRE = regexp.MustCompile(`\x1b\[[0-9;]*m`)

// startedMsg matches the message spoofdpi logs once its server started
// (internal/cmd/serve/server.go).
const startedMsg = "server started"

// scanLog copies spoofdpi's output to w without color codes, closes started
// once spoofdpi reports that its server started, and counts the warnings and
// errors after that.
func scanLog(r io.Reader, w io.Writer, started chan<- struct{}) logStats {
	var stats logStats
	isStarted := false

	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := ansiRE.ReplaceAllString(sc.Text(), "")
		_, _ = fmt.Fprintln(w, line)
		if strings.TrimSpace(line) != "" {
			stats.last = line
		}

		switch {
		case !isStarted:
		case strings.HasPrefix(line, "WRN"):
			stats.warns++
		case strings.HasPrefix(line, "ERR"), strings.HasPrefix(line, "FTL"):
			stats.errs++
		}
		if !isStarted && strings.Contains(line, startedMsg) {
			isStarted = true
			close(started)
		}
	}
	if err := sc.Err(); err != nil && !errors.Is(err, os.ErrClosed) {
		stats.last = err.Error()
	}
	return stats
}
