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
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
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
	// args are the spoofdpi options of the case, without those the filter
	// drops.
	args []string
	// ignored describes each argument dropped from the case's arguments.
	ignored []string
	// sites are the sites the case requests, in the order of the run's
	// sites; nil means every site of the run.
	sites []site
}

// testCases returns the cases to run: the baseline, which runs spoofdpi
// with its defaults, first, then one case per element of argsList, in
// order, numbered from 1, without the arguments filter drops.
func testCases(argsList [][]string, filter argFilter) []testCase {
	cases := []testCase{{id: baselineID}}
	for i, args := range argsList {
		tc := testCase{id: strconv.Itoa(i + 1)}
		tc.args, tc.ignored = filter.filter(args)
		cases = append(cases, tc)
	}
	return cases
}

// spoofdpiArgs returns the command line spoofdpi runs with for c: the
// options livetest controls, opts.CommonArgs without the flags c.args set,
// then c.args, so that the case's own options replace the common ones.
// The explicit "serve" keeps spoofdpi on the server command whatever the
// options are, and --clean keeps a config file from changing the results.
func spoofdpiArgs(opts Options, c testCase) []string {
	args := []string{
		"serve",
		"--no-tui",
		"--log-level", childLogLevel,
		"--app-mode", "socks5",
		"--listen-addr", opts.listen,
		"--auto-configure-network=false",
		"--clean",
	}
	common := newArgFilter(opts.CaseFlags).without(opts.CommonArgs, c.args)
	return slices.Concat(args, common, c.args)
}

var (
	// errExitedEarly reports that spoofdpi exited before its server
	// started.
	errExitedEarly = errors.New("spoofdpi exited before starting")
	// errStartTimeout reports that spoofdpi did not start in time.
	errStartTimeout = errors.New("spoofdpi did not start in time")
)

// runCase starts spoofdpi for c, requests every site of sites through it,
// checks over QUIC each one in quicSites, and stops it.
func runCase(
	ctx context.Context,
	opts Options,
	c testCase,
	sites []site,
	quicSites map[site]bool,
) ([]result, error) {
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

	results, err := requestAll(ctx, opts, c, sites, quicSites, started, scanDone)

	// Interrupt spoofdpi and wait for it to exit. The log is read to the
	// end before Wait, which closes the pipe.
	grace := opts.stopGrace
	if grace == 0 {
		grace = defaultStopGrace
	}
	_ = cmd.Process.Signal(syscall.SIGINT)
	select {
	case <-scanDone:
	case <-time.After(grace):
		_ = cmd.Process.Kill()
		<-scanDone
	}
	_ = cmd.Wait()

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

// requestAll waits for spoofdpi to start, then requests every site of
// sites through it for c, and checks over QUIC each one in quicSites, all
// at the same time and the tries of each one after another. scanDone is
// closed when spoofdpi's output ends. If ctx is cancelled, it returns the
// results so far, in the order of sites, without the sites that have none.
func requestAll(
	ctx context.Context,
	opts Options,
	c testCase,
	sites []site,
	quicSites map[site]bool,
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

	perSite := make([]result, len(sites))
	var wg sync.WaitGroup
	for i, s := range sites {
		perSite[i] = result{caseID: c.id, site: s}
		wg.Go(func() { perSite[i].https = requestURL(ctx, opts, s.url()) })
		if quicSites[s] {
			wg.Go(func() { perSite[i].quic = checkQUIC(ctx, opts, s) })
		}
	}
	wg.Wait()

	results := make([]result, 0, len(perSite))
	for _, res := range perSite {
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
