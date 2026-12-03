package livetest

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOptionsCases(t *testing.T) {
	valid := func() Options {
		return Options{
			URLs: []string{"https://a/"}, Tries: 1, Timeout: time.Second,
			StartTimeout: time.Second, Mode: "http", UserAgent: "ua",
			Listen: "127.0.0.1:18080", CaseFlags: testCaseFlags,
		}
	}

	cases, err := valid().cases()
	require.NoError(t, err)
	assert.Equal(t, []testCase{{label: "config", baseline: true}}, cases)

	opts := valid()
	opts.Adds = []string{"--desync-tls-disorder"}
	cases, err = opts.cases()
	require.NoError(t, err)
	require.Len(t, cases, 2)
	assert.True(t, cases[0].baseline, "baseline runs first")
	assert.Equal(t, "add-1", cases[1].label)

	opts.NoBaseline = true
	cases, err = opts.cases()
	require.NoError(t, err)
	require.Len(t, cases, 1)
	assert.Equal(t, "add-1", cases[0].label)

	for name, change := range map[string]func(*Options){
		"no url":             func(o *Options) { o.URLs = nil },
		"zero tries":         func(o *Options) { o.Tries = 0 },
		"zero timeout":       func(o *Options) { o.Timeout = 0 },
		"zero start timeout": func(o *Options) { o.StartTimeout = 0 },
		"tun mode":           func(o *Options) { o.Mode = "tun" },
		"nothing to run":     func(o *Options) { o.NoBaseline = true },
		"empty user agent":   func(o *Options) { o.UserAgent = "" },
		"no case flags":      func(o *Options) { o.CaseFlags = CaseFlags{} },
		"bad url":            func(o *Options) { o.URLs = []string{"example.com"} },
		"bad listen":         func(o *Options) { o.Listen = "foo" },
		"missing config":     func(o *Options) { o.Config = "/nonexistent/spoofdpi.toml" },
	} {
		t.Run(name, func(t *testing.T) {
			opts := valid()
			change(&opts)
			_, err := opts.cases()
			assert.Error(t, err)
		})
	}
}

// fakeSpoofdpi writes a script that stands in for spoofdpi: it logs its
// arguments, the given config line and that its server started, then waits
// to be stopped.
func fakeSpoofdpi(t *testing.T, configLine string) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "spoofdpi")
	script := "#!/bin/sh\n" +
		"echo \"args: $*\"\n" +
		"echo '" + configLine + "'\n" +
		"echo 'WRN warmup'\n" +
		"echo 'INF server started on test'\n" +
		"echo 'WRN after start'\n" +
		"exec sleep 30\n"
	require.NoError(t, os.WriteFile(bin, []byte(script), 0o755))
	return bin
}

// fakeProxy answers every request itself, failing those for fail.test. It
// checks that each request has the User-Agent wantUA.
func fakeProxy(t *testing.T, wantUA string) string {
	t.Helper()
	proxy := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if got := r.Header.Get("User-Agent"); got != wantUA {
				t.Errorf("User-Agent = %q, want %q", got, wantUA)
			}
			if r.URL.Host == "fail.test" {
				hj, ok := w.(http.Hijacker)
				if !ok {
					t.Error("response writer is not a hijacker")
					return
				}
				conn, _, err := hj.Hijack()
				if err != nil {
					t.Error(err)
					return
				}
				_ = conn.Close()
				return
			}
			w.WriteHeader(http.StatusNoContent)
		}),
	)
	t.Cleanup(proxy.Close)
	return strings.TrimPrefix(proxy.URL, "http://")
}

func testOptions(bin, listen string) Options {
	return Options{
		Bin:          bin,
		URLs:         []string{"http://ok.test/"},
		Tries:        2,
		Timeout:      5 * time.Second,
		StartTimeout: 10 * time.Second,
		Mode:         "http",
		Listen:       listen,
		CaseFlags:    testCaseFlags,
		UserAgent:    DefaultUserAgent,
	}
}

// TestRun runs the whole flow without a network: the "spoofdpi" binary is
// a script that only logs that it started, and the address it would listen
// on is a local HTTP proxy that answers every request itself.
func TestRun(t *testing.T) {
	bin := fakeSpoofdpi(t, "INF loaded config file; dir=/home/u/spoofdpi.toml")
	outDir := filepath.Join(t.TempDir(), "logs")
	opts := testOptions(bin, fakeProxy(t, DefaultUserAgent))
	opts.URLs = []string{"http://ok.test/", "http://fail.test/"}
	opts.Adds = []string{
		"label:a, --desync-tls-fake-stutter 1",
		"--desync-tls-fake-preflight-data 0x16,0x03",
	}
	opts.OutDir = outDir

	var stdout, stderr bytes.Buffer
	start := time.Now()
	require.NoError(t, Run(context.Background(), opts, &stdout, &stderr), stderr.String())
	assert.Less(
		t,
		time.Since(start),
		20*time.Second,
		"spoofdpi is stopped after each case",
	)

	report := stdout.String()
	assert.True(t,
		strings.HasPrefix(report, "baseline config: /home/u/spoofdpi.toml\n"), report)
	for _, want := range []string{
		"config  ", "a  ", "add-2  ", "http://ok.test/", "2/2", "204x2", "0/2",
		"logs: " + outDir + "/<case>.log",
	} {
		assert.Contains(t, report, want)
	}
	assert.Regexp(t, `(?m)^a\s+http://ok\.test/\s+2/2\s+204x2\s+1\s+0$`, report,
		"only the warning after the start counts")

	progress := stderr.String()
	iConfig := strings.Index(progress, "livetest: case config: ")
	iA := strings.Index(progress, "livetest: case a: ")
	iAdd2 := strings.Index(progress, "livetest: case add-2: ")
	require.True(t, iConfig >= 0 && iA >= 0 && iAdd2 >= 0, progress)
	assert.Less(t, iConfig, iA, "baseline runs first")
	assert.Less(t, iA, iAdd2, "cases run in --add order")

	log := readLog(t, outDir, "config")
	assert.Contains(t, log, "args: serve --no-tui ")
	assert.Contains(t, log, "--auto-configure-network=false")
	assert.NotContains(t, log, "--clean", "baseline loads the user's config")

	log = readLog(t, outDir, "a")
	assert.Contains(t, log, "args: serve --no-tui ")
	assert.Contains(
		t,
		log,
		"--auto-configure-network=false --clean --desync-tls-fake-stutter 1",
	)

	log = readLog(t, outDir, "add-2")
	assert.Contains(t, log, "--clean --desync-tls-fake-preflight-data 0x16,0x03")
}

func readLog(t *testing.T, dir, label string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, label+".log"))
	require.NoError(t, err)
	return string(b)
}

func TestRun_NoBaselineWithConfig(t *testing.T) {
	bin := fakeSpoofdpi(t, "INF loaded config file; dir=/x.toml")
	outDir := filepath.Join(t.TempDir(), "logs")
	opts := testOptions(bin, fakeProxy(t, DefaultUserAgent))
	opts.Adds = []string{"label:a, --desync-tls-disorder"}
	opts.NoBaseline = true
	opts.Config = filepath.Join(t.TempDir(), "spoofdpi.toml")
	require.NoError(t, os.WriteFile(opts.Config, nil, 0o644))
	opts.OutDir = outDir

	var stdout, stderr bytes.Buffer
	require.NoError(t, Run(context.Background(), opts, &stdout, &stderr), stderr.String())

	assert.NotContains(t, stdout.String(), "baseline config")
	assert.NotContains(t, stderr.String(), "case config:")
	assert.NoFileExists(t, filepath.Join(outDir, "config.log"))
	log := readLog(t, outDir, "a")
	assert.Contains(t, log, "--config "+opts.Config+" --desync-tls-disorder")
	assert.NotContains(t, log, "--clean")
}

func TestRun_NoOutWritesNoLogs(t *testing.T) {
	bin := fakeSpoofdpi(t, "WRN config file not found")
	opts := testOptions(bin, fakeProxy(t, DefaultUserAgent))

	wd := t.TempDir()
	t.Chdir(wd)

	var stdout, stderr bytes.Buffer
	require.NoError(t, Run(context.Background(), opts, &stdout, &stderr), stderr.String())

	assert.True(
		t,
		strings.HasPrefix(
			stdout.String(),
			"baseline config: none (defaults)\n",
		),
		stdout.String(),
	)
	assert.NotContains(t, stdout.String(), "logs:")
	entries, err := os.ReadDir(wd)
	require.NoError(t, err)
	assert.Empty(t, entries, "no log files without --out")
}

func TestRun_SpoofdpiExitsEarly(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "spoofdpi")
	require.NoError(
		t,
		os.WriteFile(bin, []byte("#!/bin/sh\necho 'FTL bad flag'\nexit 1\n"), 0o755),
	)

	var stdout, stderr bytes.Buffer
	err := Run(context.Background(), testOptions(bin, "127.0.0.1:1"), &stdout, &stderr)
	require.NoError(t, err, "a failed case is reported, not fatal")
	assert.Contains(t, stderr.String(), "exited before starting")
	assert.Contains(t, stderr.String(), "FTL bad flag")
}

func TestRun_IgnoredFlagsAreWarnedAndDropped(t *testing.T) {
	bin := fakeSpoofdpi(t, "WRN config file not found")
	outDir := filepath.Join(t.TempDir(), "logs")
	opts := testOptions(bin, fakeProxy(t, DefaultUserAgent))
	opts.NoBaseline = true
	opts.OutDir = outDir
	opts.Adds = []string{
		"label:x, --config /tmp/a -c /tmp/b --log-level=info --tsl-typo --desync-tls-fake-stutter 1",
	}

	var stdout, stderr bytes.Buffer
	require.NoError(t, Run(context.Background(), opts, &stdout, &stderr), stderr.String())

	progress := stderr.String()
	for _, want := range []string{
		`livetest: case "x": ignored --config /tmp/a (set by livetest)`,
		`livetest: case "x": ignored -c /tmp/b (set by livetest)`,
		`livetest: case "x": ignored --log-level=info (set by livetest)`,
		`livetest: case "x": ignored unknown flag --tsl-typo`,
	} {
		assert.Contains(t, progress, want+"\n")
	}
	assert.Less(t,
		strings.Index(progress, "ignored"), strings.Index(progress, "livetest: case x: "),
		"warnings come before the case runs")

	log := readLog(t, outDir, "x")
	assert.Contains(
		t,
		log,
		"--auto-configure-network=false --clean --desync-tls-fake-stutter 1\n",
	)
	for _, dropped := range []string{"/tmp/a", "/tmp/b", "=info", "--tsl-typo"} {
		assert.NotContains(t, log, dropped)
	}
	assert.Contains(t, stdout.String(), "2/2")
}

func TestRun_UserAgent(t *testing.T) {
	bin := fakeSpoofdpi(t, "WRN config file not found")
	opts := testOptions(bin, fakeProxy(t, "foo"))
	opts.UserAgent = "foo"

	var stdout, stderr bytes.Buffer
	require.NoError(t, Run(context.Background(), opts, &stdout, &stderr), stderr.String())
	assert.Contains(t, stdout.String(), "2/2")
}

func TestRun_CannotCreateOut(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(file, nil, 0o644))
	opts := testOptions("/nonexistent", "127.0.0.1:1")
	opts.OutDir = filepath.Join(file, "logs")

	var stdout, stderr bytes.Buffer
	assert.Error(t, Run(context.Background(), opts, &stdout, &stderr))
}

// TestImportIsolation keeps livetest independent of the server: it runs
// spoofdpi as a separate process instead.
func TestImportIsolation(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go command not found")
	}
	out, err := exec.Command(goBin, "list", "-deps", ".").Output()
	require.NoError(t, err)

	deps := strings.Fields(string(out))
	for _, pkg := range []string{"internal/config", "internal/proxy", "internal/desync"} {
		for _, dep := range deps {
			assert.False(t,
				strings.HasPrefix(dep, "github.com/xvzc/spoofdpi/"+pkg),
				"livetest imports %s", dep)
		}
	}
	assert.Contains(t, deps, "github.com/xvzc/spoofdpi/internal/cmd/livetest")
}

// writeScript writes a shell script that stands in for spoofdpi.
func writeScript(t *testing.T, body string) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "spoofdpi")
	require.NoError(t, os.WriteFile(bin, []byte("#!/bin/sh\n"+body), 0o755))
	return bin
}

// newProxy starts a local HTTP proxy with handler and returns its address
// and the number of connections it accepted.
func newProxy(t *testing.T, handler http.HandlerFunc) (string, *atomic.Int64) {
	t.Helper()
	conns := &atomic.Int64{}
	proxy := httptest.NewUnstartedServer(handler)
	proxy.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			conns.Add(1)
		}
	}
	proxy.Start()
	t.Cleanup(proxy.Close)
	return strings.TrimPrefix(proxy.URL, "http://"), conns
}

func TestRun_StartTimeout(t *testing.T) {
	bin := writeScript(t, "echo 'INF starting'\nexec sleep 30\n")
	opts := testOptions(bin, "127.0.0.1:1")
	opts.StartTimeout = 200 * time.Millisecond

	var stdout, stderr bytes.Buffer
	start := time.Now()
	require.NoError(t, Run(context.Background(), opts, &stdout, &stderr))
	assert.Less(t, time.Since(start), 5*time.Second)
	assert.Contains(t, stderr.String(), "spoofdpi did not start within 200ms")
}

func TestRun_KillsAfterGracePeriod(t *testing.T) {
	// The script, and the sleep it becomes, ignore SIGINT.
	bin := writeScript(t, "trap '' INT\necho 'INF server started'\nexec sleep 30\n")
	opts := testOptions(bin, fakeProxy(t, DefaultUserAgent))
	opts.stopGrace = 200 * time.Millisecond

	var stdout, stderr bytes.Buffer
	start := time.Now()
	require.NoError(t, Run(context.Background(), opts, &stdout, &stderr), stderr.String())
	assert.Less(t, time.Since(start), 5*time.Second, "spoofdpi is killed")
	assert.Contains(t, stdout.String(), "2/2")
}

func TestRun_CancelMidCase(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var requests atomic.Int64
	listen, _ := newProxy(t, func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) == 1 {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		// Interrupt during the second request, and hold it until the
		// client gives up.
		cancel()
		<-r.Context().Done()
	})

	bin := fakeSpoofdpi(t, "WRN config file not found")
	opts := testOptions(bin, listen)
	opts.Tries = 3
	opts.URLs = []string{"http://ok.test/", "http://next.test/"}
	opts.NoBaseline = true
	opts.Adds = []string{
		"label:a, --desync-tls-disorder",
		"label:b, --desync-tls-disorder",
	}

	var stdout, stderr bytes.Buffer
	err := Run(ctx, opts, &stdout, &stderr)

	var interrupted *InterruptedError
	require.ErrorAs(t, err, &interrupted)
	assert.Equal(t, 130, interrupted.ExitStatus())

	report := stdout.String()
	assert.Regexp(t, `(?m)^a\s+http://ok\.test/\s+1/1\s+204\s+1\s+0$`, report,
		"the interrupted request is not counted")
	assert.NotContains(t, report, "next.test", "a URL without results has no row")
	assert.NotContains(t, stderr.String(), "livetest: case b:", "later cases do not run")
}

func TestRun_CancelBeforeStart(t *testing.T) {
	bin := writeScript(t, "exec sleep 30\n")
	opts := testOptions(bin, "127.0.0.1:1")
	opts.NoBaseline = true
	opts.Adds = []string{"label:a, --desync-tls-disorder"}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	time.AfterFunc(100*time.Millisecond, cancel)

	var stdout, stderr bytes.Buffer
	err := Run(ctx, opts, &stdout, &stderr)

	var interrupted *InterruptedError
	require.ErrorAs(t, err, &interrupted)
	assert.Equal(t, "CASE  URL  OK  OUTCOMES  WARN  ERR\n", stdout.String(),
		"the report has no rows")
}

func TestInterruptedError_ExitStatus(t *testing.T) {
	for sig, want := range map[os.Signal]int{
		syscall.SIGINT:  130,
		syscall.SIGTERM: 143,
		syscall.SIGHUP:  129,
		nil:             130,
	} {
		assert.Equal(t, want, (&InterruptedError{Signal: sig}).ExitStatus(), sig)
	}
}

func TestStopOnSignal(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGHUP} {
		t.Run(sig.String(), func(t *testing.T) {
			if signal.Ignored(sig) {
				t.Skip("the test process ignores the signal")
			}
			ctx, stop := stopOnSignal(context.Background())
			defer stop()

			require.NoError(t, syscall.Kill(os.Getpid(), sig))
			select {
			case <-ctx.Done():
			case <-time.After(5 * time.Second):
				t.Fatal("the context was not cancelled")
			}
			var interrupted *InterruptedError
			require.True(t, errors.As(context.Cause(ctx), &interrupted))
			assert.Equal(t, sig, interrupted.Signal)
		})
	}
}

func TestInterruptedError_Message(t *testing.T) {
	assert.Equal(
		t,
		"interrupted by SIGINT",
		(&InterruptedError{Signal: syscall.SIGINT}).Error(),
	)
	assert.Equal(
		t,
		"interrupted by SIGTERM",
		(&InterruptedError{Signal: syscall.SIGTERM}).Error(),
	)
	assert.Equal(
		t,
		"interrupted by SIGHUP",
		(&InterruptedError{Signal: syscall.SIGHUP}).Error(),
	)
	assert.Equal(t, "interrupted", (&InterruptedError{}).Error())
}

func TestStopOnSignal_IgnoredSIGHUP(t *testing.T) {
	if signal.Ignored(syscall.SIGHUP) {
		t.Skip("the test process already ignores SIGHUP")
	}
	signal.Ignore(syscall.SIGHUP)
	t.Cleanup(func() {
		// signal.Reset would leave SIGHUP reported as ignored. Notify
		// clears that, and Stop then restores the default action.
		c := make(chan os.Signal, 1)
		signal.Notify(c, syscall.SIGHUP)
		signal.Stop(c)
	})
	require.True(t, signal.Ignored(syscall.SIGHUP))

	ctx, stop := stopOnSignal(context.Background())
	defer stop()

	assert.True(t, signal.Ignored(syscall.SIGHUP), "SIGHUP is still ignored")
	// Were SIGHUP registered, it would no longer be ignored and would
	// cancel the context.
	require.NoError(t, syscall.Kill(os.Getpid(), syscall.SIGHUP))
	select {
	case <-ctx.Done():
		t.Fatal("an ignored SIGHUP cancelled the context")
	case <-time.After(200 * time.Millisecond):
	}
}

var testCaseFlags = SplitServerFlags(testServerFlags)
