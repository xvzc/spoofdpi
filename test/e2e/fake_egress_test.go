//go:build e2e

package e2e

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/xvzc/spoofdpi/internal/testutil"
)

// TestFakeEgress_Proxy_RequireRoot checks, in HTTP proxy mode, that
// spoofdpi's low-TTL (IPv4) or low-hop-limit (IPv6) fake packets leave
// through the physical interfaces, those of the IPv4 and the IPv6 route to
// the internet (see runFakeEgress).
func TestFakeEgress_Proxy_RequireRoot(t *testing.T) {
	testutil.RequireRoot(t)
	runFakeEgress(t, false)
}

// TestFakeEgress_TUN_RequireRoot checks the same in TUN mode, that no fake
// leaves through the TUN, and that a run puts the routes, rules and
// interfaces back on SIGINT (see runFakeEgress).
func TestFakeEgress_TUN_RequireRoot(t *testing.T) {
	testutil.RequireRoot(t)
	runFakeEgress(t, true)
}

// TestFakeEgress_NonRoot checks that fake packets without root fail at startup:
// it passes when spoofdpi exits non-zero within -start-timeout, and its output
// names the root requirement and the option, desync.tls-fake-preflight.
func TestFakeEgress_NonRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("must run as a normal user")
	}
	bin := requireBin(t)
	logPath := filepath.Join(artifactDir(t, "nonroot"), "spoofdpi.log")

	ctx, cancel := context.WithTimeout(context.Background(), *startTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "serve", "--clean", "--no-tui",
		"--app-mode", "http", "--listen-addr", listenAddr(),
		"--desync-tls-fake-preflight", "1").CombinedOutput()
	if werr := os.WriteFile(logPath, out, 0o644); werr != nil {
		t.Fatalf("write log: %v", werr)
	}
	t.Logf("log %s", logPath)

	var exitErr *exec.ExitError
	switch {
	case ctx.Err() != nil:
		t.Errorf("still running after %s", *startTimeout)
	case !errors.As(err, &exitErr):
		t.Errorf("want a non-zero exit, got err=%v", err)
	default:
		t.Logf("exit=%d", exitErr.ExitCode())
	}
	for _, want := range []string{"fake packets need root", "desync.tls-fake-preflight"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	for _, line := range strings.Split(string(out), "\n") {
		if strings.Contains(line, "fake packets need root") {
			t.Logf("error: %s", strings.TrimSpace(line))
		}
	}
}

func listenAddr() string { return fmt.Sprintf("127.0.0.1:%d", *portFlag) }

// tunModeArgs returns the flags TUN mode needs on this OS, whose physical
// interfaces are phys. On FreeBSD that is --freebsd-fib with the last FIB
// (net.fibs minus 1), or FIB 15, the largest that freebsd-fib takes, when
// there are more, as spoofdpi needs a FIB of its own. With an IPv4 route,
// that FIB must have no IPv4 default route. With an IPv6 route, spoofdpi
// refuses IPv6 when that FIB has an IPv6 default route or the IPv6 gateway
// is not link-local: on an IPv6-only network it then fails to start, so the
// test skips; on a dual-stack one it runs with IPv4 only, which the test
// logs. These checks mirror part of spoofdpi's only; runFakeEgress
// skips on the rest. The test skips without a second FIB too.
func tunModeArgs(t *testing.T, phys physicalIfaces) []string {
	t.Helper()
	if runtime.GOOS != "freebsd" {
		return nil
	}
	sysctl := strings.TrimSpace(output("sysctl", "-n", "net.fibs"))
	fibs, err := strconv.Atoi(sysctl)
	if err != nil || fibs < 2 {
		t.Skipf(
			"TUN mode needs a second FIB (net.fibs: %q): run 'sysctl net.fibs=2'",
			sysctl,
		)
	}
	fib := strconv.Itoa(min(fibs-1, 15))
	if phys.v4 != "" &&
		hasDefaultRoute(output("setfib", fib, "netstat", "-rn", "-f", "inet")) {
		t.Skipf("FIB %s has an IPv4 default route; TUN mode needs it for "+
			"spoofdpi alone: raise net.fibs or remove the route", fib)
	}
	if phys.v6 != "" {
		refusal := freebsdIPv6Refusal(
			fib,
			output("setfib", fib, "netstat", "-rn", "-f", "inet6"),
			routeGetField(output("route", "-n", "get", "-inet6", ipv6RouteProbe), "gateway:"),
		)
		switch {
		case refusal != "" && phys.ipv6Only():
			t.Skipf("%s; spoofdpi refuses IPv6 in TUN mode, which an IPv6-only "+
				"network needs: raise net.fibs or remove the route", refusal)
		case refusal != "":
			t.Logf("%s; spoofdpi refuses IPv6 in TUN mode, so the run checks IPv4 only",
				refusal)
		}
	}
	t.Logf("freebsd-fib: %s", fib)
	return []string{"--freebsd-fib", fib}
}

// runFakeEgress runs spoofdpi in proxy or TUN mode, fetches the URLs, and
// reports each check as a subtest.
func runFakeEgress(t *testing.T, tun bool) {
	mode := "proxy"
	if tun {
		mode = "tun"
	}
	dir := artifactDir(t, mode)
	requireBin(t)

	// The physical interfaces come from the OS's own commands, so that the
	// check stays independent of spoofdpi's route code. Both modes skip on a
	// host with neither an IPv4 nor an IPv6 one.
	phys := findPhysicalIfaces(tun)
	if phys.v4 == "" && phys.v6 == "" {
		ipv6 := "no IPv6 route to the internet"
		if tun {
			ipv6 += " with a source address of global scope (unique local included), which TUN mode needs"
		}
		t.Skipf("no IPv4 default route and %s; fake packets need one", ipv6)
	}
	t.Logf("physical interfaces: %s", phys)

	var tunArgs []string
	if tun {
		tunArgs = tunModeArgs(t, phys)
	}

	// The state a TUN run must restore.
	before := snapshot()
	beforePath := filepath.Join(dir, "before.txt")
	writeFile(t, beforePath, before)
	t.Logf("snapshot: %s", beforePath)
	snapshotTime := time.Now()

	args := []string{"serve", "--clean", "--no-tui"}
	if tun {
		args = append(args, "--app-mode", "tun", "--auto-configure-network")
		args = append(args, tunArgs...)
	} else {
		args = append(args, "--app-mode", "http", "--listen-addr", listenAddr())
	}
	args = append(args, "--desync-tls-fake-preflight", "1", "--log-level", "trace")
	logPath := filepath.Join(dir, "spoofdpi.log")
	spoofdpi := startSpoofdpi(t, logPath, args...)

	tunName, exitedEarly := waitReady(t, spoofdpi, tun, before)
	if !exitedEarly {
		// The TUN exists before the routes and rules are installed.
		time.Sleep(2 * time.Second)
	}
	// spoofdpi refuses some IPv6-only hosts in TUN mode for reasons that
	// tunModeArgs does not check, after creating the TUN: the test then skips
	// and quotes the error (see ipv6OnlyRefusals). Any other early exit fails.
	if tun && phys.ipv6Only() && spoofdpi.exited() {
		if refusal := ipv6OnlyRefusal(readFile(t, logPath)); refusal != "" {
			t.Skipf("spoofdpi refuses TUN mode on this IPv6-only host: %s", refusal)
		}
	}
	if exitedEarly {
		t.Fatal("spoofdpi exited early; see its log in the artifacts dir")
	}

	if tun {
		t.Logf("tun interface: %s", tunName)
	}
	// no-state-file and no-state-file-after-exit pass when spoofdpi has
	// written no /tmp/spoofdpi*.state file since the snapshot, while it runs
	// and after it exits.
	t.Run("no-state-file", func(t *testing.T) { checkNoStateFile(t, snapshotTime) })

	var physCaptures []*capture
	for _, iface := range phys.captureIfaces() {
		physCaptures = append(physCaptures, startCapture(t, iface))
	}
	captures := physCaptures
	var tunCapture *capture
	if tun {
		tunCapture = startCapture(t, tunName)
		captures = append(captures, tunCapture)
	}

	proxyURL := ""
	if !tun {
		proxyURL = "http://" + listenAddr()
	}
	type fetched struct {
		host   string
		status int
		err    error
	}
	var fetches []fetched
	for _, u := range urlsFlag {
		status, err := fetchStatus(u, proxyURL)
		host := u
		if parsed, perr := url.Parse(u); perr == nil && parsed.Host != "" {
			host = parsed.Host
		}
		fetches = append(fetches, fetched{host, status, err})
	}

	// Let the last packets drain, then stop everything.
	time.Sleep(2 * time.Second)
	for _, c := range captures {
		c.stop()
	}
	graceful := spoofdpi.stop(15 * time.Second)
	// no-state-file-after-exit: see no-state-file.
	t.Run("no-state-file-after-exit", func(t *testing.T) {
		checkNoStateFile(t, snapshotTime)
	})

	for _, f := range fetches {
		// fetch/<host> passes when the site answers through spoofdpi with an
		// HTTP response, whatever its status: only reaching the site matters,
		// and a site may redirect or refuse the client with a 4xx or 5xx.
		t.Run("fetch/"+f.host, func(t *testing.T) {
			if f.err != nil {
				t.Fatalf("status=%d err=%v", f.status, f.err)
			}
			t.Logf("status=%d", f.status)
		})
	}

	// fakes-on-physical passes when at least one fake, IPv4 or IPv6, leaves
	// through the physical interfaces, and no fake of a family that has a
	// physical interface leaves through another one. On a dual-stack host,
	// the fakes of a site may all go over one family, so any fake passes the
	// count.
	t.Run("fakes-on-physical", func(t *testing.T) {
		total := 0
		for _, c := range physCaptures {
			fakes4, fakes6 := c.familyCounts()
			t.Logf("%s ipv4=%d ipv6=%d ttls=%v", c.iface, fakes4, fakes6, c.ttls())
			total += fakes4 + fakes6
			for _, m := range misroutedFakes(phys, c.iface, fakes4, fakes6) {
				t.Error(m)
			}
		}
		if total == 0 {
			t.Errorf("no fake packets on the physical interfaces %v", phys.captureIfaces())
		}
	})

	// fakes-ttl-above-1 passes when no captured fake, on the physical
	// interfaces or the TUN, has a TTL (IPv6: hop limit) of 1 or less. Such a
	// fake expires at the first hop, which is what a wrongly learned hop
	// count of 1 sends. The log lines `ttl(tcp) update` in the artifacts show
	// how that count was learned.
	t.Run("fakes-ttl-above-1", func(t *testing.T) {
		for _, c := range captures {
			ttls := c.ttls()
			t.Logf("%s ttls=%v", c.iface, ttls)
			if low := lowTTLs(ttls); len(low) != 0 {
				t.Errorf("%s: fake packets with TTL %v expire at the first hop", c.iface, low)
			}
		}
	})

	// fake-log passes when the log shows `sent fake packets`.
	t.Run("fake-log", func(t *testing.T) {
		n := strings.Count(readFile(t, logPath), "sent fake packets")
		t.Logf("count=%d", n)
		if n == 0 {
			t.Errorf("no 'sent fake packets' in %s", logPath)
		}
	})

	// bad-checksums passes when no captured fake, IPv4 or IPv6, has a wrong
	// TCP checksum.
	t.Run("bad-checksums", func(t *testing.T) {
		bad := 0
		for _, c := range captures {
			_, b := c.counts()
			bad += b
		}
		t.Logf("count=%d", bad)
		if bad != 0 {
			t.Errorf("%d fake packets have a wrong TCP checksum", bad)
		}
	})

	// The checks below are of TUN mode only.
	if !tun {
		return
	}

	// fakes-on-tun passes when no fake loops into the TUN.
	t.Run("fakes-on-tun", func(t *testing.T) {
		fakes, _ := tunCapture.counts()
		t.Logf("%s count=%d ttls=%v", tunName, fakes, tunCapture.ttls())
		if fakes != 0 {
			t.Errorf("%d fake packets leaked into the TUN", fakes)
		}
	})

	// graceful-exit passes when spoofdpi exits 0 within 15 s of SIGINT.
	t.Run("graceful-exit", func(t *testing.T) {
		if !graceful {
			t.Fatal("no exit within 15s after SIGINT; killed")
		}
		code := spoofdpi.exitCode()
		if code != 0 {
			t.Fatalf("exit=%d", code)
		}
		t.Logf("exit=%d after SIGINT", code)
	})

	// The state must be back as before.
	time.Sleep(time.Second)
	after := snapshot()
	afterPath := filepath.Join(dir, "after.txt")
	writeFile(t, afterPath, after)
	t.Logf("snapshot: %s", afterPath)

	// reset-diff passes when the routes, rules, and interfaces match the
	// snapshot taken before the start: the IPv4 and IPv6 routes, on FreeBSD
	// those of every FIB, and on Linux the IPv4 and IPv6 rules too. A failed
	// check keeps the differences in reset.diff.
	t.Run("reset-diff", func(t *testing.T) {
		out, err := exec.Command("diff", beforePath, afterPath).CombinedOutput()
		var exitErr *exec.ExitError
		if err != nil && (!errors.As(err, &exitErr) || exitErr.ExitCode() != 1) {
			t.Fatalf("diff: %v: %s", err, out)
		}
		if len(out) == 0 {
			t.Logf("%s and %s match", beforePath, afterPath)
			return
		}
		diffPath := filepath.Join(dir, "reset.diff")
		writeFile(t, diffPath, string(out))
		lines := strings.Split(strings.TrimRight(string(out), "\n"), "\n")
		t.Errorf("state differs after exit, full diff in %s:\n%s", diffPath,
			strings.Join(lines[:min(len(lines), 20)], "\n"))
	})

	// tun-removed passes when the TUN interface is gone.
	t.Run("tun-removed", func(t *testing.T) {
		if ifaceExists(tunName) {
			t.Fatalf("%s still exists", tunName)
		}
		t.Logf("%s removed", tunName)
	})

	// The test never changes routes itself.
	if t.Failed() {
		t.Logf("compare %s with the current state; nothing restores a failed "+
			"reset automatically", beforePath)
	}
}

// waitReady waits until the proxy port accepts a connection, or the TUN
// exists, and returns the TUN name. exitedEarly reports that spoofdpi exited
// before that.
func waitReady(
	t *testing.T,
	p *spoofdpiProc,
	tun bool,
	before string,
) (tunName string, exitedEarly bool) {
	t.Helper()
	deadline := time.Now().Add(*startTimeout)
	for time.Now().Before(deadline) && !p.exited() {
		if tun {
			if name := tunIface(before); name != "" {
				return name, false
			}
		} else if conn, err := net.DialTimeout("tcp", listenAddr(), time.Second); err == nil {
			_ = conn.Close()
			return "", false
		}
		time.Sleep(500 * time.Millisecond)
	}
	if p.exited() {
		return "", true
	}
	t.Fatalf("not ready after %s; see its log in the artifacts dir", *startTimeout)
	return "", false
}

// checkNoStateFile fails t when a /tmp/spoofdpi*.state file was written after
// since.
func checkNoStateFile(t *testing.T, since time.Time) {
	t.Helper()
	if stateFile := findStateFile(since); stateFile != "" {
		t.Fatalf("%s written since the snapshot", stateFile)
	}
	t.Log("no /tmp/spoofdpi*.state written since the snapshot")
}

// findStateFile returns a /tmp/spoofdpi*.state file written after since, or
// "" when there is none. spoofdpi writes no state file; the pattern covers
// the names earlier versions used, and the modification time keeps a file
// that one of them left from failing the check.
func findStateFile(since time.Time) string {
	// /tmp is a symlink on darwin.
	tmp, err := filepath.EvalSymlinks("/tmp")
	if err != nil {
		return ""
	}
	matches, _ := filepath.Glob(filepath.Join(tmp, "spoofdpi*.state"))
	for _, m := range matches {
		if st, err := os.Stat(m); err == nil && st.ModTime().After(since) {
			return m
		}
	}
	return ""
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(b)
}
