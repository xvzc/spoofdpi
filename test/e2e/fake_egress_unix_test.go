//go:build e2e && unix

package e2e

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/xvzc/spoofdpi/internal/testutil"
)

// TestFakeEgress_Proxy_RequireRoot checks, in HTTP proxy mode, that
// spoofdpi's low-TTL (IPv4) or low-hop-limit (IPv6) fake packets leave
// through the physical interfaces, those of the IPv4 and the IPv6 route to
// the internet (see runFakeEgress).
func TestFakeEgress_Proxy_RequireRoot(t *testing.T) {
	testutil.RequireRoot(t)
	runFakeEgress(t, "proxy")
}

// TestFakeEgress_TUN_RequireRoot checks the same in TUN mode, that no fake
// leaves through the TUN, and that a run puts the routes, rules and
// interfaces back on SIGINT (see runFakeEgress).
func TestFakeEgress_TUN_RequireRoot(t *testing.T) {
	testutil.RequireRoot(t)
	runFakeEgress(t, "tun")
}

// nonRootErrorTexts are the texts that TestFakeEgress_NonRoot wants in
// spoofdpi's output: the root requirement and the option,
// desync.tls-fake-preflight.
var nonRootErrorTexts = []string{"fake packets need root", "desync.tls-fake-preflight"}

// requireUnprivileged skips t when it runs as root.
func requireUnprivileged(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("must run as a normal user")
	}
}

// TestFakeEgress_Intercept_RequireRoot checks what
// TestFakeEgress_Proxy_RequireRoot checks, in intercept mode (Linux only)
// and with no proxy set: the client connects to each site as any
// application does, over IPv4 and over IPv6 where the host has a route of
// that family (see fetchURLsPerFamily), and spoofdpi desynchronizes the
// connections that its nftables table takes off their path. It also looks
// for the segments that hold a server name unsplit (see checkServerNames).
// Each fetch is a subtest, fetch/<family>/<host>, which can fail because of
// the network as fetch/<host> does.
func TestFakeEgress_Intercept_RequireRoot(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("intercept mode is supported on Linux only")
	}
	testutil.RequireRoot(t)
	runFakeEgress(t, "intercept")
}

// interceptNonRootErrorText is the remedy that
// TestFakeEgress_Intercept_NonRoot wants in spoofdpi's output. It is the
// same whether the fake packet senders or the queue refuse spoofdpi first.
const interceptNonRootErrorText = "run as root"

// TestFakeEgress_Intercept_NonRoot checks that intercept mode (Linux only)
// without root fails at startup, with --desync-tls-fake-preflight 1 as in
// TestFakeEgress_Intercept_RequireRoot: it passes when spoofdpi exits
// non-zero within -start-timeout, its output has interceptNonRootErrorText,
// and it does not name desync.tls-fake-preflight. Unlike the other modes,
// intercept mode sends every piece of a Client Hello through the raw sockets
// that need root, so turning fake packets off does not help. It skips when
// it runs as root.
func TestFakeEgress_Intercept_NonRoot(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("intercept mode is supported on Linux only")
	}
	requireUnprivileged(t)
	out := runNonRoot(t, artifactDir(t, "nonroot-intercept"),
		[]string{interceptNonRootErrorText},
		"serve", "--clean", "--no-tui", "--app-mode", "intercept",
		"--desync-tls-fake-preflight", "1")
	if strings.Contains(out, "desync.tls-fake-preflight") {
		t.Errorf("output names desync.tls-fake-preflight, which does not help "+
			"in intercept mode:\n%s", out)
	}
}

// interceptTable is the nftables table of intercept mode, in the inet
// family, and interceptQueueNum its NFQUEUE queue, kept as separate copies
// so that the harness does not import spoofdpi.
const (
	interceptTable    = "spoofdpi"
	interceptQueueNum = "12501"
)

// nfqueueProcPath lists the NFQUEUE queues that a process is bound to, one
// line each, the queue number first.
const nfqueueProcPath = "/proc/net/netfilter/nfnetlink_queue"

// removalTimeout is how long TestInterceptCrash_RequireRoot gives the kernel
// to remove the table and unbind the queue after spoofdpi exits.
const removalTimeout = 2 * time.Second

// TestInterceptCrash_RequireRoot checks that intercept mode (Linux only)
// leaves nothing behind when spoofdpi stops, whether it runs its shutdown or
// not. Its nftables table, inet spoofdpi, has the owner flag, which binds it
// to spoofdpi's netlink socket: the kernel deletes the table, and unbinds
// NFQUEUE queue 12501, when the process's sockets close, also when it is
// killed. A table left behind would keep queueing the first packets of every
// HTTPS connection of the host to a queue that no process reads, which the
// rules' bypass then lets pass.
//
// It runs spoofdpi twice, each run a subtest, sigint and sigkill, with its
// spoofdpi.log in intercept-crash/<subtest> of the artifacts dir. Each run
// waits until `nft list table inet spoofdpi` lists the table and the queue
// is bound (see interceptQueueBound), then stops spoofdpi with its signal:
//
//   - stopped passes when spoofdpi exits: within 15 s of SIGINT, or at once
//     on SIGKILL.
//   - table-removed passes when `nft list table inet spoofdpi` fails within
//     2 s of the exit.
//   - queue-unbound passes when the queue is no longer bound within 2 s of
//     the exit.
//
// It skips without nft, and when spoofdpi refuses intercept mode as not
// supported (see interceptRefusal). It fails at once when the table or the
// queue exists before a start: another spoofdpi in intercept mode runs, or
// one left them behind, such as the run of the previous subtest.
func TestInterceptCrash_RequireRoot(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("intercept mode is supported on Linux only")
	}
	testutil.RequireRoot(t)
	requireBin(t)
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skipf("nft, which lists the table of intercept mode, is not found: %v", err)
	}

	tcs := []struct {
		name string
		stop func(p *spoofdpiProc) error
	}{
		{name: "sigint", stop: func(p *spoofdpiProc) error { return p.stop(stopTimeout) }},
		{name: "sigkill", stop: func(p *spoofdpiProc) error { p.kill(); return nil }},
	}
	// leftBy is the subtest whose run left the table or the queue behind.
	leftBy := ""
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			if interceptTableListed() || interceptQueueBound() {
				cause := "stop the other spoofdpi in intercept mode"
				if leftBy != "" {
					cause = "it may be left over from the previous subtest, " + leftBy
				}
				t.Fatalf("table inet %s or queue %s exists before the start; %s",
					interceptTable, interceptQueueNum, cause)
			}
			logPath := filepath.Join(
				artifactDir(t, filepath.Join("intercept-crash", tc.name)), "spoofdpi.log")
			spoofdpi := startSpoofdpi(t, logPath, "serve", "--clean", "--no-tui",
				"--app-mode", "intercept", "--log-level", "trace")
			eventually(*startTimeout, func() bool {
				return spoofdpi.exited() || interceptTableListed() && interceptQueueBound()
			})
			if spoofdpi.exited() {
				if refusal := interceptRefusal(readFile(t, logPath)); refusal != "" {
					t.Skipf("spoofdpi refuses intercept mode on this host: %s", refusal)
				}
				t.Fatalf("spoofdpi exited early; see %s", logPath)
			}
			if !interceptTableListed() || !interceptQueueBound() {
				t.Fatalf("no table inet %s with queue %s bound after %s; see %s",
					interceptTable, interceptQueueNum, *startTimeout, logPath)
			}
			t.Logf("table inet %s listed, queue %s bound", interceptTable, interceptQueueNum)

			stopErr := tc.stop(spoofdpi)
			exited := time.Now()
			t.Run("stopped", func(t *testing.T) {
				if stopErr != nil {
					t.Fatal(stopErr)
				}
				t.Logf("%s after %s", spoofdpi.cmd.ProcessState, tc.name)
			})
			removed := t.Run("table-removed", func(t *testing.T) {
				if !eventually(removalTimeout, func() bool { return !interceptTableListed() }) {
					t.Fatalf("table inet %s still listed %s after the exit",
						interceptTable, removalTimeout)
				}
				t.Logf("table inet %s removed within %s", interceptTable,
					time.Since(exited).Round(10*time.Millisecond))
			})
			unbound := t.Run("queue-unbound", func(t *testing.T) {
				if !eventually(removalTimeout, func() bool { return !interceptQueueBound() }) {
					t.Fatalf("queue %s still bound %s after the exit:\n%s",
						interceptQueueNum, removalTimeout, readFile(t, nfqueueProcPath))
				}
				t.Logf("queue %s unbound within %s", interceptQueueNum,
					time.Since(exited).Round(10*time.Millisecond))
			})
			if !removed || !unbound {
				leftBy = tc.name
			}
		})
	}
}

// interceptUnsupported starts the error with which spoofdpi refuses
// intercept mode on a host that cannot take packets off their path, such as
// a kernel that cannot bind an nftables table to its process.
const interceptUnsupported = "packet interception is not supported"

// interceptRefusal returns the line of log, spoofdpi's output, that holds
// interceptUnsupported, or "" when there is none.
func interceptRefusal(log string) string {
	for _, line := range strings.Split(log, "\n") {
		if strings.Contains(line, interceptUnsupported) {
			return strings.TrimSpace(line)
		}
	}
	return ""
}

// interceptTableListed reports whether `nft list table inet spoofdpi`
// succeeds, which it does while the table exists.
func interceptTableListed() bool {
	return exec.Command("nft", "list", "table", "inet", interceptTable).Run() == nil
}

// interceptQueueBound reports whether nfqueueProcPath has a line for
// interceptQueueNum. Without the file, as before the nfnetlink_queue module
// is loaded, no queue is bound.
func interceptQueueBound() bool {
	b, _ := os.ReadFile(nfqueueProcPath)
	return hasQueueLine(string(b), interceptQueueNum)
}

// hasQueueLine reports whether text, the content of nfqueueProcPath, has a
// line for queue num.
func hasQueueLine(text, num string) bool {
	for _, line := range strings.Split(text, "\n") {
		if f := strings.Fields(line); len(f) > 0 && f[0] == num {
			return true
		}
	}
	return false
}

// eventually checks cond every 100 ms until it holds or timeout has passed,
// and reports whether it held.
func eventually(timeout time.Duration, cond func() bool) bool {
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(100 * time.Millisecond)
	}
	return true
}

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

// runFakeEgress runs spoofdpi in mode, "proxy" (HTTP proxy mode), "tun" or
// "intercept", fetches the URLs, and reports each check as a subtest.
func runFakeEgress(t *testing.T, mode string) {
	tun := mode == "tun"
	intercept := mode == "intercept"
	dir := artifactDir(t, mode)
	requireBin(t)

	// The physical interfaces come from the OS's own commands, so that the
	// check stays independent of spoofdpi's route code. Every mode skips on
	// a host with neither an IPv4 nor an IPv6 one. Intercept mode sends its
	// fakes through the routes as the proxy mode does.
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
	switch {
	case tun:
		args = append(args, "--app-mode", "tun", "--auto-configure-network")
		args = append(args, tunArgs...)
	case intercept:
		args = append(args, "--app-mode", "intercept")
	default:
		args = append(args, "--app-mode", "http", "--listen-addr", listenAddr())
	}
	args = append(args, "--desync-tls-fake-preflight", "1", "--log-level", "trace")
	logPath := filepath.Join(dir, "spoofdpi.log")
	spoofdpi := startSpoofdpi(t, logPath, args...)

	var tunName string
	if intercept {
		// Intercept mode has no port and no TUN to wait for: its log tells
		// when its nftables table feeds the queue. A host that cannot take
		// packets off their path, such as with an old kernel, makes the test
		// skip and quote the refusal (see interceptRefusal); any other early
		// exit fails.
		started := eventually(*startTimeout, func() bool {
			b, _ := os.ReadFile(logPath)
			return spoofdpi.exited() ||
				strings.Contains(
					ansiEscape.ReplaceAllString(string(b), ""),
					"server started on",
				)
		})
		if spoofdpi.exited() {
			if refusal := interceptRefusal(readFile(t, logPath)); refusal != "" {
				t.Skipf("spoofdpi refuses intercept mode on this host: %s", refusal)
			}
			t.Fatalf("spoofdpi exited early; see %s", logPath)
		}
		if !started {
			t.Fatalf("not started after %s; see %s", *startTimeout, logPath)
		}
	} else {
		var exitedEarly bool
		tunName, exitedEarly = waitReady(t, spoofdpi, tun, before)
		if !exitedEarly {
			// The TUN exists before the routes and rules are installed.
			time.Sleep(2 * time.Second)
		}
		// spoofdpi refuses some IPv6-only hosts in TUN mode for reasons that
		// tunModeArgs does not check, after creating the TUN: the test then
		// skips and quotes the error (see ipv6OnlyRefusals). Any other early
		// exit fails.
		if tun && phys.ipv6Only() && spoofdpi.exited() {
			if refusal := ipv6OnlyRefusal(readFile(t, logPath)); refusal != "" {
				t.Skipf("spoofdpi refuses TUN mode on this IPv6-only host: %s", refusal)
			}
		}
		if exitedEarly {
			t.Fatal("spoofdpi exited early; see its log in the artifacts dir")
		}
	}

	if tun {
		t.Logf("tun interface: %s", tunName)
	}
	// no-state-file and no-state-file-after-exit pass when spoofdpi has
	// written no /tmp/spoofdpi*.state file since the snapshot, while it runs
	// and after it exits.
	t.Run("no-state-file", func(t *testing.T) { checkNoStateFile(t, snapshotTime) })

	var physCaptures []fakeObserver
	var helloCaptures []*helloCapture
	for _, iface := range phys.captureIfaces() {
		physCaptures = append(physCaptures, startCapture(t, iface))
		if intercept {
			helloCaptures = append(helloCaptures, startHelloCapture(t, iface, urlHosts()))
		}
	}
	captures := physCaptures
	var tunCapture *capture
	if tun {
		tunCapture = startCapture(t, tunName)
		captures = append(captures, tunCapture)
	}

	var fetches []fetched
	switch {
	case tun:
		fetches = fetchURLs("")
	case intercept:
		// No proxy is set: the client connects as any application does.
		fetches = fetchURLsPerFamily(t, phys)
	default:
		fetches = fetchURLs("http://" + listenAddr())
	}

	// Let the last packets drain, then stop everything.
	time.Sleep(2 * time.Second)
	for _, c := range captures {
		c.stop()
	}
	for _, c := range helloCaptures {
		c.stop()
	}
	stopErr := spoofdpi.stop(15 * time.Second)
	// no-state-file-after-exit: see no-state-file.
	t.Run("no-state-file-after-exit", func(t *testing.T) {
		checkNoStateFile(t, snapshotTime)
	})

	// No fake of a family that has a physical interface may leave through
	// another one (see checkFakeEgress).
	checkFakeEgress(t, logPath, fetches, physCaptures, captures,
		func(iface string, fakes4, fakes6 int) []string {
			return misroutedFakes(phys, iface, fakes4, fakes6)
		})

	if intercept {
		checkServerNames(t, helloCaptures)
	}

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
		if stopErr != nil {
			t.Fatal(stopErr)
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

// output runs a command and returns its combined output. The OS commands that
// build snapshots may fail on a bare system; the snapshot then holds the error
// text, the same before and after.
func output(name string, args ...string) string {
	out, _ := exec.Command(name, args...).CombinedOutput()
	return string(out)
}

// capture tallies the fakes seen on one interface.
type capture struct {
	fakeTally
	*pcapReader
}

// startCapture tallies the fakes that leave through iface (see fakeFilter).
func startCapture(t *testing.T, iface string) *capture {
	t.Helper()
	c := &capture{fakeTally: fakeTally{ttlsSeen: map[uint8]bool{}}}
	c.pcapReader = startPcapReader(t, iface, fakeFilter, c.record)
	return c
}

func (c *capture) where() string { return c.iface }

// pcapReader hands the packets of one interface to a record function, in
// the background, until stop.
type pcapReader struct {
	iface  string
	cancel context.CancelFunc
	done   chan struct{}
}

// startPcapReader opens iface with pcap directly rather than through
// spoofdpi's own capture code, so that the check does not depend on the
// code it checks, and hands record each packet that passes the BPF filter.
func startPcapReader(
	t *testing.T,
	iface, filter string,
	record func(gopacket.Packet),
) *pcapReader {
	t.Helper()
	inactive, err := pcap.NewInactiveHandle(iface)
	if err != nil {
		t.Fatalf("capture %s: %v", iface, err)
	}
	defer inactive.CleanUp()
	for _, err := range []error{
		inactive.SetSnapLen(65535),
		inactive.SetPromisc(false),
		inactive.SetTimeout(50 * time.Millisecond),
		inactive.SetImmediateMode(true),
	} {
		if err != nil {
			t.Fatalf("capture %s: %v", iface, err)
		}
	}
	handle, err := inactive.Activate()
	if err != nil {
		t.Fatalf("capture %s: %v", iface, err)
	}
	if err := handle.SetBPFFilter(filter); err != nil {
		handle.Close()
		t.Fatalf("capture %s: %v", iface, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	r := &pcapReader{iface: iface, cancel: cancel, done: make(chan struct{})}
	go r.run(ctx, handle, record)
	t.Cleanup(r.stop)
	return r
}

func (r *pcapReader) run(
	ctx context.Context,
	handle *pcap.Handle,
	record func(gopacket.Packet),
) {
	defer close(r.done)
	defer handle.Close()
	linkType := handle.LinkType() // DLT_NULL/LOOP on utun, Ethernet elsewhere
	for ctx.Err() == nil {
		data, _, err := handle.ReadPacketData()
		if errors.Is(err, pcap.NextErrorTimeoutExpired) {
			continue
		}
		if err != nil {
			return
		}
		record(gopacket.NewPacket(data, linkType, gopacket.Default))
	}
}

// stop ends the capture and waits for the reader to finish. It can be called
// more than once.
func (r *pcapReader) stop() {
	r.cancel()
	<-r.done
}

// fakeFilter selects the packets to a server on port 443 whose TTL or hop
// limit is below 64, the default of macOS, Linux, and FreeBSD. spoofdpi
// sends its fakes with the learned hop count minus one, so a fake to a
// server 17 or more hops away is still below it, while the host's other
// packets to the server leave with 64. Packets from the server are left
// out, as their TTL is lowered by the path.
const fakeFilter = "tcp dst port 443 and (ip[8] < 64 or ip6[7] < 64)"

// fetchURLsPerFamily fetches each of the -url sites without a proxy, over
// each family that has a physical interface in phys, and names each fetch
// <family>/<host>, such as ipv6/www.youtube.com. Each site is looked up once,
// for addresses of both families: a site without an address of a family is
// not fetched over it, which the test logs, as not every site has IPv6. A
// failed lookup fails the fetches of the site.
func fetchURLsPerFamily(t *testing.T, phys physicalIfaces) []fetched {
	t.Helper()
	families := []struct {
		name, network, iface string
		has                  func(netip.Addr) bool
	}{
		{"ipv4", "tcp4", phys.v4, netip.Addr.Is4},
		{"ipv6", "tcp6", phys.v6, netip.Addr.Is6},
	}
	var fetches []fetched
	for _, u := range urlsFlag {
		host, hostname := u, u
		if parsed, err := url.Parse(u); err == nil && parsed.Host != "" {
			host, hostname = parsed.Host, parsed.Hostname()
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		addrs, lookupErr := net.DefaultResolver.LookupNetIP(ctx, "ip", hostname)
		cancel()
		for _, fam := range families {
			if fam.iface == "" {
				continue
			}
			name := fam.name + "/" + host
			if lookupErr != nil {
				fetches = append(fetches, fetched{name, 0, lookupErr})
				continue
			}
			if !slices.ContainsFunc(addrs, func(a netip.Addr) bool {
				return fam.has(a.Unmap())
			}) {
				t.Logf("%s has no %s address; not fetched over %s", host, fam.name, fam.name)
				continue
			}
			status, err := fetchStatus(u, "", fam.network)
			fetches = append(fetches, fetched{name, status, err})
		}
	}
	return fetches
}

// urlHosts returns the host names of the -url sites.
func urlHosts() []string {
	var hosts []string
	for _, u := range urlsFlag {
		if parsed, err := url.Parse(u); err == nil && parsed.Hostname() != "" {
			hosts = append(hosts, parsed.Hostname())
		}
	}
	return hosts
}

// checkServerNames reports, as a subtest, the segments that the stopped
// captures saw leave at the host's own TTL or hop limit with the whole
// server name of a -url site in their payload (see helloCapture): a Client
// Hello that spoofdpi let pass unsplit. The name is in plaintext only in a
// Client Hello, as the rest of the connection is encrypted.
//
// unsplit-server-name logs, per interface, the count of such segments with
// their payload lengths, and the count of segments that start a Client
// Hello, which tells a run that saw none of them from one whose capture saw
// no Client Hello at all. It fails only when such a segment is seen and
// -app-args is empty. The test's own settings leave tls-split at its
// default, mode=sni, which cuts a Client Hello at each byte of its server
// name, and every -url fetch sends a server name: no real piece that
// spoofdpi sends holds the whole name, and the queue drops the original
// segments. -app-args may change the split, skip the desync or add rules,
// so with them the count is only logged. A Client Hello can be longer than
// one segment, so the check looks for the name, in whichever segment of
// the Client Hello it is, rather than for a whole Client Hello.
//
// It can fail because of the network: spoofdpi lets the third
// retransmission of a Client Hello pass unchanged, and the kernel's
// retransmissions leave unchanged once the server has sent two packets, as
// the queue takes no more. spoofdpi also lets a connection pass when it
// cannot desynchronize it, which its log tells with `letting the connection
// pass` or `failed to send the client hello`. On a failure, check
// spoofdpi.log for those lines, and rerun once when it shows no such line;
// keep both results.
func checkServerNames(t *testing.T, captures []*helloCapture) {
	t.Run("unsplit-server-name", func(t *testing.T) {
		total := 0
		for _, c := range captures {
			lens, helloStarts := c.counts()
			t.Logf("%s unsplit=%d lens=%v hello-starts=%d", c.iface, len(lens), lens,
				helloStarts)
			total += len(lens)
		}
		switch {
		case total == 0:
		case *appArgsFlag != "":
			t.Logf("%d segments hold the server name of a -url site; -app-args %q "+
				"may allow them", total, *appArgsFlag)
		default:
			t.Errorf("%d segments hold the server name of a -url site whole, at the "+
				"host's TTL; with tls-split mode=sni, no piece does", total)
		}
	})
}

// helloCapture watches the segments that leave through one interface to a
// server on port 443, at a TTL or hop limit of 64 or more, the host's own
// (see fakeFilter). It keeps the payload length of each that holds one of
// hosts, the -url sites, as a Client Hello holds its server name, and counts
// those that start a Client Hello (see isClientHelloStart).
type helloCapture struct {
	*pcapReader
	hosts []string

	mu          sync.Mutex
	namedLens   []int
	helloStarts int
}

// hostTTLFilter selects the packets to a server on port 443 that are not
// fakes (see fakeFilter).
const hostTTLFilter = "tcp dst port 443 and (ip[8] >= 64 or ip6[7] >= 64)"

// startHelloCapture watches the segments that leave through iface for the
// names in hosts (see helloCapture).
func startHelloCapture(t *testing.T, iface string, hosts []string) *helloCapture {
	t.Helper()
	c := &helloCapture{hosts: hosts}
	c.pcapReader = startPcapReader(t, iface, hostTTLFilter, c.record)
	return c
}

func (c *helloCapture) record(packet gopacket.Packet) {
	tcp, ok := packet.Layer(layers.LayerTypeTCP).(*layers.TCP)
	if !ok || len(tcp.Payload) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if isClientHelloStart(tcp.Payload) {
		c.helloStarts++
	}
	for _, host := range c.hosts {
		if bytes.Contains(tcp.Payload, []byte(host)) {
			c.namedLens = append(c.namedLens, len(tcp.Payload))
			return
		}
	}
}

// counts returns the payload lengths of the segments that hold one of the
// hosts, and the count of those that start a Client Hello.
func (c *helloCapture) counts() (namedLens []int, helloStarts int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.namedLens), c.helloStarts
}

// isClientHelloStart reports whether payload, a TCP payload, starts with
// the headers of a Client Hello: a TLS record header of 5 bytes, whose type
// is 22 (handshake) and version 3.x, then the handshake type 1 (Client
// Hello).
func isClientHelloStart(payload []byte) bool {
	return len(payload) >= 6 && payload[0] == 22 && payload[1] == 3 && payload[5] == 1
}

func TestIsClientHelloStart_NonRoot(t *testing.T) {
	hello := []byte{22, 3, 1, 0, 9, 1, 0, 0, 5, 3, 3, 0, 0, 0}
	tcs := []struct {
		name    string
		payload []byte
		want    bool
	}{
		{name: "whole client hello", payload: hello, want: true},
		{name: "first piece of 6 bytes", payload: hello[:6], want: true},
		{name: "record header only", payload: hello[:5]},
		{name: "empty", payload: nil},
		{name: "later piece", payload: hello[6:]},
		{
			name:    "application data",
			payload: append([]byte{23}, hello[1:]...),
		},
		{
			name:    "server hello",
			payload: append(append(bytes.Clone(hello[:5]), 2), hello[6:]...),
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			if got := isClientHelloStart(tc.payload); got != tc.want {
				t.Errorf("isClientHelloStart(%v) = %v, want %v", tc.payload, got, tc.want)
			}
		})
	}
}

func TestHasQueueLine_NonRoot(t *testing.T) {
	tcs := []struct {
		name, text string
		want       bool
	}{
		{name: "empty", text: ""},
		{
			name: "bound",
			text: "    0  12345     0 2 65531     0     0        0  1\n" +
				"12501  23456     0 2  1500     0     0       17  1\n",
			want: true,
		},
		{
			name: "other queue",
			text: "12502  23456     0 2  1500     0     0       17  1\n",
		},
		{
			name: "number in another column",
			text: "    0  12501     0 2 65531     0     0        0  1\n",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			if got := hasQueueLine(tc.text, interceptQueueNum); got != tc.want {
				t.Errorf("hasQueueLine = %v, want %v", got, tc.want)
			}
		})
	}
}
