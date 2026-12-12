//go:build e2e

package e2e

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/xvzc/spoofdpi/internal/testutil"
)

// TestTUNIPFamilies_RequireRoot runs TUN mode with --conn-ip-families ipv6
// and with --conn-ip-families ipv4. In each run, the routes of the family
// left out, and on Linux its rules, must stay as they were while spoofdpi
// runs, the prefixes that TUN mode captures for the family in use must be
// routed into the TUN, and SIGINT must put everything back. Each run,
// ip-families-ipv6 and ip-families-ipv4, skips on a host without a route of
// its family that TUN mode can use (see findPhysicalIfaces).
//
// It sends no fake packets, and needs root, a route of each family for that
// family's run, and on FreeBSD the same FIB setup as
// TestFakeEgress_TUN_RequireRoot (see tunModeArgs). Each run keeps the
// snapshots (see snapshot) taken before the start, while spoofdpi runs, and
// after it exits as before.txt, during.txt, and after.txt in
// tun-ip-families/<family> of the artifacts dir, with spoofdpi.log. make
// test-e2e runs it with the other root tests; to run it alone, build
// spoofdpi first and run:
//
//	sudo -v
//	go test -exec sudo -tags e2e -count=1 -v \
//	  -run '^TestTUNIPFamilies_RequireRoot$' ./test/e2e/ \
//	  -args -bin="$PWD/out/e2e/spoofdpi"
//
// ipv4-untouched, ipv6-untouched, and reset-diff can fail when a VPN, DHCP,
// or another tool changes routes during the run. Read the snapshots, and
// rerun once if the change is unrelated.
func TestTUNIPFamilies_RequireRoot(t *testing.T) {
	testutil.RequireRoot(t)
	requireBin(t)
	phys := findPhysicalIfaces(true)
	t.Logf("physical interfaces: %s", phys)

	for _, tc := range []struct {
		family, excluded string
		// phys is the physical interface of the family in use alone, so
		// that tunModeArgs checks the FIB for that family only.
		phys physicalIfaces
	}{
		{family: "ipv6", excluded: "ipv4", phys: physicalIfaces{v6: phys.v6}},
		{family: "ipv4", excluded: "ipv6", phys: physicalIfaces{v4: phys.v4}},
	} {
		t.Run("ip-families-"+tc.family, func(t *testing.T) {
			runTUNIPFamilies(t, tc.family, tc.excluded, tc.phys)
		})
	}
}

// runTUNIPFamilies runs TUN mode with --conn-ip-families family on phys, the
// physical interface of family, and reports each check as a subtest.
func runTUNIPFamilies(t *testing.T, family, excluded string, phys physicalIfaces) {
	if phys == (physicalIfaces{}) {
		t.Skipf("no %s route to the internet that TUN mode can use", family)
	}
	tunArgs := tunModeArgs(t, phys)
	dir := artifactDir(t, filepath.Join("tun-ip-families", family))

	before := snapshot()
	writeFile(t, filepath.Join(dir, "before.txt"), before)

	args := []string{
		"serve", "--clean", "--no-tui",
		"--app-mode", "tun", "--auto-configure-network",
		"--conn-ip-families", family,
		"--desync-tls-fake-preflight", "0", "--desync-udp-fake-preflight", "0",
		"--log-level", "debug",
	}
	logPath := filepath.Join(dir, "spoofdpi.log")
	spoofdpi := startSpoofdpi(t, logPath, append(args, tunArgs...)...)

	tunName, exitedEarly := waitReady(t, spoofdpi, true, before)
	if !exitedEarly {
		// The TUN exists before the routes and rules are installed.
		time.Sleep(2 * time.Second)
	}
	// spoofdpi refuses the IPv6 setup of some hosts after it created the
	// TUN, so the refusal is looked for whenever it has exited: the run then
	// skips and quotes the error (see ipv6CaptureRefusal). Any other exit
	// before the snapshot fails the run.
	if spoofdpi.exited() {
		if refusal := ipv6CaptureRefusal(readFile(t, logPath)); refusal != "" {
			t.Skipf("spoofdpi refuses IPv6 capture on this host: %s", refusal)
		}
		t.Fatal("spoofdpi exited; see its log in the artifacts dir")
	}
	t.Logf("tun interface: %s", tunName)
	during := snapshot()
	writeFile(t, filepath.Join(dir, "during.txt"), during)

	graceful := spoofdpi.stop(15 * time.Second)
	time.Sleep(time.Second)
	after := snapshot()
	writeFile(t, filepath.Join(dir, "after.txt"), after)

	// ipv4-untouched and ipv6-untouched pass when the routes of the family
	// left out, and on Linux its rules, are as before while spoofdpi runs.
	// The IPv6 link-local and multicast routes that the kernel adds to the
	// TUN when it comes up do not count.
	t.Run(excluded+"-untouched", func(t *testing.T) {
		changes := lineChanges(
			withoutTUNLinkLocal(familyState(before, excluded), tunName),
			withoutTUNLinkLocal(familyState(during, excluded), tunName),
		)
		for _, c := range changes {
			t.Errorf("%s changed while spoofdpi ran: %s", excluded, c)
		}
		if len(changes) == 0 {
			t.Logf("the %s routes stayed as they were", excluded)
		}
	})

	// ipv6-captured and ipv4-captured pass when each prefix that TUN mode
	// captures for the family in use leads into the TUN while spoofdpi runs
	// (see captureRoutes). Other routes into the TUN, such as that of its
	// own subnet, do not count.
	t.Run(family+"-captured", func(t *testing.T) {
		var nat64 []netip.Prefix
		if family == "ipv6" {
			var err error
			if nat64, err = loggedNAT64Prefixes(readFile(t, logPath)); err != nil {
				t.Fatal(err)
			}
		}
		routes, missing := captureRoutes(
			familyState(during, family),
			tunName,
			family,
			nat64,
		)
		for _, line := range routes {
			t.Log(line)
		}
		if len(missing) > 0 {
			t.Fatalf("no route of %s into %s while spoofdpi ran", missing, tunName)
		}
	})

	// graceful-exit passes when spoofdpi exits 0 within 15 s of SIGINT.
	t.Run("graceful-exit", func(t *testing.T) {
		if !graceful {
			t.Fatal("no exit within 15s after SIGINT; killed")
		}
		if code := spoofdpi.exitCode(); code != 0 {
			t.Fatalf("exit=%d", code)
		}
	})

	// reset-diff passes when the snapshot after exit matches the one before
	// the start; a failed check keeps the differences in reset.diff.
	t.Run("reset-diff", func(t *testing.T) {
		changes := lineChanges(before, after)
		if len(changes) == 0 {
			t.Log("the state after exit matches the snapshot")
			return
		}
		diffPath := filepath.Join(dir, "reset.diff")
		writeFile(t, diffPath, strings.Join(changes, "\n")+"\n")
		t.Errorf("state differs after exit, full diff in %s:\n%s", diffPath,
			strings.Join(changes[:min(len(changes), 20)], "\n"))
	})

	// tun-removed passes when the TUN interface is gone.
	t.Run("tun-removed", func(t *testing.T) {
		if ifaceExists(tunName) {
			t.Fatalf("%s still exists", tunName)
		}
	})
}

// ipv6CaptureOnly is the start of the errors with which spoofdpi refuses the
// IPv6 capture of TUN mode with ip-families ipv6 on a host with IPv4, which
// it then cannot run without. They end as those of ipv6OnlyRefusals do.
const ipv6CaptureOnly = "TUN mode captures IPv6 only (ip-families has no ipv4): "

// ipv6CaptureRefusal returns the line of log that refuses the IPv6 capture
// of a run with ip-families ipv6 for a reason of the host's setup: on a host
// with IPv4, with an error that starts with ipv6CaptureOnly, and on an
// IPv6-only network, as ipv6OnlyRefusal does. It returns "" when there is
// none.
func ipv6CaptureRefusal(log string) string {
	if line := ipv6OnlyRefusal(log); line != "" {
		return line
	}
	for _, line := range strings.Split(log, "\n") {
		for _, refusal := range ipv6OnlyRefusals {
			reason := strings.TrimPrefix(refusal, "IPv6-only network: ")
			if strings.Contains(line, ipv6CaptureOnly+reason) {
				return strings.TrimSpace(line)
			}
		}
	}
	return ""
}

// tunULASite is the range the TUN takes its IPv6 address from, which
// TUN mode does not route a NAT64 prefix into when the prefix overlaps it.
var tunULASite = netip.MustParsePrefix("fd53:7064::/48")

// loggedNAT64Prefixes returns the prefixes of the nat64 lines of log, which
// spoofdpi logs for each usable NAT64 prefix, without those that overlap
// tunULASite: the NAT64 prefixes that TUN mode routes into the TUN.
func loggedNAT64Prefixes(log string) ([]netip.Prefix, error) {
	var prefixes []netip.Prefix
	for _, line := range linesWith(logLines(log), " nat64; prefix=") {
		p, err := netip.ParsePrefix(fieldValue(line, "prefix"))
		if err != nil {
			return nil, fmt.Errorf("bad nat64 line: %s", line)
		}
		if !p.Overlaps(tunULASite) {
			prefixes = append(prefixes, p)
		}
	}
	return prefixes, nil
}

// captureRoutes returns the lines of state, the routes of family, that
// route a prefix that TUN mode captures into tunName, and the prefixes
// that no line routes there. For IPv4, the prefixes are 0.0.0.0/1 and
// 128.0.0.0/1 (0/1 and 128.0/1 as macOS prints them), or a default route
// into tunName, which the capture table of Linux holds in their place. For
// IPv6, they are 2000::/3 and nat64, the NAT64 prefixes that TUN mode routes
// into the TUN (see loggedNAT64Prefixes).
func captureRoutes(
	state, tunName, family string,
	nat64 []netip.Prefix,
) (routes []string, missing []netip.Prefix) {
	want := []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/1"),
		netip.MustParsePrefix("128.0.0.0/1"),
	}
	if family == "ipv6" {
		want = append([]netip.Prefix{netip.MustParsePrefix("2000::/3")}, nat64...)
	}
	found := map[netip.Prefix]bool{}
	for _, line := range strings.Split(state, "\n") {
		if !slices.Contains(strings.Fields(line), tunName) {
			continue
		}
		dst, ok := routeDestination(line, family)
		if !ok {
			continue
		}
		switch {
		case family == "ipv4" && dst.Bits() == 0:
			// The default route covers both halves of IPv4.
			found[want[0]], found[want[1]] = true, true
		case slices.Contains(want, dst):
			found[dst] = true
		default:
			continue
		}
		routes = append(routes, strings.TrimSpace(line))
	}
	for _, p := range want {
		if !found[p] {
			missing = append(missing, p)
		}
	}
	return routes, missing
}

// routeDestination parses the destination of line, a route of family as
// ip route or netstat -rn prints it: "default", a prefix, or a BSD IPv4
// prefix without its trailing zero bytes, such as "128.0/1". It is false
// for a host route or another line.
func routeDestination(line, family string) (netip.Prefix, bool) {
	f := strings.Fields(line)
	if len(f) == 0 {
		return netip.Prefix{}, false
	}
	dst := f[0]
	switch {
	case dst == "default" && family == "ipv6":
		return netip.MustParsePrefix("::/0"), true
	case dst == "default":
		return netip.MustParsePrefix("0.0.0.0/0"), true
	}
	addr, bits, ok := strings.Cut(dst, "/")
	if !ok {
		return netip.Prefix{}, false
	}
	if family == "ipv4" {
		for strings.Count(addr, ".") < 3 {
			addr += ".0"
		}
	}
	p, err := netip.ParsePrefix(addr + "/" + bits)
	return p, err == nil
}

// snapshotSections returns the sections of a snapshot by their headers,
// the text after "### ", without the header line.
func snapshotSections(snap string) map[string]string {
	sections := map[string]string{}
	for _, part := range strings.Split(snap, "### ")[1:] {
		header, body, _ := strings.Cut(part, "\n")
		sections[header] = body
	}
	return sections
}

// withoutTUNLinkLocal returns state without the lines of the IPv6
// link-local and multicast routes of the interface tunName, which the
// kernel adds to any interface that comes up with IPv6.
func withoutTUNLinkLocal(state, tunName string) string {
	lines := strings.Split(state, "\n")
	lines = slices.DeleteFunc(lines, func(line string) bool {
		return strings.Contains(line, tunName) &&
			(strings.Contains(line, "fe80") || strings.Contains(line, "ff0"))
	})
	return strings.Join(lines, "\n")
}

// lineChanges returns the lines of after that before lacks, as "+ line",
// then those of before that after lacks, as "- line", counting repeated
// lines.
func lineChanges(before, after string) []string {
	count := map[string]int{}
	for _, line := range strings.Split(before, "\n") {
		count[line]++
	}
	var added []string
	for _, line := range strings.Split(after, "\n") {
		if count[line] > 0 {
			count[line]--
			continue
		}
		added = append(added, "+ "+line)
	}
	var removed []string
	for _, line := range strings.Split(before, "\n") {
		if count[line] > 0 {
			count[line]--
			removed = append(removed, "- "+line)
		}
	}
	return append(added, removed...)
}

func TestLineChanges_NonRoot(t *testing.T) {
	before := "a\nb\nb\nc"
	after := "a\nb\nc\nd"
	want := []string{"+ d", "- b"}
	if got := lineChanges(before, after); !slices.Equal(got, want) {
		t.Errorf("lineChanges = %q, want %q", got, want)
	}
	if got := lineChanges(before, before); len(got) != 0 {
		t.Errorf("lineChanges of equal states = %q, want none", got)
	}
}

func TestCaptureRoutes_NonRoot(t *testing.T) {
	nat64 := []netip.Prefix{netip.MustParsePrefix("64:ff9b::/96")}
	tcs := []struct {
		name, state, family string
		nat64               []netip.Prefix
		wantRoutes          int
		wantMissing         []string
	}{
		{
			name: "darwin ipv4",
			state: "0/1 utun7 UScg utun7\n128.0/1 utun7 UScg utun7\n" +
				"10.0.0.0/30 utun7 UScg utun7\ndefault 192.168.1.1 UGScg en0\n",
			family:     "ipv4",
			wantRoutes: 2,
		},
		{
			name:       "freebsd ipv4",
			state:      "0.0.0.0/1 10.0.0.2 UGS tun-spoofdpi\n128.0.0.0/1 10.0.0.2 UGS tun-spoofdpi\n",
			family:     "ipv4",
			wantRoutes: 2,
		},
		{
			name: "linux ipv4 capture table",
			state: "default dev tun-spoofdpi table 100 scope link\n" +
				"local 10.0.0.1 dev tun-spoofdpi table local proto kernel scope host\n",
			family:     "ipv4",
			wantRoutes: 1,
		},
		{
			name:        "a route of the TUN's own subnet is no capture",
			state:       "10.0.0.0/30 dev tun-spoofdpi proto kernel scope link\n",
			family:      "ipv4",
			wantMissing: []string{"0.0.0.0/1", "128.0.0.0/1"},
		},
		{
			name:        "the default route of another interface",
			state:       "default via 192.168.1.1 dev eth0\n0/1 utun7 UScg utun7\n",
			family:      "ipv4",
			wantRoutes:  1,
			wantMissing: []string{"128.0.0.0/1"},
		},
		{
			name: "ipv6 with a nat64 prefix",
			state: "2000::/3 dev tun-spoofdpi table 100 metric 1024 pref medium\n" +
				"64:ff9b::/96 dev tun-spoofdpi table 100 metric 1024 pref medium\n",
			family:     "ipv6",
			nat64:      nat64,
			wantRoutes: 2,
		},
		{
			name:        "ipv6 without the nat64 route",
			state:       "2000::/3 utun7 USc utun7\nfe80::%utun7/64 fe80::1%utun7 UcI utun7\n",
			family:      "ipv6",
			nat64:       nat64,
			wantRoutes:  1,
			wantMissing: []string{"64:ff9b::/96"},
		},
		{
			name:        "an ipv6 default route is no capture",
			state:       "default dev tun-spoofdpi table 100 metric 1024 pref medium\n",
			family:      "ipv6",
			wantMissing: []string{"2000::/3"},
		},
		{
			name:        "ipv6 link-local only",
			state:       "fe80::%utun7/64 fe80::1%utun7 UcI utun7\n",
			family:      "ipv6",
			wantMissing: []string{"2000::/3"},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			tunName := "utun7"
			if strings.Contains(tc.state, "tun-spoofdpi") {
				tunName = "tun-spoofdpi"
			}
			routes, missing := captureRoutes(tc.state, tunName, tc.family, tc.nat64)
			if len(routes) != tc.wantRoutes {
				t.Errorf("routes = %q, want %d", routes, tc.wantRoutes)
			}
			var got []string
			for _, p := range missing {
				got = append(got, p.String())
			}
			if !slices.Equal(got, tc.wantMissing) {
				t.Errorf("missing = %q, want %q", got, tc.wantMissing)
			}
		})
	}
}

func TestIPv6CaptureRefusal_NonRoot(t *testing.T) {
	tcs := []struct{ name, log, want string }{
		{
			name: "ip-families without ipv4 on a host with ipv4",
			log: "FTL create server: TUN mode captures IPv6 only (ip-families has no ipv4): " +
				"the TUN cannot forward IPv6: no route; add ipv4 to ip-families\n",
			want: "FTL create server: TUN mode captures IPv6 only (ip-families has no ipv4): " +
				"the TUN cannot forward IPv6: no route; add ipv4 to ip-families",
		},
		{
			name: "ipv6-only network",
			log:  "ERR IPv6-only network: IPv6 is disabled on tun-spoofdpi (disable_ipv6 is 1)\n",
			want: "ERR IPv6-only network: IPv6 is disabled on tun-spoofdpi (disable_ipv6 is 1)",
		},
		{
			name: "nothing to capture is no refusal",
			log: "ERR TUN mode captures nothing: no family of ip-families has an egress " +
				"to route its traffic out through\n",
		},
		{name: "empty", log: ""},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			if got := ipv6CaptureRefusal(tc.log); got != tc.want {
				t.Errorf("ipv6CaptureRefusal = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestLoggedNAT64Prefixes_NonRoot(t *testing.T) {
	log := "\x1b[32mINF\x1b[0m 2026-11-30T00:21:24+09:00 4bf3c1f8a2d9e6b0 " +
		"nat64; prefix=64:ff9b::/96 source=ipv4only.arpa\n" +
		"INF 2026-11-30T00:21:24+09:00 4bf3c1f8a2d9e6b0 " +
		"nat64; prefix=fd53:7064::/96 source=ipv4only.arpa\n" +
		"INF 2026-11-30T00:21:24+09:00 4bf3c1f8a2d9e6b0 network; egress6=en0 kind=ipv6-only\n"
	got, err := loggedNAT64Prefixes(log)
	if err != nil {
		t.Fatal(err)
	}
	if want := []netip.Prefix{
		netip.MustParsePrefix("64:ff9b::/96"),
	}; !slices.Equal(
		got,
		want,
	) {
		t.Errorf("loggedNAT64Prefixes = %v, want %v", got, want)
	}
	if _, err := loggedNAT64Prefixes("INF t id nat64; prefix=bad\n"); err == nil {
		t.Error("a bad nat64 line is no error")
	}
}
