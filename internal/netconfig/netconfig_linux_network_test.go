//go:build network && linux

package netconfig

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/ipv6"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/sysnet/route"
	"github.com/xvzc/spoofdpi/internal/sysnet/tables"
	"github.com/xvzc/spoofdpi/internal/testutil"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"
)

// TestEgressControlLive_Mark_RequireRoot opens a socket with EgressControl
// pinned to lo and checks that its SO_MARK, read back, is egressFwmark, the
// mark that lets TUN mode's own sockets pass its capture rule.
func TestEgressControlLive_Mark_RequireRoot(t *testing.T) {
	testutil.RequireRoot(t)
	lo, err := net.InterfaceByName("lo")
	require.NoError(t, err)
	control := EgressControl(&route.Egress{Iface: *lo}, 0)
	require.NotNil(t, control)

	lc := net.ListenConfig{Control: control}
	conn, err := lc.ListenPacket(context.Background(), "udp4", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	sc, ok := conn.(syscall.Conn)
	require.True(t, ok)
	raw, err := sc.SyscallConn()
	require.NoError(t, err)
	var mark int
	var sockErr error
	require.NoError(t, raw.Control(func(fd uintptr) {
		mark, sockErr = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK)
	}))
	require.NoError(t, sockErr)
	assert.Equal(t, egressFwmark, mark, "SO_MARK of the socket")
}

// TestEgressControlLive_IPv6_RequireRoot opens an IPv6 socket with
// EgressControl pinned to lo and checks that its SO_BINDTODEVICE and
// SO_MARK, read back, are lo and egressFwmark.
func TestEgressControlLive_IPv6_RequireRoot(t *testing.T) {
	testutil.RequireRoot(t)
	lo, err := net.InterfaceByName("lo")
	require.NoError(t, err)
	control := EgressControl(&route.Egress{Family: netutil.FamilyV6, Iface: *lo}, 0)
	require.NotNil(t, control)

	lc := net.ListenConfig{Control: control}
	conn, err := lc.ListenPacket(context.Background(), "udp6", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 on lo: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	raw, err := conn.(syscall.Conn).SyscallConn()
	require.NoError(t, err)
	var device string
	var mark int
	var devErr, markErr error
	require.NoError(t, raw.Control(func(fd uintptr) {
		device, devErr = unix.GetsockoptString(
			int(fd),
			unix.SOL_SOCKET,
			unix.SO_BINDTODEVICE,
		)
		mark, markErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK)
	}))
	require.NoError(t, devErr)
	require.NoError(t, markErr)
	assert.Equal(t, "lo", device, "SO_BINDTODEVICE of the socket")
	assert.Equal(t, egressFwmark, mark, "SO_MARK of the socket")
}

// TestCaptureJobsLive_RequireRoot applies TUN mode's jobs to a real TUN in
// a network namespace of its own, so the host's rules and routes are left
// alone. It checks the IPv6 rules, route and address the jobs add, that the
// leftover search leaves a live run alone, that the reset leaves nothing
// behind, and that the leftover search removes everything a run leaves when
// it ends without a reset, as on kill -9.
//
// The namespace belongs to the test's thread, so the test has no subtests,
// which would run on other threads.
func TestCaptureJobsLive_RequireRoot(t *testing.T) {
	testCaptureJobsLive(t, false)
}

// TestCaptureJobsLive_IPv6Only_RequireRoot is TestCaptureJobsLive_RequireRoot
// for a run on an IPv6-only network: only the IPv6 jobs, all required, with
// a NAT64 route, and the IPv6 capture rule as the anchor of the leftover
// search.
func TestCaptureJobsLive_IPv6Only_RequireRoot(t *testing.T) {
	testCaptureJobsLive(t, true)
}

// testCaptureJobsLive runs TestCaptureJobsLive_RequireRoot, for a run on an
// IPv6-only network when ipv6Only is set.
func testCaptureJobsLive(t *testing.T, ipv6Only bool) {
	testutil.RequireRoot(t)
	// Never unlocked: the thread ends with the test, and the namespace
	// with it. Every netlink call must run on this goroutine: helpers that
	// run their condition on another goroutine, such as testify's
	// Eventually, EventuallyWithT and Never, would see the host's
	// namespace.
	runtime.LockOSThread()
	if err := syscall.Unshare(syscall.CLONE_NEWNET); err != nil {
		t.Skipf("unshare CLONE_NEWNET: %v", err)
	}
	if ok, err := tables.RuleProtocolSupported(); err != nil || !ok {
		t.Skipf("the kernel does not keep rule tags: %v", err)
	}
	logger := zerolog.New(zerolog.NewTestWriter(t))
	nl := systemNetlink{}
	before := liveSnapshot(t, nl)

	dev, err := tun.CreateTUN(linuxTUNName, 1500)
	require.NoError(t, err)
	t.Cleanup(func() { _ = dev.Close() })
	tunIndex, err := nl.TUNIndex()
	require.NoError(t, err)
	require.NotZero(t, tunIndex)

	info := liveNetworkInfo(t, before, tunIndex)
	if ipv6Only {
		if info.IPv6MainRulePref == 0 || info.TunIPv6Disabled {
			t.Skip("no IPv6 in the namespace")
		}
		info.PhysIfaceIP, info.TunLocalIP, info.TunRemoteIP = netip.Addr{}, netip.Addr{}, netip.Addr{}
		info.MainRulePref, info.FromRulePref, info.CaptureRulePref = 0, 0, 0
		info.NAT64Prefixes = []netip.Prefix{netip.MustParsePrefix("64:ff9b::/96")}
		info.IPv6Only = true
	}
	run := captureRunOf(info)
	recordThisRun(info)
	sw := newTestIPv6Switch()
	jobs := buildJobs(info, sw, logger)

	applied, err := ApplyJobs(logger, jobs)
	require.NoError(t, err)
	ipv6 := info.IPv6MainRulePref != 0 && !info.TunIPv6Disabled
	if ipv6 {
		// The kernel adds the local route of the ULA asynchronously, after
		// the address: when duplicate address detection (RFC 4862) ends or
		// the link becomes ready. Without this wait, it can appear between
		// the snapshots compared below.
		require.True(
			t,
			waitLocalRoute(nl, tunULA, 10*time.Second),
			"no local route of %s within 10s", tunULA,
		)
	}
	applySnap := liveSnapshot(t, nl)
	if ipv6Only {
		assert.Equal(t, before.rules[netutil.FamilyV4], applySnap.rules[netutil.FamilyV4],
			"no IPv4 rule is added")
		for _, e := range applySnap.routes[netutil.FamilyV4] {
			assert.NotEqual(t, info.CaptureTableID, e.Table, "no IPv4 route is added")
		}
	}
	if ipv6 {
		assertLiveIPv6(t, info, applySnap)
		assert.True(t, sw.on.Load(), "the TUN netstack forwards IPv6")
	} else {
		t.Log("no IPv6 in the namespace; only the IPv4 jobs are checked")
	}
	var appliedRules []tables.Rule
	for _, j := range applied {
		if a, ok := unwrapCaptureStart(j.Apply).(ruleAction); ok {
			appliedRules = append(appliedRules, dumpedRuleOf(a.rule))
		}
	}
	assert.ElementsMatch(t, appliedRules, taggedRules(applySnap),
		"the dump shows the rules applied, tagged")
	assert.NotEmpty(t, scanCapture(applySnap).anchors)

	cleanCaptureLeftovers(logger, nl)
	assert.Equal(t, applySnap, liveSnapshot(t, nl), "a live run is left alone")

	ResetJobs(logger, applied)
	resetSnap := liveSnapshot(t, nl)
	assert.Empty(t, leftoversAfterReset(resetSnap, run), "the reset leaves nothing")
	assert.Equal(t, before.rules, resetSnap.rules)
	assert.NotContains(
		t,
		resetSnap.addrs[tunIndex],
		tunULA.Addr(),
		"the reset removes the ULA",
	)
	assert.False(t, sw.on.Load(), "the reset refuses IPv6 again")
	var checkLogs bytes.Buffer
	checkTUNLeftoversAfterReset(zerolog.New(&checkLogs))
	assert.Empty(t, checkLogs.String(), "checkTUNLeftoversAfterReset finds nothing")

	_, err = ApplyJobs(logger, jobs)
	require.NoError(t, err)
	require.NoError(t, dev.Close(), "close the TUN as the kernel does on kill -9")
	require.True(
		t,
		waitTUNGone(nl, 5*time.Second),
		"the TUN goes away with its last file",
	)

	crashSnap := liveSnapshot(t, nl)
	assert.NotEmpty(t, scanCapture(crashSnap).anchors, "the crashed run left its anchor")
	cleanCaptureLeftovers(logger, nl)
	assert.Equal(t, before.rules, liveSnapshot(t, nl).rules,
		"the leftover search removes every rule of the crashed run")
	assert.Equal(t, before.routes, liveSnapshot(t, nl).routes)
}

// assertLiveIPv6 checks the IPv6 rules, route and address of snap, a dump
// after the jobs of info were applied, against what the jobs add.
func assertLiveIPv6(t *testing.T, info *tunNetworkInfoLinux, snap captureSnapshot) {
	t.Helper()
	var want []tables.Rule
	for i, prefix := range info.IPv6FromPrefixes {
		want = append(want, dumpedRuleOf(fromRule6(info.IPv6FromRulePrefs[i], prefix)))
	}
	want = append(want,
		dumpedRuleOf(mainLookupRule(netutil.FamilyV6, info.IPv6MainRulePref)),
		dumpedRuleOf(
			captureRule(netutil.FamilyV6, info.IPv6CaptureRulePref, info.CaptureTableID),
		),
	)
	var got []tables.Rule
	for _, r := range snap.rules[netutil.FamilyV6] {
		if isTagged(r) {
			got = append(got, r)
		}
	}
	assert.Equal(t, want, got, "the IPv6 rules, as `ip -6 rule` lists them")

	type routeShape struct {
		Dst      netip.Prefix
		Oif      int
		Gateway  netip.Addr
		Protocol uint8
		Type     uint8
	}
	var routes []routeShape
	for _, e := range snap.routes[netutil.FamilyV6] {
		if e.Table == info.CaptureTableID {
			routes = append(routes, routeShape{e.Dst, e.Oif, e.Gateway, e.Protocol, e.Type})
		}
	}
	wantRoutes := []routeShape{{
		Dst:      ipv6.GlobalUnicast,
		Oif:      info.TUNIndex,
		Protocol: captureProtocol,
		Type:     tables.RouteTypeUnicast,
	}}
	for _, p := range info.NAT64Prefixes {
		wantRoutes = append(wantRoutes, routeShape{
			Dst:      p,
			Oif:      info.TUNIndex,
			Protocol: captureProtocol,
			Type:     tables.RouteTypeUnicast,
		})
	}
	assert.ElementsMatch(t, wantRoutes, routes, "the IPv6 routes of the capture table")

	tunAddrs := snap.addrs[info.TUNIndex]
	assert.Contains(t, tunAddrs, tunULA.Addr(), "the TUN has its ULA")
	for _, a := range tunAddrs {
		assert.False(t, a.IsLinkLocalUnicast(), "addrgenmode none: no link-local %s", a)
	}
}

// waitTUNGone polls, on the calling goroutine, until linuxTUNName is gone
// or timeout passes, and reports whether it is gone.
func waitTUNGone(nl systemNetlink, timeout time.Duration) bool {
	for deadline := time.Now().Add(timeout); ; {
		if index, err := nl.TUNIndex(); err == nil && index == 0 {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// waitLocalRoute polls, on the calling goroutine, until the local table has
// the local route of prefix or timeout passes, and reports whether it has.
func waitLocalRoute(nl systemNetlink, prefix netip.Prefix, timeout time.Duration) bool {
	for deadline := time.Now().Add(timeout); ; {
		if routes, err := nl.Routes(netutil.FamilyV6); err == nil {
			for _, e := range routes {
				if e.Dst == prefix && e.Table == unix.RT_TABLE_LOCAL &&
					e.Type == unix.RTN_LOCAL {
					return true
				}
			}
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// liveSnapshot dumps the rules and routes of the test's namespace.
func liveSnapshot(t *testing.T, nl systemNetlink) captureSnapshot {
	t.Helper()
	snap, err := takeCaptureSnapshot(nl)
	require.NoError(t, err)
	return snap
}

// dumpedRuleOf returns r as the kernel dumps it: without a mark of 0.
func dumpedRuleOf(r tables.Rule) tables.Rule {
	if r.HasFwmark && r.Fwmark == 0 {
		r.HasFwmark = false
	}
	return r
}

// taggedRules returns the rules of snap that carry TUN mode's tag.
func taggedRules(snap captureSnapshot) []tables.Rule {
	var tagged []tables.Rule
	for _, fam := range captureFamilies {
		for _, r := range snap.rules[fam] {
			if isTagged(r) {
				tagged = append(tagged, r)
			}
		}
	}
	return tagged
}

// liveNetworkInfo returns the network info of a run on the TUN with
// tunIndex whose IPv6 egress interface has two prefixes, with the table and
// prefs chosen from snap as collectNetworkInfo chooses them.
func liveNetworkInfo(
	t *testing.T,
	snap captureSnapshot,
	tunIndex int,
) *tunNetworkInfoLinux {
	t.Helper()
	var rules []tables.Rule
	var routes []tables.RouteEntry
	for _, fam := range captureFamilies {
		rules = append(rules, snap.rules[fam]...)
		routes = append(routes, snap.routes[fam]...)
	}
	table, err := freeCaptureTable(rules, routes)
	require.NoError(t, err)
	ipv4Prefs, _, err := freeRulePrefs(snap.rules[netutil.FamilyV4], 3)
	require.NoError(t, err)
	ipv6From := []netip.Prefix{
		netip.MustParsePrefix("2001:db8:1::/64"),
		netip.MustParsePrefix("2001:db8:2::/64"),
	}
	ipv6Prefs, _, err := freeRulePrefs(snap.rules[netutil.FamilyV6], 2+len(ipv6From))
	if err != nil {
		ipv6Prefs, ipv6From = nil, nil
	}
	prefs := assignRulePrefs(ipv4Prefs, ipv6Prefs)
	return &tunNetworkInfoLinux{
		CaptureTableID:      table,
		TUNName:             linuxTUNName,
		TUNIndex:            tunIndex,
		PhysIfaceIP:         netip.MustParseAddr("192.0.2.1"),
		TunLocalIP:          netip.MustParseAddr("198.18.0.1"),
		TunRemoteIP:         netip.MustParseAddr("198.18.0.2"),
		MainRulePref:        prefs.main,
		FromRulePref:        prefs.from,
		CaptureRulePref:     prefs.capture,
		IPv6MainRulePref:    prefs.ipv6Main,
		IPv6FromRulePrefs:   prefs.ipv6From,
		IPv6CaptureRulePref: prefs.ipv6Capture,
		IPv6FromPrefixes:    ipv6From,
		IPv6Enabled:         true,
		HasIPv6Egress:       true,
		TunIPv6Disabled: ipv6Disabled(
			fmt.Sprintf("/proc/sys/net/ipv6/conf/%s/disable_ipv6", linuxTUNName),
		),
	}
}

// TestCollectNetworkInfo_IPv4Excluded runs collectNetworkInfo on the
// host's IPv6 egress with ipv4 left out of ip-families, with lo standing in
// for the TUN, and changes nothing. A host without an IPv6 route stands
// in its loopback for the egress. It collects no IPv4 information, so
// that buildJobs routes no IPv4 into the TUN, or refuses the host's IPv6
// with the cause and the hint to add ipv4 back.
func TestCollectNetworkInfo_IPv4Excluded(t *testing.T) {
	egress6, err := route.DiscoverEgress(netutil.FamilyV6)
	if err != nil {
		// Without an IPv6 route, the run must fail with the cause.
		lo, err := net.InterfaceByName("lo")
		require.NoError(t, err)
		egress6 = &route.Egress{Family: netutil.FamilyV6, Iface: *lo}
	}
	n := &TUN{opts: TUNOptions{Egress6: egress6, IPv4Excluded: true}}

	info, err := collectNetworkInfo(n, "lo")
	if err != nil {
		assert.True(
			t,
			strings.HasPrefix(
				err.Error(),
				"TUN mode captures IPv6 only (ip-families has no ipv4): ",
			),
			err,
		)
		assert.True(
			t,
			strings.HasSuffix(
				err.Error(),
				"; add ipv4 to ip-families (--conn-ip-families ipv4,ipv6)",
			),
			err,
		)
		return
	}
	assert.True(t, info.IPv6Only)
	assert.False(t, info.PhysIfaceIP.IsValid())
	assert.Zero(t, info.CaptureRulePref)
	for _, j := range buildJobs(info, newTestIPv6Switch(), zerolog.Nop()) {
		switch a := unwrapCaptureStart(j.Apply).(type) {
		case ruleAction:
			assert.Equal(t, netutil.FamilyV6, a.rule.Family, "no IPv4 rule: %s", a)
		case routeAction:
			assert.True(t, a.entry.Dst.Addr().Is6(), "no IPv4 route: %s", a)
		case addressAction:
			assert.True(t, a.addr.Local.Is6(), "no IPv4 address: %s", a)
		}
	}
}
