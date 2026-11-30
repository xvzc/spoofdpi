//go:build linux

package tun

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/server"
	"github.com/xvzc/spoofdpi/internal/sysnet/netif"
	"github.com/xvzc/spoofdpi/internal/sysnet/tables"
)

// jobRow is what a test checks of a server.NetworkJob. The group of a job
// that requires a group is "requires <group>".
type jobRow struct {
	description string
	apply       string
	reset       string
	optional    bool
	group       string
}

// rowsOf returns the rows of jobs.
func rowsOf(jobs []server.NetworkJob) []jobRow {
	rows := make([]jobRow, 0, len(jobs))
	for _, j := range jobs {
		row := jobRow{
			description: j.Description,
			apply:       j.Apply.String(),
			optional:    j.Optional,
			group:       j.Group,
		}
		if j.RequiresGroup != "" {
			row.group = "requires " + j.RequiresGroup
		}
		if j.Reset != nil {
			row.reset = j.Reset.String()
		}
		rows = append(rows, row)
	}
	return rows
}

// linuxTestInfo returns the network info of a run on a host with
// defaultRules whose IPv6 egress interface has the prefixes from, with the
// IPv6 prefs chosen for them.
func linuxTestInfo(t *testing.T, from []netip.Prefix) *tunNetworkInfoLinux {
	t.Helper()
	ipv4Prefs, _, err := freeRulePrefs(defaultRules, 3)
	require.NoError(t, err)
	ipv6Prefs, _, err := freeRulePrefs(defaultRules, 2+len(from))
	require.NoError(t, err)
	prefs := assignRulePrefs(ipv4Prefs, ipv6Prefs)
	return &tunNetworkInfoLinux{
		CaptureTableID:      0x53504400,
		TUNName:             "tun-spoofdpi",
		TUNIndex:            7,
		PhysIfaceIP:         netip.MustParseAddr("192.168.1.10"),
		TunLocalIP:          netip.MustParseAddr("10.200.0.1"),
		TunRemoteIP:         netip.MustParseAddr("10.200.0.2"),
		MainRulePref:        prefs.main,
		FromRulePref:        prefs.from,
		CaptureRulePref:     prefs.capture,
		IPv6MainRulePref:    prefs.ipv6Main,
		IPv6FromRulePrefs:   prefs.ipv6From,
		IPv6CaptureRulePref: prefs.ipv6Capture,
		IPv6FromPrefixes:    from,
		IPv6Enabled:         true,
		HasIPv6Egress:       true,
		TunIPv6Disabled:     false,
	}
}

func TestBuildJobs_Linux(t *testing.T) {
	address := jobRow{
		"configure TUN interface address",
		"ip addr add 10.200.0.1 peer 10.200.0.2 dev tun-spoofdpi",
		"ip addr del 10.200.0.1 peer 10.200.0.2 dev tun-spoofdpi",
		false, "",
	}
	addrGenMode := jobRow{
		"turn off IPv6 address generation on the TUN interface",
		"ip link set dev tun-spoofdpi addrgenmode none",
		"",
		true, "",
	}
	ipv4 := []jobRow{
		{
			"bring TUN interface up",
			"ip link set dev tun-spoofdpi up",
			"ip link set dev tun-spoofdpi down",
			false, "",
		},
		{
			"add capture rule for unmarked traffic",
			"ip rule add pref 32765 fwmark 0/0xffffffff lookup 1397769216 protocol 213",
			"ip rule del pref 32765 fwmark 0/0xffffffff lookup 1397769216 protocol 213",
			false, "",
		},
		{
			"add rule for the main table without its default route",
			"ip rule add pref 32763 lookup main suppress_prefixlength 0 protocol 213",
			"ip rule del pref 32763 lookup main suppress_prefixlength 0 protocol 213",
			false, "",
		},
		{
			"add policy routing rule",
			"ip rule add pref 32764 from 192.168.1.10 lookup main protocol 213",
			"ip rule del pref 32764 from 192.168.1.10 lookup main protocol 213",
			false, "",
		},
		{
			"add default route to capture table",
			"ip route add default dev tun-spoofdpi table 1397769216 proto 213",
			"ip route del default dev tun-spoofdpi table 1397769216 proto 213",
			false, "",
		},
	}
	ipv4Only := append([]jobRow{address}, ipv4...)
	// withIPv6 returns the jobs with the IPv6 capture jobs and the egress
	// jobs egress.
	withIPv6 := func(egress ...jobRow) []jobRow {
		rows := append([]jobRow{address, addrGenMode}, ipv4...)
		rows = append(rows,
			jobRow{
				"add IPv6 capture rule for unmarked traffic",
				"ip -6 rule add pref 32765 fwmark 0/0xffffffff lookup 1397769216 protocol 213",
				"ip -6 rule del pref 32765 fwmark 0/0xffffffff lookup 1397769216 protocol 213",
				true, ipv6CaptureGroup,
			},
			jobRow{
				"add IPv6 rule for the main table without its default route",
				"ip -6 rule add pref 32764 lookup main suppress_prefixlength 0 protocol 213",
				"ip -6 rule del pref 32764 lookup main suppress_prefixlength 0 protocol 213",
				true, ipv6CaptureGroup,
			},
		)
		rows = append(rows, egress...)
		return append(rows, jobRow{
			"add IPv6 route 2000::/3 to capture table",
			"ip -6 route add 2000::/3 dev tun-spoofdpi table 1397769216 proto 213",
			"ip -6 route del 2000::/3 dev tun-spoofdpi table 1397769216 proto 213",
			true, ipv6CaptureGroup,
		})
	}
	ula := jobRow{
		"add the TUN interface's IPv6 unique local address",
		"ip -6 addr add fd53:7064::1/128 dev tun-spoofdpi",
		"ip -6 addr del fd53:7064::1/128 dev tun-spoofdpi",
		true, ipv6EgressGroup,
	}
	guard := jobRow{
		"check that the IPv6 capture rules were added",
		"require the IPv6 capture rules",
		"",
		true, ipv6EgressGroup,
	}
	forward := jobRow{
		"forward IPv6 in the TUN netstack",
		"forward IPv6 in the TUN netstack",
		"refuse IPv6 in the TUN netstack",
		true, ipv6EgressGroup,
	}
	from := func(pref uint32, prefix string) jobRow {
		return jobRow{
			"add IPv6 rule for traffic from " + prefix,
			fmt.Sprintf(
				"ip -6 rule add pref %d from %s lookup main protocol 213",
				pref,
				prefix,
			),
			fmt.Sprintf(
				"ip -6 rule del pref %d from %s lookup main protocol 213",
				pref,
				prefix,
			),
			true,
			ipv6EgressGroup,
		}
	}
	prefixes := func(ss ...string) []netip.Prefix {
		var ps []netip.Prefix
		for _, s := range ss {
			ps = append(ps, netip.MustParsePrefix(s))
		}
		return ps
	}
	conflict := ipv6FromPrefixes(
		zerolog.Nop(),
		"eth0",
		prefixes("2001:db8:1::10/64"),
		map[int][]netip.Addr{3: {netip.MustParseAddr("fd53:7064::5")}},
		7,
		func(int) string { return "wg0" },
	)
	require.Empty(t, conflict, "a conflicting ULA leaves no from prefixes")

	nat64 := func(prefix string) jobRow {
		return jobRow{
			"add IPv6 route " + prefix + " to capture table",
			"ip -6 route add " + prefix + " dev tun-spoofdpi table 1397769216 proto 213",
			"ip -6 route del " + prefix + " dev tun-spoofdpi table 1397769216 proto 213",
			true, "requires " + ipv6CaptureGroup,
		}
	}

	tcs := []struct {
		name   string
		from   []netip.Prefix
		nat64  []netip.Prefix
		change func(*tunNetworkInfoLinux)
		want   []jobRow
	}{
		{
			name:   "ipv6 off",
			from:   prefixes("2001:db8:1::/64"),
			change: func(i *tunNetworkInfoLinux) { i.IPv6Enabled = false },
			want:   ipv4Only,
		},
		{
			name:   "ipv6 off with a NAT64 prefix",
			from:   prefixes("2001:db8:1::/64"),
			nat64:  prefixes("64:ff9b::/96"),
			change: func(i *tunNetworkInfoLinux) { i.IPv6Enabled = false },
			want:   ipv4Only,
		},
		{
			name:  "NAT64 prefixes go after the capture route",
			from:  prefixes("2001:db8:1::/64"),
			nat64: prefixes("64:ff9b::/96", "2001:db8:64::/96"),
			want: append(
				withIPv6(guard, ula, from(32763, "2001:db8:1::/64"), forward),
				nat64("64:ff9b::/96"),
				nat64("2001:db8:64::/96"),
			),
		},
		{
			name:  "NAT64 prefix with IPv6 refused",
			nat64: prefixes("64:ff9b::/96"),
			want:  append(withIPv6(), nat64("64:ff9b::/96")),
		},
		{
			name:   "no IPv6 egress",
			from:   prefixes("2001:db8:1::/64"),
			change: func(i *tunNetworkInfoLinux) { i.HasIPv6Egress = false },
			want:   ipv4Only,
		},
		{
			name:   "IPv6 disabled on the TUN",
			from:   prefixes("2001:db8:1::/64"),
			change: func(i *tunNetworkInfoLinux) { i.TunIPv6Disabled = true },
			want:   ipv4Only,
		},
		{
			name: "IPv6 rule prefs unavailable",
			change: func(i *tunNetworkInfoLinux) {
				i.IPv6MainRulePref, i.IPv6FromRulePrefs, i.IPv6CaptureRulePref = 0, nil, 0
			},
			want: ipv4Only,
		},
		{
			name: "no IPv6 address: capture only, IPv6 is refused",
			want: withIPv6(),
		},
		{
			name: "ULA conflict: capture only, IPv6 is refused",
			from: conflict,
			want: withIPv6(),
		},
		{
			name: "one prefix",
			from: prefixes("2001:db8:1::/64"),
			want: withIPv6(guard, ula, from(32763, "2001:db8:1::/64"), forward),
		},
		{
			name: "three prefixes: the from rules go from the highest pref down",
			from: prefixes("2001:db8:1::/64", "2001:db8:2::/64", "fd00:1::/64"),
			want: withIPv6(
				guard,
				ula,
				from(32763, "fd00:1::/64"),
				from(32762, "2001:db8:2::/64"),
				from(32761, "2001:db8:1::/64"),
				forward,
			),
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			info := linuxTestInfo(t, tc.from)
			info.NAT64Prefixes = tc.nat64
			if tc.change != nil {
				tc.change(info)
			}

			var sw ipv6Switch
			jobs := buildJobs(info, &sw, zerolog.Nop())

			assert.Equal(t, tc.want, rowsOf(jobs))
			assertJobsTagged(t, jobs)
			assertMainUntouched(t, jobs, info.PhysIfaceIP)
			assertResetUndoesApply(t, jobs)
		})
	}
}

func TestBuildJobs_Linux_Values(t *testing.T) {
	info := linuxTestInfo(t, []netip.Prefix{netip.MustParsePrefix("2001:db8:1::/64")})
	info.CaptureTableID = 0x53504401
	var sw ipv6Switch
	logger := zerolog.Nop()
	jobs := buildJobs(info, &sw, logger)
	require.Len(t, jobs, 14)

	assert.Equal(t, addressAction{
		add: true,
		addr: netif.Address{
			Index:        7,
			Local:        netip.MustParseAddr("10.200.0.1"),
			Peer:         netip.MustParseAddr("10.200.0.2"),
			PrefixLength: 32,
		},
		dev: "tun-spoofdpi",
	}, jobs[0].Apply)
	assert.Equal(t, addrGenModeNoneAction{index: 7, dev: "tun-spoofdpi"}, jobs[1].Apply)
	assert.Equal(t, linkAction{up: true, index: 7, dev: "tun-spoofdpi"}, jobs[2].Apply)
	assert.Equal(t, ruleAction{add: true, rule: tables.Rule{
		Family:      netutil.FamilyV4,
		Priority:    32765,
		Table:       0x53504401,
		Action:      tables.RuleActionToTable,
		HasFwmark:   true,
		Fwmask:      0xffffffff,
		HasFwmask:   true,
		Protocol:    213,
		HasProtocol: true,
	}}, jobs[3].Apply)
	assert.Equal(t, routeAction{add: true, entry: tables.RouteEntry{
		Table:    0x53504401,
		Dst:      netip.MustParsePrefix("0.0.0.0/0"),
		Oif:      7,
		Protocol: 213,
		Scope:    tables.RouteScopeLink,
		Type:     tables.RouteTypeUnicast,
	}, dev: "tun-spoofdpi"}, jobs[6].Apply)
	assert.Equal(t, addressAction{
		add: true,
		addr: netif.Address{
			Index:        7,
			Local:        netip.MustParseAddr("fd53:7064::1"),
			PrefixLength: 128,
		},
		dev: "tun-spoofdpi",
	}, jobs[10].Apply)
	assert.Equal(t, ruleAction{add: true, rule: tables.Rule{
		Family:      netutil.FamilyV6,
		Priority:    32763,
		Src:         netip.MustParsePrefix("2001:db8:1::/64"),
		Table:       mainTable,
		Action:      tables.RuleActionToTable,
		Protocol:    213,
		HasProtocol: true,
	}}, jobs[11].Apply)
	assert.Equal(t, ipv6ForwardAction{sw: &sw, on: true}, jobs[12].Apply)
	assert.Equal(t, ipv6CaptureStartAction{
		add: routeAction{add: true, entry: tables.RouteEntry{
			Table:    0x53504401,
			Dst:      netip.MustParsePrefix("2000::/3"),
			Oif:      7,
			Protocol: 213,
			Scope:    tables.RouteScopeUniverse,
			Type:     tables.RouteTypeUnicast,
		}, dev: "tun-spoofdpi"},
		sw:     &sw,
		logger: logger,
	}, jobs[13].Apply, "capture logs what the netstack does with IPv6 once it starts")
	for _, j := range jobs {
		assert.Empty(t, j.Warning, j.Description)
	}
}

// fakeJobAction stands in for a job's netlink action in tests of
// ApplyJobs: it records the jobs it runs for and fails for the job named
// fail.
type fakeJobAction struct {
	job  string
	fail string
	ran  *[]string
}

func (a fakeJobAction) Run() error {
	if a.job == a.fail {
		return errors.New("injected failure")
	}
	*a.ran = append(*a.ran, a.job)
	return nil
}

func (a fakeJobAction) String() string { return a.job }

// fakeNetlinkJobs returns jobs with their netlink actions replaced by
// fakeJobActions that record into ran and fail for the job described as
// fail. The switch and guard actions stay, and the capture start and record
// actions run a fake.
func fakeNetlinkJobs(
	jobs []server.NetworkJob,
	fail string,
	ran *[]string,
) []server.NetworkJob {
	faked := slices.Clone(jobs)
	for i, j := range faked {
		action := fakeJobAction{job: j.Description, fail: fail, ran: ran}
		switch a := j.Apply.(type) {
		case ipv6ForwardAction, requireAction:
			continue
		case ipv6CaptureStartAction:
			a.add = action
			faked[i].Apply = a
		case recordAction:
			a.add = action
			faked[i].Apply = a
		default:
			faked[i].Apply = action
		}
		if j.Reset != nil {
			faked[i].Reset = fakeJobAction{job: "undo " + j.Description, ran: ran}
		}
	}
	return faked
}

// A failed NAT64 route skips no other NAT64 route, and a failed capture
// job skips them all.
func TestBuildJobs_Linux_NAT64ApplyPolicy(t *testing.T) {
	info := linuxTestInfo(t, []netip.Prefix{netip.MustParsePrefix("2001:db8:1::/64")})
	info.NAT64Prefixes = []netip.Prefix{
		netip.MustParsePrefix("64:ff9b::/96"),
		netip.MustParsePrefix("2001:db8:64::/96"),
	}
	const (
		anchor       = "add IPv6 capture rule for unmarked traffic"
		captureRoute = "add IPv6 route 2000::/3 to capture table"
		first        = "add IPv6 route 64:ff9b::/96 to capture table"
		second       = "add IPv6 route 2001:db8:64::/96 to capture table"
	)

	tcs := []struct {
		name    string
		fail    string
		ran     []string
		notRan  []string
		forward bool
	}{
		{
			name:    "every route applies",
			ran:     []string{captureRoute, first, second},
			forward: true,
		},
		{
			name:    "the first NAT64 route fails: the second is still added",
			fail:    first,
			ran:     []string{captureRoute, second},
			notRan:  []string{first},
			forward: true,
		},
		{
			name:    "the capture route fails: no NAT64 route is added",
			fail:    captureRoute,
			notRan:  []string{captureRoute, first, second},
			forward: true,
		},
		{
			name:   "the anchor fails: no NAT64 route is added",
			fail:   anchor,
			notRan: []string{anchor, captureRoute, first, second},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var sw ipv6Switch
			var ran []string
			jobs := fakeNetlinkJobs(buildJobs(info, &sw, zerolog.Nop()), tc.fail, &ran)

			_, err := server.ApplyJobs(zerolog.Nop(), jobs)

			require.NoError(t, err)
			assert.Equal(t, tc.forward, sw.on.Load())
			routes := slices.DeleteFunc(slices.Clone(ran), func(j string) bool {
				return !slices.Contains([]string{captureRoute, first, second}, j)
			})
			if len(routes) == 0 {
				routes = nil
			}
			assert.Equal(t, tc.ran, routes)
			for _, j := range tc.notRan {
				assert.NotContains(t, ran, j)
			}
		})
	}
}

func TestBuildJobs_Linux_ApplyPolicy(t *testing.T) {
	info := linuxTestInfo(t, []netip.Prefix{
		netip.MustParsePrefix("2001:db8:1::/64"),
		netip.MustParsePrefix("2001:db8:2::/64"),
		netip.MustParsePrefix("2001:db8:3::/64"),
	})
	ipv4Jobs := []string{
		"configure TUN interface address",
		"turn off IPv6 address generation on the TUN interface",
		"bring TUN interface up",
		"add capture rule for unmarked traffic",
		"add rule for the main table without its default route",
		"add policy routing rule",
		"add default route to capture table",
	}
	captureRules := []string{
		"add IPv6 capture rule for unmarked traffic",
		"add IPv6 rule for the main table without its default route",
	}
	ula := "add the TUN interface's IPv6 unique local address"
	from := func(n int) string {
		return fmt.Sprintf("add IPv6 rule for traffic from 2001:db8:%d::/64", n)
	}
	captureRoute := "add IPv6 route 2000::/3 to capture table"
	concat := func(parts ...[]string) []string { return slices.Concat(parts...) }

	tcs := []struct {
		name string
		fail string
		// ran are the jobs whose netlink actions ran, in order.
		ran     []string
		forward bool
		log     string
	}{
		{
			name: "every job applies: IPv6 is forwarded",
			ran: concat(
				ipv4Jobs,
				captureRules,
				[]string{ula, from(3), from(2), from(1), captureRoute},
			),
			forward: true,
			log:     ipv6ForwardNotice,
		},
		{
			name:    "a from rule fails: IPv6 is captured and refused",
			fail:    from(2),
			ran:     concat(ipv4Jobs, captureRules, []string{ula, from(3), captureRoute}),
			forward: false,
			log:     ipv6RejectWarning,
		},
		{
			name:    "the ULA fails: IPv6 is captured and refused",
			fail:    ula,
			ran:     concat(ipv4Jobs, captureRules, []string{captureRoute}),
			forward: false,
			log:     ipv6RejectWarning,
		},
		{
			name: "the anchor fails: IPv6 is neither routed into the TUN nor forwarded",
			fail: captureRules[0],
			ran:  ipv4Jobs,
		},
		{
			name: "the main lookup rule fails: IPv6 is neither routed into the TUN nor forwarded",
			fail: captureRules[1],
			ran:  concat(ipv4Jobs, captureRules[:1]),
		},
		{
			name: "addrgenmode fails: IPv6 still works",
			fail: ipv4Jobs[1],
			ran: concat(ipv4Jobs[:1], ipv4Jobs[2:], captureRules,
				[]string{ula, from(3), from(2), from(1), captureRoute}),
			forward: true,
			log:     ipv6ForwardNotice,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var sw ipv6Switch
			var logs bytes.Buffer
			var ran []string
			jobs := fakeNetlinkJobs(buildJobs(info, &sw, zerolog.New(&logs)), tc.fail, &ran)

			applied, err := server.ApplyJobs(zerolog.Nop(), jobs)

			require.NoError(t, err, "IPv4 never depends on an IPv6 job")
			assert.Equal(t, tc.ran, ran)
			assert.Equal(t, tc.forward, sw.on.Load())
			if tc.log == "" {
				assert.Empty(t, logs.String())
			} else {
				assert.Contains(t, logs.String(), tc.log)
			}
			for _, j := range applied {
				assert.NotEqual(t, tc.fail, j.Description, "the failed job is not reset")
			}

			var undone []string
			for _, j := range slices.Backward(tc.ran) {
				if j != ipv4Jobs[1] { // addrgenmode has no reset
					undone = append(undone, "undo "+j)
				}
			}
			ran = nil
			server.ResetJobs(zerolog.Nop(), applied)
			assert.Equal(t, undone, ran, "the reset undoes the applied jobs in LIFO order")
			assert.False(t, sw.on.Load(), "the reset refuses IPv6 again")
		})
	}
}

func TestIPv6FromPrefixes(t *testing.T) {
	egress := []netip.Prefix{
		netip.MustParsePrefix("fe80::1/64"),
		netip.MustParsePrefix("2001:db8:1::10/64"),
	}
	nameOf := func(index int) string { return fmt.Sprintf("if%d", index) }
	tcs := []struct {
		name   string
		egress []netip.Prefix
		addrs  map[int][]netip.Addr
		want   []netip.Prefix
		warn   string
	}{
		{
			name:   "the egress prefixes",
			egress: egress,
			addrs: map[int][]netip.Addr{
				2: {netip.MustParseAddr("2001:db8:1::10")},
				7: {netip.MustParseAddr("fd53:7064::1")},
			},
			want: []netip.Prefix{netip.MustParsePrefix("2001:db8:1::/64")},
		},
		{
			name:   "another interface holds an address of the TUN's ULA site",
			egress: egress,
			addrs: map[int][]netip.Addr{
				3: {netip.MustParseAddr("fd53:7064:0:1::9")},
				7: {netip.MustParseAddr("fd53:7064::1")},
			},
			warn: "interface if3 has an address in fd53:7064::/48",
		},
		{
			name: "an egress prefix overlaps the TUN's ULA site",
			egress: append(slices.Clone(egress),
				netip.MustParsePrefix("fd53::10/16")),
			warn: "the IPv6 prefix fd53::/16 of eth0 overlaps fd53:7064::/48",
		},
		{
			name:   "an egress prefix holds the TUN's ULA site",
			egress: []netip.Prefix{netip.MustParsePrefix("fd00::10/8")},
			warn:   "the IPv6 prefix fd00::/8 of eth0 overlaps fd53:7064::/48",
		},
		{
			name:   "no IPv6 address",
			egress: egress[:1],
			warn:   "no IPv6 address on eth0; IPv6 is refused",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			got := ipv6FromPrefixes(
				zerolog.New(&logs),
				"eth0",
				tc.egress,
				tc.addrs,
				7,
				nameOf,
			)
			assert.Equal(t, tc.want, got)
			if tc.warn == "" {
				assert.Empty(t, logs.String())
				return
			}
			assert.Contains(t, logs.String(), `"level":"warn"`)
			assert.Contains(t, logs.String(), tc.warn)
		})
	}
}

func TestCaptureRunOf(t *testing.T) {
	info := linuxTestInfo(t, []netip.Prefix{
		netip.MustParsePrefix("2001:db8:1::/64"),
		netip.MustParsePrefix("2001:db8:2::/64"),
	})
	assert.Equal(t, captureRun{
		table: 0x53504400,
		prefs: map[netutil.Family][]uint32{
			netutil.FamilyV4: {32763, 32764, 32765},
			netutil.FamilyV6: {32762, 32763, 32764, 32765},
		},
	}, captureRunOf(info))

	info.IPv6MainRulePref, info.IPv6FromRulePrefs, info.IPv6CaptureRulePref = 0, nil, 0
	assert.Equal(t, captureRun{
		table: 0x53504400,
		prefs: map[netutil.Family][]uint32{netutil.FamilyV4: {32763, 32764, 32765}},
	}, captureRunOf(info))
}

// assertJobsTagged checks that every rule and route the jobs add carries
// TUN mode's tag, and that every rule the capture table goes with is in
// it, so the leftover search can find them.
func assertJobsTagged(t *testing.T, jobs []server.NetworkJob) {
	t.Helper()
	for _, j := range jobs {
		switch a := unwrapCaptureStart(j.Apply).(type) {
		case ruleAction:
			assert.True(t, isTagged(a.rule), "untagged rule: %s", a)
		case routeAction:
			assert.Equal(t, captureProtocol, a.entry.Protocol, "untagged route: %s", a)
			assert.True(t, inCaptureTableRange(a.entry.Table), "route table: %s", a)
		}
	}
}

// unwrapCaptureStart returns the action that a, when it is an
// ipv6CaptureStartAction or a recordAction, runs, or a itself.
func unwrapCaptureStart(a server.NetworkAction) server.NetworkAction {
	switch w := a.(type) {
	case ipv6CaptureStartAction:
		return w.add
	case recordAction:
		return w.add
	}
	return a
}

// assertMainUntouched checks that no job adds a route to the main table:
// every route goes to the capture table, and the rules that look up main
// suppress its default route, except the rules for traffic from physIP
// and from the IPv6 egress prefixes, which look main up in full.
func assertMainUntouched(t *testing.T, jobs []server.NetworkJob, physIP netip.Addr) {
	t.Helper()
	fullLookups := 0
	for _, j := range jobs {
		switch a := unwrapCaptureStart(j.Apply).(type) {
		case routeAction:
			assert.NotEqual(t, mainTable, a.entry.Table, "route in main: %s", a)
		case ruleAction:
			if a.rule.Table != mainTable {
				continue
			}
			if isFromShape(a.rule) && a.rule.Src.Addr() == physIP {
				fullLookups++
				continue
			}
			if isFromShape6(a.rule) && j.Group == ipv6EgressGroup {
				continue
			}
			assert.True(t, isMainLookupShape(a.rule),
				"rule looking up main suppresses its default: %s", a)
		}
	}
	assert.Equal(t, 1, fullLookups, "rules looking up main in full from %s", physIP)
}

// assertResetUndoesApply checks that each job's Reset undoes what its
// Apply does.
func assertResetUndoesApply(t *testing.T, jobs []server.NetworkJob) {
	t.Helper()
	for _, j := range jobs {
		switch a := unwrapCaptureStart(j.Apply).(type) {
		case ruleAction:
			assert.Equal(t, ruleAction{add: false, rule: a.rule}, j.Reset, j.Description)
		case routeAction:
			assert.Equal(t,
				routeAction{add: false, entry: a.entry, dev: a.dev}, j.Reset, j.Description)
		case addressAction:
			assert.Equal(t,
				addressAction{add: false, addr: a.addr, dev: a.dev}, j.Reset, j.Description)
		case linkAction:
			assert.Equal(t,
				linkAction{up: false, index: a.index, dev: a.dev}, j.Reset, j.Description)
		case ipv6ForwardAction:
			assert.Equal(t, ipv6ForwardAction{sw: a.sw, on: false}, j.Reset, j.Description)
		case requireAction:
			assert.Nil(t, j.Reset, "a guard changes nothing: %s", j.Description)
		case addrGenModeNoneAction:
			assert.Nil(
				t,
				j.Reset,
				"the TUN goes away with its addrgenmode: %s",
				j.Description,
			)
		default:
			t.Errorf("%s: unexpected action %T", j.Description, j.Apply)
		}
	}
}

func TestCheckRuleProtocol(t *testing.T) {
	release := func() string { return "4.14.0-test" }
	someRules := func() ([]tables.Rule, error) { return defaultRules, nil }
	supported := func(ok bool) func() (bool, error) {
		return func() (bool, error) { return ok, nil }
	}

	tcs := []struct {
		name      string
		rules     func() ([]tables.Rule, error)
		supported func() (bool, error)
		want      []string
	}{
		{name: "tags kept", rules: someRules, supported: supported(true)},
		{
			name:      "tags dropped",
			rules:     someRules,
			supported: supported(false),
			want:      []string{"4.17", "4.14.0-test"},
		},
		{
			name: "no policy routing",
			rules: func() ([]tables.Rule, error) {
				return nil, fmt.Errorf("rules: %w", syscall.EAFNOSUPPORT)
			},
			supported: supported(false),
			want:      []string{"CONFIG_IP_MULTIPLE_TABLES", "4.14.0-test"},
		},
		{
			name:      "dump failed",
			rules:     func() ([]tables.Rule, error) { return nil, errors.New("dump failed") },
			supported: supported(false),
			want:      []string{"dump failed"},
		},
		{
			name:      "no IPv4 rules",
			rules:     func() ([]tables.Rule, error) { return nil, nil },
			supported: supported(false),
			want:      []string{"shows none", "4.14.0-test"},
		},
		{
			name:  "support check failed",
			rules: someRules,
			supported: func() (bool, error) {
				return false, errors.New("check failed")
			},
			want: []string{"check failed"},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			err := checkRuleProtocol(tc.rules, tc.supported, release)
			if tc.want == nil {
				assert.NoError(t, err)
				return
			}
			require.Error(t, err)
			for _, w := range tc.want {
				assert.Contains(t, err.Error(), w)
			}
		})
	}
}

func TestTUNFlagsPersistent(t *testing.T) {
	persistent, err := tunFlagsPersistent("0x1002\n")
	require.NoError(t, err)
	assert.False(t, persistent)

	persistent, err = tunFlagsPersistent("0x1802\n")
	require.NoError(t, err)
	assert.True(t, persistent)

	_, err = tunFlagsPersistent("garbage")
	assert.Error(t, err)
}

func TestIPv6Disabled(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return path
	}

	assert.True(t, ipv6Disabled(write("disabled", "1\n")))
	assert.False(t, ipv6Disabled(write("enabled", "0\n")))
	assert.False(t, ipv6Disabled(filepath.Join(dir, "missing")))
}

// linuxTestInfoIPv6Only returns the network info of a run on an IPv6-only
// host with defaultRules whose IPv6 egress interface has the prefixes
// from: no IPv4 egress, so no IPv4 addresses or prefs.
func linuxTestInfoIPv6Only(t *testing.T, from []netip.Prefix) *tunNetworkInfoLinux {
	t.Helper()
	info := linuxTestInfo(t, from)
	ipv6Prefs, _, err := freeRulePrefs(defaultRules, 2+len(from))
	require.NoError(t, err)
	prefs := assignRulePrefs(nil, ipv6Prefs)
	info.PhysIfaceIP, info.TunLocalIP, info.TunRemoteIP = netip.Addr{}, netip.Addr{}, netip.Addr{}
	info.MainRulePref, info.FromRulePref, info.CaptureRulePref = prefs.main, prefs.from, prefs.capture
	info.IPv6Only = true
	return info
}

func TestBuildJobs_Linux_IPv6Only(t *testing.T) {
	info := linuxTestInfoIPv6Only(
		t,
		[]netip.Prefix{netip.MustParsePrefix("2001:db8:1::/64")},
	)
	info.NAT64Prefixes = []netip.Prefix{netip.MustParsePrefix("64:ff9b::/96")}

	var sw ipv6Switch
	jobs := buildJobs(info, &sw, zerolog.Nop())

	assert.Equal(t, []jobRow{
		{
			"turn off IPv6 address generation on the TUN interface",
			"ip link set dev tun-spoofdpi addrgenmode none",
			"",
			true, "",
		},
		{
			"bring TUN interface up",
			"ip link set dev tun-spoofdpi up",
			"ip link set dev tun-spoofdpi down",
			false, "",
		},
		{
			"add IPv6 capture rule for unmarked traffic",
			"ip -6 rule add pref 32765 fwmark 0/0xffffffff lookup 1397769216 protocol 213",
			"ip -6 rule del pref 32765 fwmark 0/0xffffffff lookup 1397769216 protocol 213",
			false, ipv6CaptureGroup,
		},
		{
			"add IPv6 rule for the main table without its default route",
			"ip -6 rule add pref 32764 lookup main suppress_prefixlength 0 protocol 213",
			"ip -6 rule del pref 32764 lookup main suppress_prefixlength 0 protocol 213",
			false, ipv6CaptureGroup,
		},
		{
			"check that the IPv6 capture rules were added",
			"require the IPv6 capture rules",
			"",
			false, ipv6EgressGroup,
		},
		{
			"add the TUN interface's IPv6 unique local address",
			"ip -6 addr add fd53:7064::1/128 dev tun-spoofdpi",
			"ip -6 addr del fd53:7064::1/128 dev tun-spoofdpi",
			false, ipv6EgressGroup,
		},
		{
			"add IPv6 rule for traffic from 2001:db8:1::/64",
			"ip -6 rule add pref 32763 from 2001:db8:1::/64 lookup main protocol 213",
			"ip -6 rule del pref 32763 from 2001:db8:1::/64 lookup main protocol 213",
			false, ipv6EgressGroup,
		},
		{
			"forward IPv6 in the TUN netstack",
			"forward IPv6 in the TUN netstack",
			"refuse IPv6 in the TUN netstack",
			false, ipv6EgressGroup,
		},
		{
			"add IPv6 route 2000::/3 to capture table",
			"ip -6 route add 2000::/3 dev tun-spoofdpi table 1397769216 proto 213",
			"ip -6 route del 2000::/3 dev tun-spoofdpi table 1397769216 proto 213",
			false, ipv6CaptureGroup,
		},
		{
			"add IPv6 route 64:ff9b::/96 to capture table",
			"ip -6 route add 64:ff9b::/96 dev tun-spoofdpi table 1397769216 proto 213",
			"ip -6 route del 64:ff9b::/96 dev tun-spoofdpi table 1397769216 proto 213",
			false, "requires " + ipv6CaptureGroup,
		},
	}, rowsOf(jobs))
	assertJobsTagged(t, jobs)
	assertResetUndoesApply(t, jobs)
	for _, j := range jobs {
		switch a := unwrapCaptureStart(j.Apply).(type) {
		case ruleAction:
			assert.Equal(t, netutil.FamilyV6, a.rule.Family, "no IPv4 rule: %s", a)
		case routeAction:
			assert.True(t, a.entry.Dst.Addr().Is6(), "no IPv4 route: %s", a)
			assert.NotEqual(t, mainTable, a.entry.Table, "route in main: %s", a)
		case addressAction:
			assert.True(t, a.addr.Local.Is6(), "no IPv4 address: %s", a)
		}
	}
}

// Every IPv6 job but addrgenmode is required on an IPv6-only network: a
// failed one fails the run and rolls back the jobs before it, while a
// failed addrgenmode is skipped.
func TestBuildJobs_Linux_IPv6OnlyApplyPolicy(t *testing.T) {
	info := linuxTestInfoIPv6Only(
		t,
		[]netip.Prefix{netip.MustParsePrefix("2001:db8:1::/64")},
	)
	info.NAT64Prefixes = []netip.Prefix{netip.MustParsePrefix("64:ff9b::/96")}
	var sw ipv6Switch
	built := buildJobs(info, &sw, zerolog.Nop())
	resettable := map[string]bool{}
	for _, j := range built {
		resettable[j.Description] = j.Reset != nil
	}

	for _, j := range built {
		if _, ok := j.Apply.(ipv6ForwardAction); ok {
			continue
		}
		if _, ok := j.Apply.(requireAction); ok {
			continue
		}
		if _, ok := j.Apply.(addrGenModeNoneAction); ok {
			t.Run(j.Description+" is optional", func(t *testing.T) {
				var ran []string
				jobs := fakeNetlinkJobs(
					buildJobs(info, &sw, zerolog.Nop()),
					j.Description,
					&ran,
				)

				applied, err := server.ApplyJobs(zerolog.Nop(), jobs)

				require.NoError(t, err)
				assert.Len(t, applied, len(jobs)-1)
				assert.True(t, sw.on.Load(), "IPv6 is forwarded")
				server.ResetJobs(zerolog.Nop(), applied)
			})
			continue
		}
		t.Run(j.Description, func(t *testing.T) {
			var ran []string
			jobs := fakeNetlinkJobs(buildJobs(info, &sw, zerolog.Nop()), j.Description, &ran)

			applied, err := server.ApplyJobs(zerolog.Nop(), jobs)

			require.Error(t, err)
			assert.ErrorContains(t, err, "injected failure")
			assert.Nil(t, applied)
			assert.False(t, sw.on.Load(), "the rollback refuses IPv6 again")
			for _, r := range ran {
				if !strings.HasPrefix(r, "undo ") && resettable[r] {
					assert.Contains(t, ran, "undo "+r, "the rollback undoes %s", r)
				}
			}
		})
	}
}

func TestCaptureRunOf_IPv6Only(t *testing.T) {
	info := linuxTestInfoIPv6Only(
		t,
		[]netip.Prefix{netip.MustParsePrefix("2001:db8:1::/64")},
	)
	assert.Equal(t, captureRun{
		table: 0x53504400,
		prefs: map[netutil.Family][]uint32{netutil.FamilyV6: {32763, 32764, 32765}},
	}, captureRunOf(info))
}

// TestBuildJobs_Linux_IPv6OnlyCrashLeftovers checks that the leftover
// search removes what an IPv6-only run leaves after a crash after each of
// its jobs: its rules, and its routes when something restored them without
// the TUN.
func TestBuildJobs_Linux_IPv6OnlyCrashLeftovers(t *testing.T) {
	info := linuxTestInfoIPv6Only(t, []netip.Prefix{
		netip.MustParsePrefix("2001:db8:1::/64"),
		netip.MustParsePrefix("2001:db8:2::/64"),
	})
	info.NAT64Prefixes = []netip.Prefix{netip.MustParsePrefix("64:ff9b::/96")}
	var sw ipv6Switch
	jobs := buildJobs(info, &sw, zerolog.Nop())

	for n := 1; n <= len(jobs); n++ {
		for _, keepRoutes := range []bool{false, true} {
			name := fmt.Sprintf("after %d jobs, routes kept %v", n, keepRoutes)
			t.Run(name, func(t *testing.T) {
				var rules []tables.Rule
				var routes []tables.RouteEntry
				for _, j := range jobs[:n] {
					switch a := unwrapCaptureStart(j.Apply).(type) {
					case ruleAction:
						rules = append(rules, dumpedRule(a.rule))
					case routeAction:
						if keepRoutes {
							e := a.entry
							e.Oif, e.Metric = 0, 1024
							routes = append(routes, e)
						}
					}
				}
				f := newFakeNetlink(append(defaultHostRules(), rules...), routes)

				lines := runCleanup(t, f)

				assert.Equal(t, defaultHostRules(), f.allRules())
				assert.Empty(t, f.allRoutes())
				assert.Equal(t, len(rules)+len(routes), removed(lines))
				assert.Empty(t, warnings(lines))
			})
		}
	}
}

func TestCheckIPv6OnlyRoutable_Linux(t *testing.T) {
	assert.NoError(t, checkIPv6OnlyRoutable(true, true, false))
	assert.EqualError(t, checkIPv6OnlyRoutable(false, true, false),
		"IPv6-only network: TUN mode needs an IPv6 egress")
	assert.EqualError(t, checkIPv6OnlyRoutable(true, false, false),
		"IPv6-only network: no IPv6 route to the internet was found")
	assert.EqualError(t, checkIPv6OnlyRoutable(true, true, true),
		"IPv6-only network: IPv6 is disabled on tun-spoofdpi (disable_ipv6 is 1)")
}

func TestCheckIPv6OnlyFromPrefixes(t *testing.T) {
	assert.NoError(t, checkIPv6OnlyFromPrefixes(
		[]netip.Prefix{netip.MustParsePrefix("2001:db8:1::/64")}, "eth0"))
	assert.EqualError(t, checkIPv6OnlyFromPrefixes(nil, "eth0"),
		"IPv6-only network: the TUN cannot forward IPv6 from eth0, "+
			"as the warning above tells")
}

func TestIPv6RulePrefs(t *testing.T) {
	v6Rules := func(rules ...tables.Rule) func(netutil.Family) ([]tables.Rule, error) {
		return func(fam netutil.Family) ([]tables.Rule, error) {
			require.Equal(t, netutil.FamilyV6, fam)
			return rules, nil
		}
	}
	dumpFails := func(netutil.Family) ([]tables.Rule, error) {
		return nil, syscall.EAFNOSUPPORT
	}

	t.Run("prefs below the main rule", func(t *testing.T) {
		for _, required := range []bool{false, true} {
			prefs, err := ipv6RulePrefs(zerolog.Nop(), v6Rules(defaultRules...), 3, required)
			require.NoError(t, err)
			assert.Equal(t, []uint32{32763, 32764, 32765}, prefs)
		}
	})

	for _, tc := range []struct {
		name  string
		rules func(netutil.Family) ([]tables.Rule, error)
		what  string
	}{
		{"the dump fails", dumpFails, "failed to list IPv6 rules"},
		{"no main rule", v6Rules(lookupRule(0, 255)), "failed to choose IPv6 rule prefs"},
	} {
		t.Run(tc.name+" is fatal when required", func(t *testing.T) {
			var logs bytes.Buffer
			prefs, err := ipv6RulePrefs(zerolog.New(&logs), tc.rules, 3, true)

			require.Error(t, err)
			assert.ErrorContains(t, err, tc.what+": ")
			assert.Nil(t, prefs)
			assert.Empty(t, logs.String())
		})
		t.Run(tc.name+" is a warning otherwise", func(t *testing.T) {
			var logs bytes.Buffer
			prefs, err := ipv6RulePrefs(zerolog.New(&logs), tc.rules, 3, false)

			require.NoError(t, err)
			assert.Nil(t, prefs)
			assert.Contains(t, logs.String(), `"level":"warn"`)
			assert.Contains(t, logs.String(), tc.what+"; IPv6 is not routed into the TUN")
		})
	}
}
