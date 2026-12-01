package netconfig

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/sysnet/tables"
)

func TestFreeCaptureTable(t *testing.T) {
	table, err := freeCaptureTable(defaultRules, []tables.RouteEntry{mainRoute()})
	require.NoError(t, err)
	assert.Equal(t, captureTableFirst, table)

	ipv6Route := captureRoute(netutil.FamilyV6, captureTableFirst, 3)
	ruleOfSecond := lookupRule(100, captureTableFirst+1)
	table, err = freeCaptureTable(
		append([]tables.Rule{ruleOfSecond}, defaultRules...),
		[]tables.RouteEntry{ipv6Route},
	)
	require.NoError(t, err)
	assert.Equal(t, captureTableFirst+2, table,
		"a table with an IPv6 route or a rule that looks it up is taken")

	var full []tables.RouteEntry
	for id := captureTableFirst; id <= captureTableLast; id++ {
		full = append(full, captureRoute(netutil.FamilyV4, id, 3))
	}
	_, err = freeCaptureTable(nil, full)
	assert.Error(t, err)
}

func TestIPRuleCommand(t *testing.T) {
	src := lookupRule(100, 300)
	src.Src = netip.MustParsePrefix("10.0.0.0/8")
	src.TOS = 0x10

	tcs := []struct {
		rule tables.Rule
		want string
	}{
		{
			captureRule(netutil.FamilyV4, 32765, captureTableFirst),
			"ip rule del pref 32765 fwmark 0/0xffffffff lookup 1397769216 protocol 213",
		},
		{
			dumpedRule(captureRule(netutil.FamilyV6, 32765, captureTableFirst)),
			"ip -6 rule del pref 32765 fwmark 0/0xffffffff lookup 1397769216 protocol 213",
		},
		{src, "ip rule del pref 100 from 10.0.0.0/8 tos 0x10 lookup 300"},
	}
	for _, tc := range tcs {
		assert.Equal(t, tc.want, ipRuleCommand("del", tc.rule))
	}
}

func TestIPRouteCommand(t *testing.T) {
	assert.Equal(t,
		"ip route add default dev tun-spoofdpi table 1397769216 proto 213",
		ipRouteCommand("add",
			captureRoute(netutil.FamilyV4, captureTableFirst, 3), "tun-spoofdpi"),
	)
	assert.Equal(t,
		"ip -6 route del 2000::/3 table 1397769216 proto 213",
		ipRouteCommand("del", captureRoute(netutil.FamilyV6, captureTableFirst, 3), ""),
	)
	assert.Equal(t,
		"ip route del default via 192.168.1.1 table main proto 16",
		ipRouteCommand("del", mainRoute(), ""),
	)
}

func TestIsCaptureRouteShape(t *testing.T) {
	assert.True(t, isCaptureRouteShape(captureRoute(netutil.FamilyV4, tableA, 0)))
	assert.True(t, isCaptureRouteShape(captureRoute(netutil.FamilyV6, tableA, 0)))
	assert.False(t, isCaptureRouteShape(mainRoute()), "a route through a gateway")

	narrow := captureRoute(netutil.FamilyV4, tableA, 0)
	narrow.Dst = netip.MustParsePrefix("10.0.0.0/8")
	assert.False(t, isCaptureRouteShape(narrow))

	ipv6Default := captureRoute(netutil.FamilyV6, tableA, 0)
	ipv6Default.Dst = netip.MustParsePrefix("::/0")
	assert.False(t, isCaptureRouteShape(ipv6Default))
}

func TestIsCaptureRouteShape_NAT64(t *testing.T) {
	for _, dst := range []string{"64:ff9b::/96", "2001:db8:100::/40", "2001:db8::/32"} {
		e := nat64CaptureRoute(tableA, 7, netip.MustParsePrefix(dst))
		assert.True(t, isCaptureRouteShape(e), dst)
	}
	for _, dst := range []string{"64:ff9b::/80", "fd00::/8", "::/0", "64:ff9b:0:0:100::/96"} {
		e := nat64CaptureRoute(tableA, 7, netip.MustParsePrefix(dst))
		assert.False(t, isCaptureRouteShape(e), "not a NAT64 prefix: %s", dst)
	}
	viaGateway := nat64CaptureRoute(tableA, 7, netip.MustParsePrefix("64:ff9b::/96"))
	viaGateway.Gateway = netip.MustParseAddr("fe80::1")
	assert.False(t, isCaptureRouteShape(viaGateway), "a route through a gateway")
}

func TestFromRule6(t *testing.T) {
	r := fromRule6(32764, netip.MustParsePrefix("2001:db8:1::/64"))
	assert.Equal(t,
		"ip -6 rule add pref 32764 from 2001:db8:1::/64 lookup main protocol 213",
		ipRuleCommand("add", r),
	)
	assert.True(t, isTagged(r))
	assert.True(t, isFromShape6(r))
	assert.True(t, isFromShape6(dumpedRule(r)))
	assert.False(t, isFromShape(r), "the IPv4 shape stays IPv4 only")
	assert.False(t, isMainRule(r))
	assert.False(t, isMainLookupShape(r))
}

func TestIsFromShape6(t *testing.T) {
	base := fromRule6(32764, netip.MustParsePrefix("2001:db8::/48"))
	tcs := []struct {
		name   string
		change func(*tables.Rule)
		want   bool
	}{
		{"from rule", func(*tables.Rule) {}, true},
		{"untagged", func(r *tables.Rule) { r.HasProtocol, r.Protocol = false, 0 }, true},
		{"single address", func(r *tables.Rule) {
			r.Src = netip.MustParsePrefix("2001:db8::1/128")
		}, true},
		{"IPv4", func(r *tables.Rule) {
			r.Family, r.Src = netutil.FamilyV4, netip.MustParsePrefix("192.0.2.1/32")
		}, false},
		{"no source", func(r *tables.Rule) { r.Src = netip.Prefix{} }, false},
		{"marked", func(r *tables.Rule) { r.Fwmark, r.HasFwmark = 1, true }, false},
		{"masked", func(r *tables.Rule) { r.Fwmask, r.HasFwmask = 0xff, true }, false},
		{"other table", func(r *tables.Rule) { r.Table = 100 }, false},
		{"suppressed", func(r *tables.Rule) {
			r.SuppressPrefixlen, r.HasSuppressPrefixlen = 0, true
		}, false},
		{"not", func(r *tables.Rule) { r.Invert = true }, false},
		{"tos", func(r *tables.Rule) { r.TOS = 0x10 }, false},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			r := base
			tc.change(&r)
			assert.Equal(t, tc.want, isFromShape6(r))
		})
	}
}

func TestIPv6SourcePrefixes(t *testing.T) {
	prefixes := func(ss ...string) []netip.Prefix {
		var ps []netip.Prefix
		for _, s := range ss {
			ps = append(ps, netip.MustParsePrefix(s))
		}
		return ps
	}
	tcs := []struct {
		name  string
		addrs []netip.Prefix
		want  []netip.Prefix
	}{
		{name: "none"},
		{
			name:  "IPv4, link-local, loopback and multicast are left out",
			addrs: prefixes("192.0.2.10/24", "fe80::1/64", "::1/128", "ff02::1/128"),
		},
		{
			name: "global, temporary and unique local addresses, masked and sorted",
			addrs: prefixes(
				"2001:db8:2::10/64",
				"fe80::1/64",
				"2001:db8:1::10/64",
				"2001:db8:1::abcd/64",
				"fd00:1::10/64",
				"2001:db8:1::/56",
			),
			want: prefixes(
				"2001:db8:1::/56",
				"2001:db8:1::/64",
				"2001:db8:2::/64",
				"fd00:1::/64",
			),
		},
		{
			name: "a zone is dropped",
			addrs: []netip.Prefix{
				netip.PrefixFrom(netip.MustParseAddr("2001:db8::1%eth0"), 64),
			},
			want: prefixes("2001:db8::/64"),
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, ipv6SourcePrefixes(tc.addrs))
		})
	}
}
