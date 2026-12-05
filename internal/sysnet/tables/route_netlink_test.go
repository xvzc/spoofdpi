package tables

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/sysnet/netlink"
)

var (
	linuxAFInet  = netlink.AddressFamily(netutil.FamilyV4)
	linuxAFInet6 = netlink.AddressFamily(netutil.FamilyV6)
)

// TestRouteMessageConversion checks that every field of a RouteEntry
// that AddRoute and DeleteRoute send reaches the netlink message, and that
// a dumped message converts back to the same RouteEntry.
func TestRouteMessageConversion(t *testing.T) {
	full := RouteEntry{
		Table:      0x53504401,
		Dst:        netip.MustParsePrefix("2000::/3"),
		Oif:        9,
		Gateway:    netip.MustParseAddr("fe80::1"),
		Metric:     1024,
		Protocol:   213,
		Scope:      200,
		Type:       6,
		TOS:        0x10,
		OtherAttrs: []uint16{12},
	}
	assert.Equal(t, netlink.RouteMessage{
		Family:            linuxAFInet6,
		DestinationLength: 3,
		TOS:               0x10,
		Protocol:          213,
		Scope:             200,
		Type:              6,
		Table:             0x53504401,
		OutputInterface:   9,
		Destination:       netip.MustParseAddr("2000::"),
		Gateway:           netip.MustParseAddr("fe80::1"),
		Metric:            1024,
	}, netlinkRouteMessage(full), "OtherAttrs are not sent")

	defaultRoute := RouteEntry{
		Table:    254,
		Dst:      netip.MustParsePrefix("0.0.0.0/0"),
		Oif:      2,
		Protocol: 213,
		Scope:    RouteScopeLink,
		Type:     RouteTypeUnicast,
	}
	m := netlinkRouteMessage(defaultRoute)
	assert.Equal(t, linuxAFInet, m.Family)
	assert.Equal(t, uint8(0), m.DestinationLength)

	for _, e := range []RouteEntry{full, defaultRoute} {
		m := netlinkRouteMessage(e)
		m.OtherAttributes = e.OtherAttrs
		got, err := routeEntryFromMessage(m, netutil.FamilyOf(e.Dst.Addr()))
		require.NoError(t, err)
		assert.Equal(t, e, got)
	}
}

func TestRouteEntryFromMessage(t *testing.T) {
	tcs := []struct {
		name  string
		fam   netutil.Family
		route netlink.RouteMessage
		want  RouteEntry
	}{
		{
			name: "ipv4 default dev in a 32-bit table",
			fam:  netutil.FamilyV4,
			route: netlink.RouteMessage{
				Family:          linuxAFInet,
				Table:           0x53504401,
				OutputInterface: 9,
				Protocol:        213,
				Scope:           RouteScopeLink,
				Type:            netlink.RouteTypeUnicast,
			},
			want: RouteEntry{
				Table:    0x53504401,
				Dst:      netip.MustParsePrefix("0.0.0.0/0"),
				Oif:      9,
				Protocol: 213,
				Scope:    RouteScopeLink,
				Type:     RouteTypeUnicast,
			},
		},
		{
			name: "ipv4 prefix via gateway",
			fam:  netutil.FamilyV4,
			route: netlink.RouteMessage{
				Family:            linuxAFInet,
				DestinationLength: 24,
				Table:             254,
				Destination:       netip.MustParseAddr("192.0.2.0"),
				OutputInterface:   2,
				Gateway:           netip.MustParseAddr("10.0.0.1"),
				Protocol:          4,
				Type:              netlink.RouteTypeUnicast,
			},
			want: RouteEntry{
				Table:    254,
				Dst:      netip.MustParsePrefix("192.0.2.0/24"),
				Oif:      2,
				Gateway:  netip.MustParseAddr("10.0.0.1"),
				Protocol: 4,
				Type:     RouteTypeUnicast,
			},
		},
		{
			name: "metric, tos and other attributes",
			fam:  netutil.FamilyV4,
			route: netlink.RouteMessage{
				Family:          linuxAFInet,
				TOS:             0x10,
				Table:           254,
				Metric:          600,
				PreferredSource: netip.MustParseAddr("10.0.0.2"),
				Protocol:        16,
				Type:            netlink.RouteTypeUnicast,
				// RTA_PREFSRC and RTA_MULTIPATH.
				OtherAttributes: []uint16{7, netlink.RouteAttributeMultipath},
			},
			want: RouteEntry{
				Table:      254,
				Dst:        netip.MustParsePrefix("0.0.0.0/0"),
				Metric:     600,
				Protocol:   16,
				Type:       RouteTypeUnicast,
				TOS:        0x10,
				OtherAttrs: []uint16{7, netlink.RouteAttributeMultipath},
			},
		},
		{
			name: "ipv6 default via link-local gateway",
			fam:  netutil.FamilyV6,
			route: netlink.RouteMessage{
				Family:          linuxAFInet6,
				Table:           254,
				Gateway:         netip.MustParseAddr("fe80::1"),
				OutputInterface: 2,
				Protocol:        9,
				Type:            netlink.RouteTypeUnicast,
			},
			want: RouteEntry{
				Table:    254,
				Dst:      netip.MustParsePrefix("::/0"),
				Oif:      2,
				Gateway:  netip.MustParseAddr("fe80::1"),
				Protocol: 9,
				Type:     RouteTypeUnicast,
			},
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			got, err := routeEntryFromMessage(tc.route, tc.fam)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}

	t.Run("prefix without its destination", func(t *testing.T) {
		_, err := routeEntryFromMessage(netlink.RouteMessage{
			Family: linuxAFInet, DestinationLength: 24,
		}, netutil.FamilyV4)
		assert.Error(t, err)
	})

	t.Run("destination of another family", func(t *testing.T) {
		_, err := routeEntryFromMessage(netlink.RouteMessage{
			Family:            linuxAFInet,
			DestinationLength: 24,
			Destination:       netip.MustParseAddr("2001:db8::"),
		}, netutil.FamilyV4)
		assert.Error(t, err)
	})
}

func TestRouteEntryStringWithNames(t *testing.T) {
	e := RouteEntry{
		Table: 254,
		Dst:   netip.MustParsePrefix("192.0.2.0/24"),
		Oif:   2,
	}
	names := map[int]string{2: "eth0"}
	lookup := func(i int) string { return names[i] }

	assert.Equal(t, "192.0.2.0/24 dev eth0 table 254 proto 0 scope 0 type 0",
		e.StringWithNames(lookup))
	e.Oif = 3
	assert.Equal(t, "192.0.2.0/24 dev 3 table 254 proto 0 scope 0 type 0",
		e.StringWithNames(lookup), "an unknown index stays an index")
	assert.Equal(t, e.String(), e.StringWithNames(nil))
}

func TestRouteEntryString(t *testing.T) {
	assert.Equal(
		t,
		"default dev 9 table 1397769217 proto 213 scope 253 type 0",
		RouteEntry{
			Table:    0x53504401,
			Dst:      netip.MustParsePrefix("0.0.0.0/0"),
			Oif:      9,
			Protocol: 213,
			Scope:    RouteScopeLink,
		}.String(),
	)
	assert.Equal(
		t,
		"2000::/3 via fe80::1 dev 2 table 254 proto 0 scope 0 type 1",
		RouteEntry{
			Table:   254,
			Dst:     netip.MustParsePrefix("2000::/3"),
			Oif:     2,
			Gateway: netip.MustParseAddr("fe80::1"),
			Type:    RouteTypeUnicast,
		}.String(),
	)
}

func TestCheckRoute(t *testing.T) {
	valid := RouteEntry{
		Table:    0x53504401,
		Dst:      netip.MustParsePrefix("0.0.0.0/0"),
		Oif:      9,
		Protocol: 213,
	}
	with := func(edit func(r *RouteEntry)) RouteEntry {
		r := valid
		edit(&r)
		return r
	}

	tcs := []struct {
		name      string
		route     RouteEntry
		addErr    bool
		deleteErr bool
	}{
		{name: "valid", route: valid},
		{
			name:      "no destination",
			route:     with(func(r *RouteEntry) { r.Dst = netip.Prefix{} }),
			addErr:    true,
			deleteErr: true,
		},
		{
			name: "host bits set",
			route: with(func(r *RouteEntry) {
				r.Dst = netip.MustParsePrefix("192.0.2.1/24")
			}),
			addErr:    true,
			deleteErr: true,
		},
		{
			name: "gateway of another family",
			route: with(func(r *RouteEntry) {
				r.Gateway = netip.MustParseAddr("fe80::1")
			}),
			addErr:    true,
			deleteErr: true,
		},
		{
			name:      "delete without a table",
			route:     with(func(r *RouteEntry) { r.Table = 0 }),
			deleteErr: true,
		},
		{
			name:      "delete without a protocol tag",
			route:     with(func(r *RouteEntry) { r.Protocol = 0 }),
			deleteErr: true,
		},
		{
			name:      "delete with a TOS",
			route:     with(func(r *RouteEntry) { r.TOS = 0x10 }),
			deleteErr: true,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.addErr, checkRoute(tc.route) != nil, "add")
			assert.Equal(t, tc.deleteErr, checkRouteDelete(tc.route) != nil, "delete")
		})
	}
}

func TestRouteDeleteAmbiguous(t *testing.T) {
	target := RouteEntry{
		Table:    0x53504401,
		Dst:      netip.MustParsePrefix("0.0.0.0/0"),
		Oif:      9,
		Protocol: 213,
		Scope:    RouteScopeLink,
		Type:     RouteTypeUnicast,
	}
	target6 := RouteEntry{
		Table:      0x53504401,
		Dst:        netip.MustParsePrefix("2000::/3"),
		Oif:        9,
		Metric:     1024,
		Protocol:   213,
		Type:       RouteTypeUnicast,
		OtherAttrs: []uint16{12, 20},
	}
	with := func(r RouteEntry, edit func(r *RouteEntry)) RouteEntry {
		edit(&r)
		return r
	}

	tcs := []struct {
		name   string
		target RouteEntry
		dump   []RouteEntry
		want   bool
	}{
		{name: "empty dump", target: target},
		{name: "only the target", target: target, dump: []RouteEntry{target}},
		{
			name:   "routes of other tables, prefixes, tags and links",
			target: target,
			dump: []RouteEntry{
				with(target, func(r *RouteEntry) { r.Table = 254 }),
				with(target, func(r *RouteEntry) {
					r.Dst = netip.MustParsePrefix("0.0.0.0/1")
				}),
				with(target, func(r *RouteEntry) { r.Protocol = 4 }),
				with(target, func(r *RouteEntry) { r.Oif = 2 }),
				with(target, func(r *RouteEntry) { r.Scope = RouteScopeUniverse }),
				target,
			},
		},
		{
			name:   "a route with a gateway on the same link",
			target: target,
			dump: []RouteEntry{target, with(target, func(r *RouteEntry) {
				r.Gateway = netip.MustParseAddr("192.0.2.1")
			})},
			want: true,
		},
		{
			name:   "the TOS is not compared",
			target: target,
			dump:   []RouteEntry{target, with(target, func(r *RouteEntry) { r.TOS = 0x10 })},
			want:   true,
		},
		{
			name:   "another metric",
			target: target,
			dump:   []RouteEntry{target, with(target, func(r *RouteEntry) { r.Metric = 5 })},
			want:   true,
		},
		{
			name:   "a multipath route hides its links",
			target: target,
			dump: []RouteEntry{target, with(target, func(r *RouteEntry) {
				r.Oif = 0
				r.OtherAttrs = []uint16{netlink.RouteAttributeMultipath}
			})},
			want: true,
		},
		{
			name:   "target missing but another route matches",
			target: target,
			dump: []RouteEntry{with(target, func(r *RouteEntry) {
				r.OtherAttrs = []uint16{7} // RTA_PREFSRC
			})},
			want: true,
		},
		{
			name:   "ipv6 ignores the scope",
			target: target6,
			dump: []RouteEntry{target6, with(target6, func(r *RouteEntry) {
				r.Scope = RouteScopeLink
			})},
			want: true,
		},
		{
			name:   "ipv6 compares the metric",
			target: target6,
			dump: []RouteEntry{
				target6,
				with(target6, func(r *RouteEntry) { r.Metric = 1 }),
			},
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, RouteDeleteAmbiguous(tc.target, tc.dump))
		})
	}
}
