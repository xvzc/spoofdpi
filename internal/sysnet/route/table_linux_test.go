package route

import (
	"errors"
	"net/netip"
	"slices"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/sysnet/netlink"
	"github.com/xvzc/spoofdpi/internal/testutil"
	"golang.org/x/sys/unix"
)

// TestScopes_MatchOS checks the route scopes against the Linux
// definitions.
func TestScopes_MatchOS(t *testing.T) {
	assert.Equal(t, unix.RT_SCOPE_UNIVERSE, int(ScopeUniverse))
	assert.Equal(t, unix.RT_SCOPE_LINK, int(ScopeLink))
}

// isTestRoute reports whether r is a route that these tests add.
func isTestRoute(r LinuxEntry) bool {
	return r.Table == testTable &&
		(r.Protocol == testProtocol || r.Protocol == testOtherProtocol)
}

// deleteTestRoutes deletes the routes of fam that these tests add, one at
// a time as a fresh dump shows them, and reports any that stay.
func deleteTestRoutes(t *testing.T, fam netutil.Family) {
	t.Helper()
	for range 16 {
		routes, err := List(fam)
		if err != nil {
			t.Errorf("cleanup: %v", err)
			return
		}
		i := slices.IndexFunc(routes, isTestRoute)
		if i < 0 {
			return
		}
		if err := Delete(routes[i]); err != nil && !IsNotExist(err) {
			t.Errorf("cleanup: %v", err)
			return
		}
	}
	t.Errorf("cleanup: test routes of %s stay", fam)
}

// addRoutePair adds first and then second. It reports false, with neither
// route left, when the kernel refuses second as a duplicate of first.
func addRoutePair(t *testing.T, first, second LinuxEntry) (order string, ok bool) {
	t.Helper()
	err := Add(first)
	skipIfIPv6Refused(t, err)
	require.NoError(t, err)
	err = Add(second)
	if errors.Is(err, syscall.EEXIST) {
		deleteTestRoutes(t, netutil.FamilyOf(first.Dst.Addr()))
		return "", false
	}
	require.NoError(t, err)
	return first.String() + " then " + second.String(), true
}

// TestRouteDeleteFilter_RequireRoot adds a tagged route and a twin that
// differs in one field, deletes the route, and checks that the kernel
// removed the route that routeDeleteMatches predicts: the first match in
// dump order. The twin goes first when the kernel takes it, so that a
// wildcard shows.
func TestRouteDeleteFilter_RequireRoot(t *testing.T) {
	testutil.RequireRoot(t)
	link := addDummyLink(t)
	require.NoError(t, netlink.SetLinkState(link.Index, true))

	base4 := LinuxEntry{
		Table:    testTable,
		Dst:      netip.MustParsePrefix("0.0.0.0/0"),
		Oif:      link.Index,
		Protocol: testProtocol,
		Scope:    ScopeLink,
		Type:     TypeUnicast,
	}
	base6 := LinuxEntry{
		Table:    testTable,
		Dst:      netip.MustParsePrefix("2000::/3"),
		Oif:      link.Index,
		Metric:   1024,
		Protocol: testProtocol,
		Type:     TypeUnicast,
	}
	with := func(r LinuxEntry, edit func(r *LinuxEntry)) LinuxEntry {
		edit(&r)
		return r
	}

	tcs := []struct {
		name   string
		target LinuxEntry
		twin   LinuxEntry
	}{
		{
			name:   "ipv4 metric 0 and a twin of metric 5",
			target: base4,
			twin:   with(base4, func(r *LinuxEntry) { r.Metric = 5 }),
		},
		{
			name:   "ipv6 and a twin of another metric",
			target: base6,
			twin:   with(base6, func(r *LinuxEntry) { r.Metric = 2048 }),
		},
		{
			name:   "ipv6 and a twin with another tag",
			target: base6,
			twin:   with(base6, func(r *LinuxEntry) { r.Protocol = testOtherProtocol }),
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			fam := netutil.FamilyOf(tc.target.Dst.Addr())
			if fam == netutil.FamilyV6 {
				skipWithoutIPv6(t)
			}
			require.Empty(t, routesIn(t, fam, testTable), "table %d is taken", testTable)
			t.Cleanup(func() { deleteTestRoutes(t, fam) })

			order, ok := addRoutePair(t, tc.twin, tc.target)
			if !ok {
				order, ok = addRoutePair(t, tc.target, tc.twin)
			}
			if !ok {
				t.Logf("outcome: the kernel takes %s and %s as the same route",
					tc.target, tc.twin)
				return
			}

			dump := routesIn(t, fam, testTable)
			for _, r := range dump {
				t.Logf("dumped: %s", r)
			}
			require.Len(t, dump, 2)
			// The dump adds attributes, such as RTA_CACHEINFO, that the
			// added routes lack.
			sameAsTarget := func(r LinuxEntry) bool {
				r.OtherAttrs = nil
				return routesEqual(r, tc.target)
			}
			i := slices.IndexFunc(dump, sameAsTarget)
			require.GreaterOrEqual(t, i, 0, "target %s not in the dump", tc.target)
			target := dump[i]
			predicted := dump[slices.IndexFunc(dump, func(r LinuxEntry) bool {
				return routeDeleteMatches(target, r)
			})]
			ambiguous := DeleteAmbiguous(target, dump)

			require.NoError(t, Delete(target))
			after := routesIn(t, fam, testTable)
			require.Len(t, after, 1)
			deleted := dump[0]
			if routesEqual(after[0], dump[0]) {
				deleted = dump[1]
			}
			hitTwin := !routesEqual(deleted, target)
			t.Logf("outcome: added %s; ambiguous=%v; the delete removed the %s",
				order, ambiguous, map[bool]string{true: "twin", false: "target"}[hitTwin])
			switch {
			case routesEqual(predicted, deleted):
			case !hitTwin:
				// Safe: the helper over-reports ambiguity.
				t.Logf("the kernel compares more than routeDeleteMatches "+
					"assumes: it deleted the target, not the predicted %s", predicted)
			default:
				t.Errorf("predicted the delete of %s, the kernel deleted %s",
					predicted, deleted)
			}
			if hitTwin {
				assert.True(t, ambiguous, "the delete hit the twin")
			}

			deleteTestRoutes(t, fam)
			assert.Empty(t, routesIn(t, fam, testTable), "left behind")
		})
	}

	require.NoError(t, netlink.SetLinkState(link.Index, false))
}

func TestRouteModify_RequireRoot(t *testing.T) {
	testutil.RequireRoot(t)
	link := addDummyLink(t)
	// The kernel refuses a route through a link that is down.
	require.NoError(t, netlink.SetLinkState(link.Index, true))

	routes := []LinuxEntry{
		{
			Table:    testTable,
			Dst:      netip.MustParsePrefix("0.0.0.0/0"),
			Oif:      link.Index,
			Protocol: testProtocol,
			Scope:    ScopeLink,
			Type:     TypeUnicast,
		},
		{
			Table:    testTable,
			Dst:      netip.MustParsePrefix("2000::/3"),
			Oif:      link.Index,
			Metric:   1024,
			Protocol: testProtocol,
			Scope:    ScopeUniverse,
			Type:     TypeUnicast,
		},
	}
	for _, r := range routes {
		t.Run("route "+r.Dst.String(), func(t *testing.T) {
			fam := netutil.FamilyOf(r.Dst.Addr())
			if fam == netutil.FamilyV6 {
				skipWithoutIPv6(t)
			}
			require.Empty(t, routesIn(t, fam, testTable), "table %d is taken", testTable)

			err := Add(r)
			skipIfIPv6Refused(t, err)
			require.NoError(t, err)
			cleanupRoute(t, r)
			require.ErrorIs(t, Add(r), syscall.EEXIST)

			got := routesIn(t, fam, testTable)
			require.Len(t, got, 1)
			t.Logf("dumped: %s", got[0])
			if fam == netutil.FamilyV4 {
				assert.Empty(t, got[0].OtherAttrs)
			}
			want := r
			want.OtherAttrs = got[0].OtherAttrs
			assert.Equal(t, want, got[0])
			assert.False(t, DeleteAmbiguous(got[0], got))

			require.NoError(t, Delete(got[0]))
			err = Delete(got[0])
			require.ErrorIs(t, err, syscall.ESRCH)
			assert.True(t, IsNotExist(err))
			assert.Empty(t, routesIn(t, fam, testTable), "left behind")
		})
	}
}

// TestRouteMessageConversion checks that every field of a LinuxEntry
// that Add and Delete send reaches the netlink message, and that
// a dumped message converts back to the same LinuxEntry.
func TestRouteMessageConversion(t *testing.T) {
	full := LinuxEntry{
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

	defaultRoute := LinuxEntry{
		Table:    254,
		Dst:      netip.MustParsePrefix("0.0.0.0/0"),
		Oif:      2,
		Protocol: 213,
		Scope:    ScopeLink,
		Type:     TypeUnicast,
	}
	m := netlinkRouteMessage(defaultRoute)
	assert.Equal(t, linuxAFInet, m.Family)
	assert.Equal(t, uint8(0), m.DestinationLength)

	for _, e := range []LinuxEntry{full, defaultRoute} {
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
		want  LinuxEntry
	}{
		{
			name: "ipv4 default dev in a 32-bit table",
			fam:  netutil.FamilyV4,
			route: netlink.RouteMessage{
				Family:          linuxAFInet,
				Table:           0x53504401,
				OutputInterface: 9,
				Protocol:        213,
				Scope:           ScopeLink,
				Type:            netlink.RouteTypeUnicast,
			},
			want: LinuxEntry{
				Table:    0x53504401,
				Dst:      netip.MustParsePrefix("0.0.0.0/0"),
				Oif:      9,
				Protocol: 213,
				Scope:    ScopeLink,
				Type:     TypeUnicast,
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
			want: LinuxEntry{
				Table:    254,
				Dst:      netip.MustParsePrefix("192.0.2.0/24"),
				Oif:      2,
				Gateway:  netip.MustParseAddr("10.0.0.1"),
				Protocol: 4,
				Type:     TypeUnicast,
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
			want: LinuxEntry{
				Table:      254,
				Dst:        netip.MustParsePrefix("0.0.0.0/0"),
				Metric:     600,
				Protocol:   16,
				Type:       TypeUnicast,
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
			want: LinuxEntry{
				Table:    254,
				Dst:      netip.MustParsePrefix("::/0"),
				Oif:      2,
				Gateway:  netip.MustParseAddr("fe80::1"),
				Protocol: 9,
				Type:     TypeUnicast,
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

func TestLinuxEntry_StringWithNames(t *testing.T) {
	e := LinuxEntry{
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

func TestLinuxEntry_String(t *testing.T) {
	assert.Equal(
		t,
		"default dev 9 table 1397769217 proto 213 scope 253 type 0",
		LinuxEntry{
			Table:    0x53504401,
			Dst:      netip.MustParsePrefix("0.0.0.0/0"),
			Oif:      9,
			Protocol: 213,
			Scope:    ScopeLink,
		}.String(),
	)
	assert.Equal(
		t,
		"2000::/3 via fe80::1 dev 2 table 254 proto 0 scope 0 type 1",
		LinuxEntry{
			Table:   254,
			Dst:     netip.MustParsePrefix("2000::/3"),
			Oif:     2,
			Gateway: netip.MustParseAddr("fe80::1"),
			Type:    TypeUnicast,
		}.String(),
	)
}

func TestCheckRoute(t *testing.T) {
	valid := LinuxEntry{
		Table:    0x53504401,
		Dst:      netip.MustParsePrefix("0.0.0.0/0"),
		Oif:      9,
		Protocol: 213,
	}
	with := func(edit func(r *LinuxEntry)) LinuxEntry {
		r := valid
		edit(&r)
		return r
	}

	tcs := []struct {
		name      string
		route     LinuxEntry
		addErr    bool
		deleteErr bool
	}{
		{name: "valid", route: valid},
		{
			name:      "no destination",
			route:     with(func(r *LinuxEntry) { r.Dst = netip.Prefix{} }),
			addErr:    true,
			deleteErr: true,
		},
		{
			name: "host bits set",
			route: with(func(r *LinuxEntry) {
				r.Dst = netip.MustParsePrefix("192.0.2.1/24")
			}),
			addErr:    true,
			deleteErr: true,
		},
		{
			name: "gateway of another family",
			route: with(func(r *LinuxEntry) {
				r.Gateway = netip.MustParseAddr("fe80::1")
			}),
			addErr:    true,
			deleteErr: true,
		},
		{
			name:      "delete without a table",
			route:     with(func(r *LinuxEntry) { r.Table = 0 }),
			deleteErr: true,
		},
		{
			name:      "delete without a protocol tag",
			route:     with(func(r *LinuxEntry) { r.Protocol = 0 }),
			deleteErr: true,
		},
		{
			name:      "delete with a TOS",
			route:     with(func(r *LinuxEntry) { r.TOS = 0x10 }),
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

func TestDeleteAmbiguous(t *testing.T) {
	target := LinuxEntry{
		Table:    0x53504401,
		Dst:      netip.MustParsePrefix("0.0.0.0/0"),
		Oif:      9,
		Protocol: 213,
		Scope:    ScopeLink,
		Type:     TypeUnicast,
	}
	target6 := LinuxEntry{
		Table:      0x53504401,
		Dst:        netip.MustParsePrefix("2000::/3"),
		Oif:        9,
		Metric:     1024,
		Protocol:   213,
		Type:       TypeUnicast,
		OtherAttrs: []uint16{12, 20},
	}
	with := func(r LinuxEntry, edit func(r *LinuxEntry)) LinuxEntry {
		edit(&r)
		return r
	}

	tcs := []struct {
		name   string
		target LinuxEntry
		dump   []LinuxEntry
		want   bool
	}{
		{name: "empty dump", target: target},
		{name: "only the target", target: target, dump: []LinuxEntry{target}},
		{
			name:   "routes of other tables, prefixes, tags and links",
			target: target,
			dump: []LinuxEntry{
				with(target, func(r *LinuxEntry) { r.Table = 254 }),
				with(target, func(r *LinuxEntry) {
					r.Dst = netip.MustParsePrefix("0.0.0.0/1")
				}),
				with(target, func(r *LinuxEntry) { r.Protocol = 4 }),
				with(target, func(r *LinuxEntry) { r.Oif = 2 }),
				with(target, func(r *LinuxEntry) { r.Scope = ScopeUniverse }),
				target,
			},
		},
		{
			name:   "a route with a gateway on the same link",
			target: target,
			dump: []LinuxEntry{target, with(target, func(r *LinuxEntry) {
				r.Gateway = netip.MustParseAddr("192.0.2.1")
			})},
			want: true,
		},
		{
			name:   "the TOS is not compared",
			target: target,
			dump:   []LinuxEntry{target, with(target, func(r *LinuxEntry) { r.TOS = 0x10 })},
			want:   true,
		},
		{
			name:   "another metric",
			target: target,
			dump:   []LinuxEntry{target, with(target, func(r *LinuxEntry) { r.Metric = 5 })},
			want:   true,
		},
		{
			name:   "a multipath route hides its links",
			target: target,
			dump: []LinuxEntry{target, with(target, func(r *LinuxEntry) {
				r.Oif = 0
				r.OtherAttrs = []uint16{netlink.RouteAttributeMultipath}
			})},
			want: true,
		},
		{
			name:   "target missing but another route matches",
			target: target,
			dump: []LinuxEntry{with(target, func(r *LinuxEntry) {
				r.OtherAttrs = []uint16{7} // RTA_PREFSRC
			})},
			want: true,
		},
		{
			name:   "ipv6 ignores the scope",
			target: target6,
			dump: []LinuxEntry{target6, with(target6, func(r *LinuxEntry) {
				r.Scope = ScopeLink
			})},
			want: true,
		},
		{
			name:   "ipv6 compares the metric",
			target: target6,
			dump: []LinuxEntry{
				target6,
				with(target6, func(r *LinuxEntry) { r.Metric = 1 }),
			},
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, DeleteAmbiguous(tc.target, tc.dump))
		})
	}
}
