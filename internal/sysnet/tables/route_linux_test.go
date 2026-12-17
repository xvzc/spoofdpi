package tables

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

// TestRouteScopes_MatchOS checks the route scopes against the Linux
// definitions.
func TestRouteScopes_MatchOS(t *testing.T) {
	assert.Equal(t, unix.RT_SCOPE_UNIVERSE, int(RouteScopeUniverse))
	assert.Equal(t, unix.RT_SCOPE_LINK, int(RouteScopeLink))
}

// isTestRoute reports whether r is a route that these tests add.
func isTestRoute(r RouteEntry) bool {
	return r.Table == testTable &&
		(r.Protocol == testProtocol || r.Protocol == testOtherProtocol)
}

// deleteTestRoutes deletes the routes of fam that these tests add, one at
// a time as a fresh dump shows them, and reports any that stay.
func deleteTestRoutes(t *testing.T, fam netutil.Family) {
	t.Helper()
	for range 16 {
		routes, err := Routes(fam)
		if err != nil {
			t.Errorf("cleanup: %v", err)
			return
		}
		i := slices.IndexFunc(routes, isTestRoute)
		if i < 0 {
			return
		}
		if err := DeleteRoute(routes[i]); err != nil && !IsNotExist(err) {
			t.Errorf("cleanup: %v", err)
			return
		}
	}
	t.Errorf("cleanup: test routes of %s stay", fam)
}

// addRoutePair adds first and then second. It reports false, with neither
// route left, when the kernel refuses second as a duplicate of first.
func addRoutePair(t *testing.T, first, second RouteEntry) (order string, ok bool) {
	t.Helper()
	err := AddRoute(first)
	skipIfIPv6Refused(t, err)
	require.NoError(t, err)
	err = AddRoute(second)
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

	base4 := RouteEntry{
		Table:    testTable,
		Dst:      netip.MustParsePrefix("0.0.0.0/0"),
		Oif:      link.Index,
		Protocol: testProtocol,
		Scope:    RouteScopeLink,
		Type:     RouteTypeUnicast,
	}
	base6 := RouteEntry{
		Table:    testTable,
		Dst:      netip.MustParsePrefix("2000::/3"),
		Oif:      link.Index,
		Metric:   1024,
		Protocol: testProtocol,
		Type:     RouteTypeUnicast,
	}
	with := func(r RouteEntry, edit func(r *RouteEntry)) RouteEntry {
		edit(&r)
		return r
	}

	tcs := []struct {
		name   string
		target RouteEntry
		twin   RouteEntry
	}{
		{
			name:   "ipv4 metric 0 and a twin of metric 5",
			target: base4,
			twin:   with(base4, func(r *RouteEntry) { r.Metric = 5 }),
		},
		{
			name:   "ipv6 and a twin of another metric",
			target: base6,
			twin:   with(base6, func(r *RouteEntry) { r.Metric = 2048 }),
		},
		{
			name:   "ipv6 and a twin with another tag",
			target: base6,
			twin:   with(base6, func(r *RouteEntry) { r.Protocol = testOtherProtocol }),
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
			sameAsTarget := func(r RouteEntry) bool {
				r.OtherAttrs = nil
				return routesEqual(r, tc.target)
			}
			i := slices.IndexFunc(dump, sameAsTarget)
			require.GreaterOrEqual(t, i, 0, "target %s not in the dump", tc.target)
			target := dump[i]
			predicted := dump[slices.IndexFunc(dump, func(r RouteEntry) bool {
				return routeDeleteMatches(target, r)
			})]
			ambiguous := RouteDeleteAmbiguous(target, dump)

			require.NoError(t, DeleteRoute(target))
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

	routes := []RouteEntry{
		{
			Table:    testTable,
			Dst:      netip.MustParsePrefix("0.0.0.0/0"),
			Oif:      link.Index,
			Protocol: testProtocol,
			Scope:    RouteScopeLink,
			Type:     RouteTypeUnicast,
		},
		{
			Table:    testTable,
			Dst:      netip.MustParsePrefix("2000::/3"),
			Oif:      link.Index,
			Metric:   1024,
			Protocol: testProtocol,
			Scope:    RouteScopeUniverse,
			Type:     RouteTypeUnicast,
		},
	}
	for _, r := range routes {
		t.Run("route "+r.Dst.String(), func(t *testing.T) {
			fam := netutil.FamilyOf(r.Dst.Addr())
			if fam == netutil.FamilyV6 {
				skipWithoutIPv6(t)
			}
			require.Empty(t, routesIn(t, fam, testTable), "table %d is taken", testTable)

			err := AddRoute(r)
			skipIfIPv6Refused(t, err)
			require.NoError(t, err)
			cleanupRoute(t, r)
			require.ErrorIs(t, AddRoute(r), syscall.EEXIST)

			got := routesIn(t, fam, testTable)
			require.Len(t, got, 1)
			t.Logf("dumped: %s", got[0])
			if fam == netutil.FamilyV4 {
				assert.Empty(t, got[0].OtherAttrs)
			}
			want := r
			want.OtherAttrs = got[0].OtherAttrs
			assert.Equal(t, want, got[0])
			assert.False(t, RouteDeleteAmbiguous(got[0], got))

			require.NoError(t, DeleteRoute(got[0]))
			err = DeleteRoute(got[0])
			require.ErrorIs(t, err, syscall.ESRCH)
			assert.True(t, IsNotExist(err))
			assert.Empty(t, routesIn(t, fam, testTable), "left behind")
		})
	}
}
