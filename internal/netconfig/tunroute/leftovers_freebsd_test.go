//go:build freebsd

package tunroute

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/netconfig"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/sysnet/netif"
	"github.com/xvzc/spoofdpi/internal/sysnet/route"
	"github.com/xvzc/spoofdpi/internal/testutil"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"
)

// fakeTun is the state of tun-spoofdpi in a fakeSystem.
type fakeTun int

const (
	tunMissing fakeTun = iota
	tunClosed
	tunOpen
	// notATun is another kind of interface, whose status the tun ioctl
	// cannot read.
	notATun
	// tunStatusFails is of the tun's type, but its status cannot be read.
	tunStatusFails
)

// fakeSystem is the system a leftoverEnv of tests reads and changes.
type fakeSystem struct {
	tun       fakeTun
	fibs      int
	routes    map[int][]route.BSDEntry // by FIB, both families
	deleted   []string                 // "fib N <route>" of each delete
	destroyed bool
	// openOnRecheck opens the tun between finding it and destroying it.
	openOnRecheck bool
	tunChecks     int
}

func (s *fakeSystem) env() leftoverEnv {
	return leftoverEnv{
		tunName: "tun-spoofdpi",
		tunOpened: func(string) (bool, error) {
			s.tunChecks++
			switch {
			case s.tun == tunMissing || s.destroyed:
				return false, unix.ENXIO
			case s.tun == notATun || s.tun == tunStatusFails:
				return false, unix.EINVAL
			case s.openOnRecheck && s.tunChecks > 1:
				return true, nil
			}
			return s.tun == tunOpen, nil
		},
		tunIndex: func(string) (int, bool, error) {
			if s.tun == tunMissing || s.destroyed {
				return 0, false, nil
			}
			return testTUNIndex, s.tun != notATun, nil
		},
		destroy: func(string) error {
			s.destroyed = true
			return nil
		},
		fibCount: func() (int, error) { return s.fibs, nil },
		dumpRoutes: func(fam netutil.Family, fib int) ([]route.BSDEntry, error) {
			var out []route.BSDEntry
			for _, r := range s.routes[fib] {
				if r.Dst.Addr().Is4() == (fam == netutil.FamilyV4) {
					// Like route.List, the dump sets the FIB of each route.
					r.FIB = fib
					out = append(out, r)
				}
			}
			return out, nil
		},
		// deleteRoute deletes from the FIB that r carries, so a delete that
		// lost the FIB of its route misses it, as the kernel's would.
		deleteRoute: func(r route.BSDEntry) error {
			fib := r.FIB
			i := slices.IndexFunc(s.routes[fib], func(have route.BSDEntry) bool {
				return have.Dst == r.Dst && have.Gateway == r.Gateway &&
					have.GatewayScope == r.GatewayScope &&
					have.GatewayLink == r.GatewayLink
			})
			if i < 0 {
				return unix.ESRCH
			}
			s.deleted = append(s.deleted, fmt.Sprintf("fib %d %s", fib, s.routes[fib][i].Dst))
			s.routes[fib] = slices.Delete(s.routes[fib], i, i+1)
			return nil
		},
	}
}

const (
	staticFlags = unix.RTF_UP | unix.RTF_STATIC
	tagFlags    = staticFlags | unix.RTF_PROTO2
)

func tunRouteOf(dst string, flags int) route.BSDEntry {
	return route.BSDEntry{
		Dst:         netip.MustParsePrefix(dst),
		GatewayLink: testTUNIndex,
		Index:       testTUNIndex,
		IfName:      "tun-spoofdpi",
		Flags:       flags,
	}
}

func defaultViaGateway(gateway string, flags int) route.BSDEntry {
	return route.BSDEntry{
		Dst:     testDefaultDst,
		Gateway: netip.MustParseAddr(gateway),
		Index:   testPhysIndex,
		IfName:  "em0",
		Flags:   flags | unix.RTF_GATEWAY,
	}
}

// default6ViaLinkLocal returns the IPv6 default route through fe80::1 on
// the interface with index scope, as a dump shows it.
func default6ViaLinkLocal(scope int, flags int) route.BSDEntry {
	return route.BSDEntry{
		Dst:          netip.MustParsePrefix("::/0"),
		Gateway:      netip.MustParseAddr("fe80::1"),
		GatewayScope: scope,
		Index:        scope,
		IfName:       "em0",
		Flags:        flags | unix.RTF_GATEWAY,
	}
}

func default6ViaLink(flags int) route.BSDEntry {
	return route.BSDEntry{
		Dst:         netip.MustParsePrefix("::/0"),
		GatewayLink: testPhysIndex,
		Index:       testPhysIndex,
		IfName:      "em0",
		Flags:       flags,
	}
}

func subnetVia(dst string, flags int) route.BSDEntry {
	return route.BSDEntry{
		Dst:         netip.MustParsePrefix(dst),
		GatewayLink: testPhysIndex,
		Index:       testPhysIndex,
		IfName:      "em0",
		Flags:       flags,
	}
}

func loopbackRoute() route.BSDEntry {
	return route.BSDEntry{
		Dst:         netip.MustParsePrefix("127.0.0.1/32"),
		GatewayLink: 1,
		Index:       1,
		IfName:      "lo0",
		Flags:       staticFlags | unix.RTF_HOST,
	}
}

// crashedRun returns the routes that a run in fib leaves behind.
func crashedRun(fib int) map[int][]route.BSDEntry {
	return map[int][]route.BSDEntry{
		0: {
			tunRouteOf("0.0.0.0/1", tagFlags),
			tunRouteOf("128.0.0.0/1", tagFlags),
			tunRouteOf("2000::/3", tagFlags),
		},
		fib: {
			loopbackRoute(),
			subnetVia("192.168.1.0/24", tagFlags),
			defaultViaGateway("192.168.1.1", tagFlags),
		},
	}
}

func clean(t *testing.T, s *fakeSystem, configuredFIB int) []netconfig.Leftover {
	t.Helper()
	leftovers := s.env().find(zerolog.Nop(), configuredFIB)
	netconfig.RemoveLeftovers(zerolog.Nop(), leftovers)
	return leftovers
}

func TestCleanLeftovers_ClosedTunAnchor(t *testing.T) {
	s := &fakeSystem{tun: tunClosed, fibs: 4, routes: crashedRun(2)}

	clean(t, s, 2)

	assert.Equal(t, []string{
		"fib 0 0.0.0.0/1",
		"fib 0 128.0.0.0/1",
		"fib 0 2000::/3",
		"fib 2 0.0.0.0/0",
		"fib 2 192.168.1.0/24",
	}, s.deleted, "the default route goes before the subnet route")
	assert.True(t, s.destroyed)
	assert.Equal(t, []route.BSDEntry{loopbackRoute()}, s.routes[2])
}

// TestCleanLeftovers_OtherFIBsWarnOnly checks that the tagged routes of a
// FIB other than the configured one stay, with one warning for the FIB
// that tells how to remove them, while the closed tun and its routes go.
func TestCleanLeftovers_OtherFIBsWarnOnly(t *testing.T) {
	routes := crashedRun(2)
	routes[3] = []route.BSDEntry{defaultViaGateway("10.0.0.1", tagFlags)}
	s := &fakeSystem{tun: tunClosed, fibs: 4, routes: routes}

	leftovers := clean(t, s, 3)

	assert.Equal(t, []string{
		"fib 0 0.0.0.0/1",
		"fib 0 128.0.0.0/1",
		"fib 0 2000::/3",
		"fib 3 0.0.0.0/0",
	}, s.deleted)
	assert.Len(t, routes[2], 3, "FIB 2 is not the configured FIB")
	assert.True(t, s.destroyed)

	var warned []netconfig.Leftover
	for _, l := range leftovers {
		if l.Remove == nil {
			warned = append(warned, l)
		}
	}
	require.Len(t, warned, 1, "one warning for FIB 2")
	assert.Contains(t, warned[0].Description, "fib 2")
	assert.Contains(t, warned[0].Description, "start spoofdpi once with --freebsd-fib 2")
	assert.Equal(t,
		"route -n delete default 192.168.1.1 -fib 2; "+
			"route -n delete -net 192.168.1.0/24 -interface em0 -fib 2",
		warned[0].ManualCommand)
}

func TestCleanLeftovers_ConfiguredFIBAnchorWithoutTun(t *testing.T) {
	routes := crashedRun(3)
	// Without the tun, the main FIB routes are not tied to anything.
	s := &fakeSystem{tun: tunMissing, fibs: 4, routes: routes}

	clean(t, s, 3)

	assert.Equal(t, []string{"fib 3 0.0.0.0/0", "fib 3 192.168.1.0/24"}, s.deleted)
	assert.Len(t, s.routes[0], 3, "main FIB routes stay without the tun")
	assert.False(t, s.destroyed)
}

// TestCleanLeftovers_OtherFIBWithoutTun checks that the tagged routes of a
// FIB other than the configured one are warned about at every start, even
// without the tun, and stay.
func TestCleanLeftovers_OtherFIBWithoutTun(t *testing.T) {
	s := &fakeSystem{tun: tunMissing, fibs: 4, routes: crashedRun(2)}

	leftovers := clean(t, s, 3)

	assert.Empty(t, s.deleted)
	require.Len(t, leftovers, 1)
	assert.Nil(t, leftovers[0].Remove)
	assert.Contains(t, leftovers[0].Description, "--freebsd-fib 2")
}

func TestCleanLeftovers_OtherFIBAbove15(t *testing.T) {
	routes := map[int][]route.BSDEntry{
		16: {defaultViaGateway("10.0.0.1", tagFlags)},
	}
	s := &fakeSystem{tun: tunMissing, fibs: 17, routes: routes}

	leftovers := clean(t, s, 3)

	require.Len(t, leftovers, 1)
	assert.NotContains(t, leftovers[0].Description, "--freebsd-fib")
	assert.Contains(t, leftovers[0].Description, "remove them by hand")
	assert.Equal(
		t,
		"route -n delete default 10.0.0.1 -fib 16",
		leftovers[0].ManualCommand,
	)
	assert.Len(t, routes[16], 1)
}

func TestCleanLeftovers_LiveInstance(t *testing.T) {
	s := &fakeSystem{tun: tunOpen, fibs: 4, routes: crashedRun(3)}

	assert.Empty(t, clean(t, s, 3))
	assert.Empty(t, s.deleted)
	assert.False(t, s.destroyed)
}

func TestCleanLeftovers_NotATun(t *testing.T) {
	s := &fakeSystem{tun: notATun, fibs: 4, routes: crashedRun(3)}

	clean(t, s, 3)

	assert.Equal(t, []string{"fib 3 0.0.0.0/0", "fib 3 192.168.1.0/24"}, s.deleted,
		"no tun anchor, but the configured FIB is still cleaned up")
	assert.Len(t, s.routes[0], 3)
	assert.False(t, s.destroyed)
}

// TestCleanLeftovers_TunStatusUnknown checks that nothing goes when a tun
// does not report whether it is open: another spoofdpi may be running.
func TestCleanLeftovers_TunStatusUnknown(t *testing.T) {
	s := &fakeSystem{tun: tunStatusFails, fibs: 4, routes: crashedRun(3)}

	assert.Empty(t, clean(t, s, 3))
	assert.Empty(t, s.deleted)
	assert.False(t, s.destroyed)
}

func TestCleanLeftovers_MultipleFIBs(t *testing.T) {
	routes := crashedRun(1)
	routes[2] = []route.BSDEntry{defaultViaGateway("10.0.0.1", tagFlags)}
	routes[3] = []route.BSDEntry{subnetVia("10.1.0.0/16", tagFlags)}
	s := &fakeSystem{tun: tunClosed, fibs: 4, routes: routes}

	leftovers := clean(t, s, 1)

	assert.Contains(t, s.deleted, "fib 1 0.0.0.0/0")
	assert.Len(t, routes[2], 1, "only the configured FIB is cleaned up")
	assert.Len(t, routes[3], 1)
	var warnedFIBs []string
	for _, l := range leftovers {
		if l.Remove == nil {
			warnedFIBs = append(warnedFIBs, l.ManualCommand)
		}
	}
	assert.Equal(t, []string{
		"route -n delete default 10.0.0.1 -fib 2",
		"route -n delete -net 10.1.0.0/16 -interface em0 -fib 3",
	}, warnedFIBs)
}

func TestCleanLeftovers_ForeignRoutesStay(t *testing.T) {
	foreignDefault := defaultViaGateway("192.168.1.1", staticFlags)
	foreign := []route.BSDEntry{
		// An untagged route of the same shape, such as one of an earlier
		// version.
		foreignDefault,
		// Tagged, but of another shape.
		{
			Dst:         netip.MustParsePrefix("2001:db8::/32"),
			GatewayLink: testPhysIndex,
			Flags:       tagFlags,
		},
		// Tagged, but made by the kernel.
		subnetVia("192.168.2.0/24", tagFlags|unix.RTF_PINNED),
		// Tagged, but rejecting.
		subnetVia("192.168.3.0/24", tagFlags|unix.RTF_REJECT),
		// Tagged, but not static.
		subnetVia("192.168.4.0/24", unix.RTF_UP|unix.RTF_PROTO2),
	}
	mainForeign := []route.BSDEntry{
		// Untagged route into the tun, such as one of an earlier version.
		tunRouteOf("0.0.0.0/1", staticFlags),
		// Tagged route into another interface.
		{
			Dst:         netip.MustParsePrefix("128.0.0.0/1"),
			GatewayLink: 9,
			Flags:       tagFlags,
		},
		// Tagged route into the tun to another destination.
		tunRouteOf("10.0.0.0/8", tagFlags),
	}
	s := &fakeSystem{
		tun:  tunClosed,
		fibs: 4,
		routes: map[int][]route.BSDEntry{
			0: slices.Clone(mainForeign),
			2: slices.Clone(foreign),
			3: slices.Clone(foreign),
		},
	}

	leftovers := clean(t, s, 3)

	assert.Empty(t, s.deleted)
	assert.Equal(t, mainForeign, s.routes[0])
	assert.Equal(t, foreign, s.routes[2])
	assert.Equal(t, foreign, s.routes[3])
	assert.True(t, s.destroyed)

	var warned []string
	for _, l := range leftovers {
		if l.Remove == nil {
			warned = append(warned, l.ManualCommand)
		}
	}
	assert.Equal(t, []string{
		"route -n delete -net 0.0.0.0/1 -interface tun-spoofdpi -fib 0",
		"route -n delete default 192.168.1.1 -fib 3",
	}, warned, "only lookalikes tied to an anchor are warned about; "+
		"FIB 2 is not spoofdpi's alone")
}

// TestCleanLeftovers_NAT64Route checks that a tagged route of a NAT64
// prefix into the closed tun goes with the other routes of FIB 0, whatever
// prefix the network has now, while an untagged one, one into another
// interface and one to an IPv6 destination that is no NAT64 prefix stay.
func TestCleanLeftovers_NAT64Route(t *testing.T) {
	routes := crashedRun(2)
	routes[0] = append(routes[0],
		tunRouteOf("64:ff9b::/96", tagFlags),
		tunRouteOf("2001:db8:100::/40", tagFlags),
	)
	foreign := []route.BSDEntry{
		tunRouteOf("64:ff9b:1::/96", staticFlags),
		{
			Dst:         netip.MustParsePrefix("64:ff9b:2::/96"),
			GatewayLink: 9,
			Flags:       tagFlags,
		},
		tunRouteOf("fd00::/8", tagFlags),
		tunRouteOf("64:ff9b::/80", tagFlags),
	}
	routes[0] = append(routes[0], foreign...)
	s := &fakeSystem{tun: tunClosed, fibs: 4, routes: routes}

	leftovers := clean(t, s, 2)

	assert.Equal(t, []string{
		"fib 0 0.0.0.0/1",
		"fib 0 128.0.0.0/1",
		"fib 0 2000::/3",
		"fib 0 64:ff9b::/96",
		"fib 0 2001:db8:100::/40",
		"fib 2 0.0.0.0/0",
		"fib 2 192.168.1.0/24",
	}, s.deleted)
	assert.Equal(t, foreign, s.routes[0])
	var warned []string
	for _, l := range leftovers {
		if l.Remove == nil {
			warned = append(warned, l.ManualCommand)
		}
	}
	assert.Equal(t, []string{
		"route -n delete -inet6 -net 64:ff9b:1::/96 -interface tun-spoofdpi -fib 0",
	}, warned, "only the untagged lookalike is warned about")
}

func TestCleanLeftovers_RechecksBeforeRemoving(t *testing.T) {
	t.Run("route changed since it was found", func(t *testing.T) {
		s := &fakeSystem{tun: tunMissing, fibs: 4, routes: crashedRun(3)}
		leftovers := s.env().find(zerolog.Nop(), 3)
		require.NotEmpty(t, leftovers)
		// Someone replaces the tagged default route with their own.
		s.routes[3][2] = defaultViaGateway("192.168.1.1", staticFlags)

		netconfig.RemoveLeftovers(zerolog.Nop(), leftovers)

		assert.Equal(t, []string{"fib 3 192.168.1.0/24"}, s.deleted)
		assert.Contains(t, s.routes[3], defaultViaGateway("192.168.1.1", staticFlags))
	})
	t.Run("tun opened since it was found", func(t *testing.T) {
		s := &fakeSystem{tun: tunClosed, fibs: 2, openOnRecheck: true}

		clean(t, s, 0)

		assert.False(t, s.destroyed)
	})
}

func TestCleanLeftovers_DeleteKeepsOtherNexthops(t *testing.T) {
	s := &fakeSystem{tun: tunMissing, fibs: 4, routes: crashedRun(3)}
	var deletes []route.BSDEntry
	env := s.env()
	deleteRoute := env.deleteRoute
	env.deleteRoute = func(r route.BSDEntry) error {
		deletes = append(deletes, r)
		return deleteRoute(r)
	}

	netconfig.RemoveLeftovers(zerolog.Nop(), env.find(zerolog.Nop(), 3))

	assert.Equal(t, []route.BSDEntry{
		{FIB: 3, Dst: testDefaultDst, Gateway: netip.MustParseAddr("192.168.1.1")},
		{FIB: 3, Dst: netip.MustParsePrefix("192.168.1.0/24"), GatewayLink: testPhysIndex},
	}, deletes, "each delete names the FIB and the gateway of the route")
}

func TestCleanLeftovers_PermissionHint(t *testing.T) {
	s := &fakeSystem{tun: tunMissing, fibs: 4, routes: crashedRun(3)}
	env := s.env()
	env.deleteRoute = func(route.BSDEntry) error {
		return fmt.Errorf("delete route: %w", unix.EPERM)
	}

	leftovers := env.find(zerolog.Nop(), 3)
	require.NotEmpty(t, leftovers)
	for _, l := range leftovers {
		err := l.Remove()
		assert.ErrorIs(t, err, unix.EPERM)
		assert.ErrorContains(t, err, "run spoofdpi as root")
	}
}

func TestCleanLeftovers_ConfiguredFIBOutOfRange(t *testing.T) {
	s := &fakeSystem{tun: tunMissing, fibs: 2, routes: crashedRun(3)}

	assert.Empty(t, clean(t, s, 3))
}

func TestLeftoversAfterReset_FreeBSD(t *testing.T) {
	routes := crashedRun(3)
	routes[0] = append(routes[0], tunRouteOf("0.0.0.0/1", staticFlags))
	routes[3] = append(routes[3], defaultViaGateway("10.0.0.1", staticFlags))
	routes[2] = []route.BSDEntry{defaultViaGateway("10.0.0.1", tagFlags)}
	s := &fakeSystem{tun: tunOpen, fibs: 4, routes: routes}

	leftovers := s.env().afterReset(
		zerolog.Nop(),
		runInfo{FIB: 3, TUNName: "tun-spoofdpi", TUNIndex: testTUNIndex},
	)

	var got []string
	for _, l := range leftovers {
		got = append(got, l.ManualCommand)
	}
	assert.Equal(t, []string{
		"route -n delete -net 0.0.0.0/1 -interface tun-spoofdpi -fib 0",
		"route -n delete -net 128.0.0.0/1 -interface tun-spoofdpi -fib 0",
		"route -n delete -inet6 -net 2000::/3 -interface tun-spoofdpi -fib 0",
		"route -n delete default 192.168.1.1 -fib 3",
		"route -n delete -net 192.168.1.0/24 -interface em0 -fib 3",
	}, got, "only the tagged routes of this run's tun and FIB")
	assert.Empty(t, s.deleted)
}

func TestManualRouteDelete(t *testing.T) {
	assert.Equal(t,
		"route -n delete default -interface ppp0 -fib 2",
		manualRouteDelete(2, route.BSDEntry{
			Dst:         testDefaultDst,
			GatewayLink: 4,
			IfName:      "ppp0",
		}))
	assert.Equal(t,
		"route -n delete -net 192.0.2.0/24 -fib 2",
		manualRouteDelete(2, route.BSDEntry{
			Dst:         netip.MustParsePrefix("192.0.2.0/24"),
			GatewayLink: 4,
		}), "without the interface name, any route to the subnet")
}

// TestCleanLeftovers_IPv6Default checks that the tagged IPv6 default route
// of the configured FIB goes, by its gateway and scope, while one in
// another FIB is only warned about.
func TestCleanLeftovers_IPv6Default(t *testing.T) {
	// No interface has this index, so the commands fall back to IfName.
	const scope = 1 << 20
	routes := crashedRun(3)
	routes[3] = append(routes[3], default6ViaLinkLocal(scope, tagFlags))
	routes[2] = []route.BSDEntry{default6ViaLink(tagFlags)}
	s := &fakeSystem{tun: tunMissing, fibs: 4, routes: routes}
	var deletes []route.BSDEntry
	env := s.env()
	deleteRoute := env.deleteRoute
	env.deleteRoute = func(r route.BSDEntry) error {
		deletes = append(deletes, r)
		return deleteRoute(r)
	}

	leftovers := env.find(zerolog.Nop(), 3)
	netconfig.RemoveLeftovers(zerolog.Nop(), leftovers)

	assert.Equal(t, []string{
		"fib 3 0.0.0.0/0",
		"fib 3 192.168.1.0/24",
		"fib 3 ::/0",
	}, s.deleted)
	assert.Contains(t, deletes, route.BSDEntry{
		FIB:          3,
		Dst:          netip.MustParsePrefix("::/0"),
		Gateway:      netip.MustParseAddr("fe80::1"),
		GatewayScope: scope,
	}, "the delete carries the scope of the link-local gateway")
	assert.Equal(t, []route.BSDEntry{default6ViaLink(tagFlags)}, s.routes[2])

	var warned []netconfig.Leftover
	for _, l := range leftovers {
		if l.Remove == nil {
			warned = append(warned, l)
		}
	}
	require.Len(t, warned, 1)
	assert.Contains(t, warned[0].Description, "--freebsd-fib 2")
	assert.Equal(t,
		"route -n delete -inet6 default -interface em0 -fib 2",
		warned[0].ManualCommand)
}

func TestIsFIBRouteShape6(t *testing.T) {
	assert.True(t, isFIBRouteShape6(default6ViaLinkLocal(testPhysIndex, staticFlags)))
	assert.True(t, isFIBRouteShape6(default6ViaLink(staticFlags)))

	noScope := default6ViaLinkLocal(testPhysIndex, staticFlags)
	noScope.GatewayScope = 0
	assert.False(t, isFIBRouteShape6(noScope), "a link-local gateway needs its scope")
	global := default6ViaLinkLocal(0, staticFlags)
	global.Gateway = netip.MustParseAddr("2001:db8::1")
	assert.False(t, isFIBRouteShape6(global), "spoofdpi adds no global gateway")
	notDefault := default6ViaLink(staticFlags)
	notDefault.Dst = netip.MustParsePrefix("2001:db8::/32")
	assert.False(t, isFIBRouteShape6(notDefault))
	notStatic := default6ViaLink(unix.RTF_UP)
	assert.False(t, isFIBRouteShape6(notStatic))
	assert.False(t, isFIBRouteShape6(subnetVia("192.168.1.0/24", staticFlags)))
	assert.False(t, isFIBRouteShape(default6ViaLink(staticFlags)),
		"the IPv4 shape takes no IPv6 route")
}

func TestManualRouteDelete_LinkLocalGateway(t *testing.T) {
	lo, err := net.InterfaceByName("lo0")
	require.NoError(t, err)
	r := default6ViaLinkLocal(lo.Index, staticFlags)
	assert.Equal(t,
		"route -n delete -inet6 default fe80::1%lo0 -fib 3",
		manualRouteDelete(3, r), "the zone names the interface of the scope")

	r.GatewayScope = 1 << 20
	assert.Equal(t,
		"route -n delete -inet6 default fe80::1%em0 -fib 3",
		manualRouteDelete(3, r), "an unknown scope falls back to IfName")

	r.IfName = ""
	assert.Equal(t,
		"route -n delete -inet6 default fe80::1%1048576 -fib 3",
		manualRouteDelete(3, r))
}

// TestCleanLeftovers_IPv6OnlyRun checks that what a run on an IPv6-only
// network leaves, with no IPv4 route in either FIB, goes: the main FIB's
// IPv6 routes into the closed tun, the NAT64 one included, the configured
// FIB's IPv6 default route, and the tun.
func TestCleanLeftovers_IPv6OnlyRun(t *testing.T) {
	routes := map[int][]route.BSDEntry{
		0: {
			tunRouteOf("2000::/3", tagFlags),
			tunRouteOf("64:ff9b::/96", tagFlags),
		},
		3: {loopbackRoute(), default6ViaLinkLocal(testPhysIndex, tagFlags)},
	}
	s := &fakeSystem{tun: tunClosed, fibs: 4, routes: routes}

	leftovers := clean(t, s, 3)

	assert.Equal(t, []string{
		"fib 0 2000::/3",
		"fib 0 64:ff9b::/96",
		"fib 3 ::/0",
	}, s.deleted)
	assert.True(t, s.destroyed)
	assert.Empty(t, s.routes[0])
	assert.Equal(t, []route.BSDEntry{loopbackRoute()}, s.routes[3])
	for _, l := range leftovers {
		assert.NotNil(t, l.Remove, "nothing is only warned about: %s", l.Description)
	}
}

// testLeftoverTun differs from the tun-spoofdpi of a running spoofdpi.
const testLeftoverTun = "tun-s5-test"

// leftoverTestFIB returns the FIB the tests write to: the last one. It
// skips the test on a host with one FIB, when that FIB has a default route
// or a tagged route, which the test could take for its own or remove, and
// while tun-spoofdpi exists, as a spoofdpi may be using that FIB.
func leftoverTestFIB(t *testing.T) int {
	t.Helper()
	if _, err := net.InterfaceByName(tunIfName); err == nil {
		t.Skipf("%s exists: a spoofdpi may be running", tunIfName)
	}
	fibs, err := unix.SysctlUint32("net.fibs")
	if err != nil {
		t.Skipf("net.fibs: %v", err)
	}
	if fibs < 2 {
		t.Skip("needs a second FIB: set net.fibs in /boot/loader.conf")
	}
	fib := int(fibs) - 1
	for _, fam := range []netutil.Family{netutil.FamilyV4, netutil.FamilyV6} {
		routes, err := route.List(fam, fib)
		require.NoError(t, err)
		for _, r := range routes {
			if r.Dst.Bits() == 0 || isTaggedRoute(r) {
				t.Skipf("FIB %d is not free for the test: it has the route %s", fib, r)
			}
		}
	}
	return fib
}

// TestCleanLeftovers_ConfiguredFIB_RequireRoot adds the FIB routes of the
// jobs, with lo0 as the physical interface, and a foreign route of the same
// shape, then cleans up the FIB as freebsd-fib: only the jobs' routes go.
func TestCleanLeftovers_ConfiguredFIB_RequireRoot(t *testing.T) {
	testutil.RequireRoot(t)
	fib := leftoverTestFIB(t)
	lo, err := net.InterfaceByName("lo0")
	require.NoError(t, err)

	info := &tunNetworkInfoFreeBSD{
		FIBID:             fib,
		Gateway:           netip.Addr{},
		PhysIfaceName:     lo.Name,
		PhysIfaceIndex:    lo.Index,
		PhysIfaceSubnet:   netip.MustParsePrefix("192.0.2.0/24"),
		PhysIfaceP2P:      false,
		FIBHasSubnetRoute: false,
		TUNName:           testLeftoverTun,
		TUNIndex:          0,
		TunAddr:           netip.MustParsePrefix("10.200.0.1/30"),
		RouteTargets:      mainFIBTargetsV4,
		IPv6Enabled:       false,
		HasIPv6Egress:     false,
		IPv6FIBDefault:    route.BSDEntry{},
	}
	// Each route added is deleted at the end whatever happens; one that the
	// cleanup removed fails to delete harmlessly. A route that failed to add
	// is not deleted, as it may be someone else's.
	addTestRoute := func(r route.BSDEntry) {
		require.NoError(t, route.Add(r), "add %s", r)
		t.Cleanup(func() { _ = route.Delete(r) })
	}
	var added []route.BSDEntry
	for _, job := range buildJobs(info, newTestIPv6Switch(), zerolog.Nop()) {
		add, ok := job.Apply.(routeAddAction)
		if !ok || add.Route.FIB != fib {
			continue
		}
		addTestRoute(add.Route)
		added = append(added, add.Route)
	}
	require.Len(t, added, 2, "the FIB subnet and default routes")
	foreign := route.BSDEntry{
		FIB:         fib,
		Dst:         netip.MustParsePrefix("198.51.100.0/24"),
		GatewayLink: lo.Index,
	}
	addTestRoute(foreign)

	env := systemLeftoverEnv()
	env.tunName = testLeftoverTun
	netconfig.RemoveLeftovers(zerolog.Nop(), env.find(zerolog.Nop(), fib))

	routes, err := route.List(netutil.FamilyV4, fib)
	require.NoError(t, err)
	for _, r := range added {
		assert.NotContains(t, routeDsts(routes), r.Dst)
	}
	assert.Contains(t, routeDsts(routes), foreign.Dst)
}

// TestCleanLeftovers_ClosedTun_RequireRoot closes the descriptor of a tun,
// which leaves the interface behind as a killed spoofdpi does, and checks
// that the cleanup destroys it, and only once it is closed.
func TestCleanLeftovers_ClosedTun_RequireRoot(t *testing.T) {
	testutil.RequireRoot(t)
	dev, err := tun.CreateTUN(testLeftoverTun, 1500)
	require.NoError(t, err)
	// Close destroys the interface; it fails harmlessly once the test has.
	t.Cleanup(func() { _ = dev.Close() })

	env := systemLeftoverEnv()
	env.tunName = testLeftoverTun
	// Only the main FIB: the routes of other FIBs are not the test's.
	env.fibCount = func() (int, error) { return 1, nil }

	assert.Empty(t, env.find(zerolog.Nop(), 0), "an open tun is a running spoofdpi")

	require.NoError(t, dev.File().Close())
	netconfig.RemoveLeftovers(zerolog.Nop(), env.find(zerolog.Nop(), 0))

	_, err = net.InterfaceByName(testLeftoverTun)
	assert.Error(t, err, "the closed tun is destroyed")
	_, err = netif.TunOpened(testLeftoverTun)
	assert.ErrorIs(t, err, unix.ENXIO)
}

func routeDsts(routes []route.BSDEntry) []netip.Prefix {
	dsts := make([]netip.Prefix, 0, len(routes))
	for _, r := range routes {
		dsts = append(dsts, r.Dst)
	}
	return dsts
}
