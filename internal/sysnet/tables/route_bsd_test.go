//go:build darwin || freebsd

package tables

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/sysnet/internal/rtsock/rtsocktest"
	"github.com/xvzc/spoofdpi/internal/testutil"
	xroute "golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// indexOnlyLink returns the sockaddr_dl of a link gateway with its index
// alone, for tests that do not look up interfaces.
func indexOnlyLink(index int) (*xroute.LinkAddr, error) {
	return &xroute.LinkAddr{Index: index}, nil
}

// parsedRouteMessage marshals the routing message of type typ for r, with
// link gateways from link, and parses it back, as the kernel reads it.
func parsedRouteMessage(
	t *testing.T,
	typ int,
	r Route,
	link func(int) (*xroute.LinkAddr, error),
) *xroute.RouteMessage {
	t.Helper()
	m, err := routeMessage(typ, r, link)
	require.NoError(t, err)
	b, err := marshalRouteMessage(m)
	require.NoError(t, err)
	msgs, err := xroute.ParseRIB(xroute.RIBTypeRoute, b)
	require.NoError(t, err)
	require.Len(t, msgs, 1)
	return msgs[0].(*xroute.RouteMessage)
}

func TestRouteMessage(t *testing.T) {
	upStatic := unix.RTF_UP | unix.RTF_STATIC

	tcs := []struct {
		name      string
		typ       int
		r         Route
		wantFlags int
		wantIndex int
		wantAddrs []xroute.Addr
	}{
		{
			name: "tagged ipv4 host route via interface",
			typ:  unix.RTM_ADD,
			r: Route{
				Dst:         netip.MustParsePrefix("192.0.2.123/32"),
				GatewayLink: 1,
				Flags:       unix.RTF_PROTO2,
			},
			wantFlags: upStatic | unix.RTF_HOST | unix.RTF_PROTO2,
			wantAddrs: rtsocktest.Addrs(
				rtsocktest.Inet4("192.0.2.123"), &xroute.LinkAddr{Index: 1}, nil, nil, nil,
			)[:unix.RTAX_NETMASK+1],
		},
		{
			name: "ipv4 network route via gateway",
			typ:  unix.RTM_ADD,
			r: Route{
				Dst:     netip.MustParsePrefix("192.0.2.0/24"),
				Gateway: netip.MustParseAddr("192.168.1.1"),
			},
			wantFlags: upStatic | unix.RTF_GATEWAY,
			wantAddrs: rtsocktest.Addrs(
				rtsocktest.Inet4("192.0.2.0"), rtsocktest.Inet4("192.168.1.1"), rtsocktest.Inet4("255.255.255.0"),
				nil, nil,
			)[:unix.RTAX_NETMASK+1],
		},
		{
			name: "default route via gateway with an index",
			typ:  unix.RTM_ADD,
			r: Route{
				Dst:     netip.MustParsePrefix("0.0.0.0/0"),
				Gateway: netip.MustParseAddr("172.20.0.1"),
				Index:   4,
				Flags:   unix.RTF_PROTO2,
			},
			wantFlags: upStatic | unix.RTF_GATEWAY | unix.RTF_PROTO2,
			wantIndex: 4,
			wantAddrs: rtsocktest.Addrs(
				rtsocktest.Inet4("0.0.0.0"), rtsocktest.Inet4("172.20.0.1"), rtsocktest.Inet4("0.0.0.0"), nil, nil,
			)[:unix.RTAX_NETMASK+1],
		},
		{
			name: "default route via ipv4 link-local gateway",
			typ:  unix.RTM_ADD,
			r: Route{
				Dst:     netip.MustParsePrefix("0.0.0.0/0"),
				Gateway: netip.MustParseAddr("169.254.1.1"),
			},
			wantFlags: upStatic | unix.RTF_GATEWAY,
			wantAddrs: rtsocktest.Addrs(
				rtsocktest.Inet4("0.0.0.0"), rtsocktest.Inet4("169.254.1.1"), rtsocktest.Inet4("0.0.0.0"), nil, nil,
			)[:unix.RTAX_NETMASK+1],
		},
		{
			name: "ipv6 network route via interface, destination masked",
			typ:  unix.RTM_ADD,
			r: Route{
				Dst:         netip.MustParsePrefix("2001:db8::1/3"),
				GatewayLink: 20,
			},
			wantFlags: upStatic,
			wantAddrs: rtsocktest.Addrs(
				rtsocktest.Inet6("2000::"), &xroute.LinkAddr{Index: 20}, rtsocktest.Inet6("e000::"), nil, nil,
			)[:unix.RTAX_NETMASK+1],
		},
		{
			name: "ipv4 delete without gateway",
			typ:  unix.RTM_DELETE,
			r: Route{
				Dst:   netip.MustParsePrefix("0.0.0.0/0"),
				Flags: unix.RTF_PROTO2,
			},
			wantFlags: upStatic | unix.RTF_PROTO2,
			wantAddrs: rtsocktest.Addrs(
				rtsocktest.Inet4("0.0.0.0"), nil, rtsocktest.Inet4("0.0.0.0"), nil, nil,
			)[:unix.RTAX_NETMASK+1],
		},
		{
			name: "ipv6 host route via interface",
			typ:  unix.RTM_ADD,
			r: Route{
				Dst:         netip.MustParsePrefix("2001:db8::123/128"),
				GatewayLink: 1,
			},
			wantFlags: upStatic | unix.RTF_HOST,
			wantAddrs: rtsocktest.Addrs(
				rtsocktest.Inet6("2001:db8::123"), &xroute.LinkAddr{Index: 1}, nil, nil, nil,
			)[:unix.RTAX_NETMASK+1],
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			m := parsedRouteMessage(t, tc.typ, tc.r, indexOnlyLink)
			assert.Equal(t, unix.RTM_VERSION, m.Version)
			assert.Equal(t, tc.typ, m.Type)
			assert.Equal(t, tc.wantFlags, m.Flags)
			assert.Equal(t, tc.wantIndex, m.Index)
			assert.Positive(t, m.Seq)
			// ParseRIB returns RTAX_MAX addresses.
			want := make([]xroute.Addr, len(m.Addrs))
			copy(want, tc.wantAddrs)
			assert.Equal(t, want, m.Addrs)
		})
	}
}

func TestRouteMessage_Errors(t *testing.T) {
	dst := netip.MustParsePrefix("192.0.2.0/24")
	tcs := []struct {
		name string
		r    Route
		want string
	}{
		{
			name: "no destination",
			r:    Route{GatewayLink: 1},
			want: "invalid destination",
		},
		{
			name: "gateway of another family",
			r:    Route{Dst: dst, Gateway: netip.MustParseAddr("2001:db8::1")},
			want: "another address family",
		},
		{
			name: "link-local gateway",
			r: Route{
				Dst:     netip.MustParsePrefix("::/0"),
				Gateway: netip.MustParseAddr("fe80::1"),
			},
			want: "link-local",
		},
		{
			name: "zoned gateway",
			r: Route{
				Dst:     netip.MustParsePrefix("::/0"),
				Gateway: netip.MustParseAddr("2001:db8::1%en0"),
			},
			want: "zone",
		},
		{
			name: "zoned link-local gateway with a scope",
			r: Route{
				Dst:          netip.MustParsePrefix("::/0"),
				Gateway:      netip.MustParseAddr("fe80::1%3"),
				GatewayScope: 3,
			},
			want: "zone",
		},
		{
			name: "gateway scope with a global gateway",
			r: Route{
				Dst:          netip.MustParsePrefix("::/0"),
				Gateway:      netip.MustParseAddr("2001:db8::1"),
				GatewayScope: 3,
			},
			want: "gateway scope without an IPv6 link-local gateway",
		},
		{
			name: "gateway scope with a link gateway",
			r: Route{
				Dst:          netip.MustParsePrefix("2000::/3"),
				GatewayLink:  3,
				GatewayScope: 3,
			},
			want: "gateway scope without an IPv6 link-local gateway",
		},
		{
			name: "ip and link gateway",
			r: Route{
				Dst:         dst,
				Gateway:     netip.MustParseAddr("192.0.2.1"),
				GatewayLink: 1,
			},
			want: "both",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			_, err := routeMessage(unix.RTM_ADD, tc.r, indexOnlyLink)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
		})
	}

	t.Run("link gateway lookup fails", func(t *testing.T) {
		noLink := func(int) (*xroute.LinkAddr, error) {
			return nil, errors.New("no such network interface")
		}
		_, err := routeMessage(unix.RTM_ADD, Route{Dst: dst, GatewayLink: 9}, noLink)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "gateway link#9: no such network interface")
	})
}

// TestRouteMessage_KernelFlags checks that a write keeps only the flags a
// caller may set, so a dumped route passed back loses the kernel's bits,
// such as RTF_LLINFO and RTF_DONE, and its own RTF_HOST or RTF_GATEWAY.
func TestRouteMessage_KernelFlags(t *testing.T) {
	r := Route{
		Dst:         netip.MustParsePrefix("192.0.2.0/24"),
		GatewayLink: 1,
		Flags:       0x7fffffff,
	}
	for _, typ := range []int{unix.RTM_ADD, unix.RTM_DELETE} {
		m := parsedRouteMessage(t, typ, r, indexOnlyLink)
		assert.Equal(t, unix.RTF_UP|unix.RTF_STATIC|callerRouteFlags, m.Flags)
		assert.Zero(t, m.Flags&(unix.RTF_LLINFO|unix.RTF_DONE|unix.RTF_HOST|
			unix.RTF_GATEWAY))
	}
}

// TestAddRoute_NoGateway checks that AddRoute refuses a route without
// gateway before it opens a routing socket.
func TestAddRoute_NoGateway(t *testing.T) {
	err := AddRoute(Route{Dst: netip.MustParsePrefix("192.0.2.0/24")})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no gateway")
}

func TestTableRoutes(t *testing.T) {
	lo0 := &xroute.LinkAddr{Index: 1, Name: "lo0"}
	en0 := &xroute.LinkAddr{Index: 4, Name: "en0"}
	tagged := unix.RTF_UP | unix.RTF_STATIC | unix.RTF_PROTO2
	upGw := unix.RTF_UP | unix.RTF_GATEWAY

	dump := func(flags, index int, dst, gw, mask, ifp xroute.Addr) *xroute.RouteMessage {
		m := rtsocktest.Reply(flags, index, rtsocktest.Addrs(dst, gw, mask, ifp, nil)...)
		m.Seq = 0
		return m
	}
	// The names of the host's interfaces, for the routes the kernel
	// reports without one; en0 is not among them.
	names := map[int]string{1: "lo-host", 20: "utun4"}
	msgs := rtsocktest.Parse(t,
		// Tagged host route via an interface.
		dump(tagged|unix.RTF_HOST, 1,
			rtsocktest.Inet4("192.0.2.123"), &xroute.LinkAddr{Index: 1}, nil, lo0),
		// Default route via gateway, without interface name and of an
		// interface that is gone.
		dump(
			upGw|unix.RTF_STATIC,
			4,
			rtsocktest.Inet4("0.0.0.0"),
			rtsocktest.Inet4("192.168.1.1"),
			rtsocktest.Inet4("0.0.0.0"),
			nil,
		),
		// Network route.
		dump(
			unix.RTF_UP,
			4,
			rtsocktest.Inet4("192.168.1.0"),
			&xroute.LinkAddr{Index: 4},
			rtsocktest.Inet4("255.255.255.0"),
			en0,
		),
		// Left out: a netmask that is not a prefix.
		dump(
			unix.RTF_UP,
			4,
			rtsocktest.Inet4("10.0.0.0"),
			&xroute.LinkAddr{Index: 4},
			rtsocktest.Inet4("255.0.255.0"),
			en0,
		),
		// Left out: no destination.
		dump(unix.RTF_UP, 4, nil, rtsocktest.Inet4("192.168.1.1"), nil, en0),
		// IPv6 tagged route.
		dump(
			tagged,
			20,
			rtsocktest.Inet6("2000::"),
			&xroute.LinkAddr{Index: 20},
			rtsocktest.Inet6("e000::"),
			nil,
		),
		// IPv6 default via a link-local gateway with its scope in
		// sin6_scope_id.
		dump(upGw|unix.RTF_STATIC, 4,
			rtsocktest.Inet6("::"), &xroute.Inet6Addr{
				IP:     netip.MustParseAddr("fe80::1").As16(),
				ZoneID: 4,
			}, rtsocktest.Inet6("::"), en0),
		// The same with the scope embedded in bytes 2 and 3 of the address,
		// the KAME kernel-internal form.
		dump(
			upGw|unix.RTF_STATIC,
			4,
			rtsocktest.Inet6("::"),
			rtsocktest.Inet6("fe80:4::1"),
			rtsocktest.Inet6("::"),
			en0,
		),
		// A global gateway has no scope, even with a sin6_scope_id.
		dump(upGw|unix.RTF_STATIC, 4,
			rtsocktest.Inet6("2000::"), &xroute.Inet6Addr{
				IP:     netip.MustParseAddr("2001:db8::1").As16(),
				ZoneID: 4,
			}, rtsocktest.Inet6("e000::"), en0),
	)

	assert.Equal(t, []Route{
		{
			Dst:         netip.MustParsePrefix("192.0.2.123/32"),
			GatewayLink: 1,
			Index:       1,
			IfName:      "lo0",
			Flags:       tagged | unix.RTF_HOST,
		},
		{
			Dst:     netip.MustParsePrefix("0.0.0.0/0"),
			Gateway: netip.MustParseAddr("192.168.1.1"),
			Index:   4,
			Flags:   upGw | unix.RTF_STATIC,
		},
		{
			Dst:         netip.MustParsePrefix("192.168.1.0/24"),
			GatewayLink: 4,
			Index:       4,
			IfName:      "en0",
			Flags:       unix.RTF_UP,
		},
	}, tableRoutes(msgs, netutil.FamilyV4, names))

	assert.Equal(t, []Route{
		{
			Dst:         netip.MustParsePrefix("2000::/3"),
			GatewayLink: 20,
			Index:       20,
			IfName:      "utun4",
			Flags:       tagged,
		},
		{
			Dst:          netip.MustParsePrefix("::/0"),
			Gateway:      netip.MustParseAddr("fe80::1"),
			GatewayScope: 4,
			Index:        4,
			IfName:       "en0",
			Flags:        upGw | unix.RTF_STATIC,
		},
		{
			Dst:          netip.MustParsePrefix("::/0"),
			Gateway:      netip.MustParseAddr("fe80::1"),
			GatewayScope: 4,
			Index:        4,
			IfName:       "en0",
			Flags:        upGw | unix.RTF_STATIC,
		},
		{
			Dst:     netip.MustParsePrefix("2000::/3"),
			Gateway: netip.MustParseAddr("2001:db8::1"),
			Index:   4,
			IfName:  "en0",
			Flags:   upGw | unix.RTF_STATIC,
		},
	}, tableRoutes(msgs, netutil.FamilyV6, names))
}

func TestTableRouteString(t *testing.T) {
	r := Route{
		Dst:     netip.MustParsePrefix("0.0.0.0/0"),
		Gateway: netip.MustParseAddr("192.168.1.1"),
		Index:   4,
		IfName:  "en0",
		Flags:   0x40803,
	}
	assert.Equal(
		t,
		"0.0.0.0/0 gateway 192.168.1.1 index 4 (en0) flags 0x40803",
		r.String(),
	)

	r = Route{Dst: netip.MustParsePrefix("2000::/3"), GatewayLink: 20}
	assert.Equal(t, "2000::/3 gateway link#20 flags 0x0", r.String())

	r = Route{
		Dst:          netip.MustParsePrefix("::/0"),
		Gateway:      netip.MustParseAddr("fe80::1"),
		GatewayScope: 3,
	}
	assert.Equal(t, "::/0 gateway fe80::1%3 flags 0x0", r.String())
}

// TestRoutes_Loopback reads the real routing table, which needs no
// privileges, and finds the host route to 127.0.0.1 on the loopback
// interface.
func TestRoutes_Loopback(t *testing.T) {
	routes, err := Routes(netutil.FamilyV4, 0)
	require.NoError(t, err)
	i := slices.IndexFunc(routes, func(r Route) bool {
		return r.Dst == netip.MustParsePrefix("127.0.0.1/32")
	})
	require.GreaterOrEqual(t, i, 0, "routes: %v", routes)
	lo := routes[i]
	assert.Equal(t, "lo0", lo.IfName)
	assert.Positive(t, lo.Index)
	assert.NotZero(t, lo.Flags&unix.RTF_HOST)

	routes, err = Routes(netutil.FamilyV6, 0)
	require.NoError(t, err)
	for _, r := range routes {
		assert.True(t, r.Dst.Addr().Is6(), "route %s", r)
	}
}

// findTableRoute returns the route to dst in the table of fam and fib, and
// whether there is one.
func findTableRoute(
	t *testing.T,
	fam netutil.Family,
	fib int,
	dst netip.Prefix,
) (Route, bool) {
	t.Helper()
	routes, err := Routes(fam, fib)
	require.NoError(t, err)
	i := slices.IndexFunc(routes, func(r Route) bool { return r.Dst == dst })
	if i < 0 {
		return Route{}, false
	}
	return routes[i], true
}

// addTestRoute adds r to its FIB and deletes it when the test ends, even
// when it fails.
func addTestRoute(t *testing.T, r Route) {
	t.Helper()
	require.NoError(t, AddRoute(r))
	t.Cleanup(func() {
		if err := DeleteRoute(r); err != nil && !errors.Is(err, unix.ESRCH) {
			t.Errorf("clean up: %v", err)
		}
	})
}

// testAddDeleteRoute adds r, a tagged route of fam, to its FIB, finds it in
// the dump, deletes it, and checks that it is gone.
func testAddDeleteRoute(t *testing.T, fam netutil.Family, r Route) {
	t.Helper()
	_, exists := findTableRoute(t, fam, r.FIB, r.Dst)
	require.False(t, exists, "%s is in the table before the test", r.Dst)

	addTestRoute(t, r)
	assert.ErrorIs(t, AddRoute(r), unix.EEXIST)

	got, ok := findTableRoute(t, fam, r.FIB, r.Dst)
	require.True(t, ok, "%s is not in the dump", r.Dst)
	t.Logf("dumped: %s", got)
	assert.Equal(t, r.FIB, got.FIB)
	want := unix.RTF_UP | unix.RTF_STATIC | unix.RTF_PROTO2
	assert.Equal(t, want, got.Flags&want, "flags %#x", got.Flags)
	assert.Equal(t, r.Gateway, got.Gateway)
	assert.Equal(t, r.GatewayScope, got.GatewayScope)
	assert.Equal(t, r.GatewayLink, got.GatewayLink)
	assert.Equal(t, r.Gateway.IsValid(), got.Flags&unix.RTF_GATEWAY != 0)
	assert.Equal(t, r.Dst.IsSingleIP(), got.Flags&unix.RTF_HOST != 0)

	require.NoError(t, DeleteRoute(r))
	_, ok = findTableRoute(t, fam, r.FIB, r.Dst)
	assert.False(t, ok, "%s is still in the table", r.Dst)
	assert.ErrorIs(t, DeleteRoute(r), unix.ESRCH)
}

func TestAddDeleteRoute_RequireRoot(t *testing.T) {
	testutil.RequireRoot(t)
	fib := tableTestFIB(t)
	lo, err := net.InterfaceByName("lo0")
	require.NoError(t, err)

	tcs := []struct {
		name string
		fam  netutil.Family
		r    Route
	}{
		{
			name: "ipv4 host route via interface",
			fam:  netutil.FamilyV4,
			r: Route{
				FIB:         fib,
				Dst:         netip.MustParsePrefix("192.0.2.123/32"),
				GatewayLink: lo.Index,
				Flags:       unix.RTF_PROTO2,
			},
		},
		{
			name: "ipv4 network route via interface",
			fam:  netutil.FamilyV4,
			r: Route{
				FIB:         fib,
				Dst:         netip.MustParsePrefix("198.51.100.0/24"),
				GatewayLink: lo.Index,
				Flags:       unix.RTF_PROTO2,
			},
		},
		{
			name: "ipv6 network route via interface",
			fam:  netutil.FamilyV6,
			r: Route{
				FIB:         fib,
				Dst:         netip.MustParsePrefix("2001:db8:5d::/64"),
				GatewayLink: lo.Index,
				Flags:       unix.RTF_PROTO2,
			},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			testAddDeleteRoute(t, tc.fam, tc.r)
		})
	}
}
