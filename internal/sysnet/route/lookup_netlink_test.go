package route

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

func TestKernelRouteFromNetlink(t *testing.T) {
	tcs := []struct {
		name  string
		dst   string
		route netlink.RouteMessage
		want  kernelRoute
	}{
		{
			name: "ipv4 via gateway in main",
			dst:  "192.0.2.1",
			route: netlink.RouteMessage{
				Family:            linuxAFInet,
				DestinationLength: 32,
				Type:              netlink.RouteTypeUnicast,
				Table:             254,
				OutputInterface:   2,
				Destination:       netip.MustParseAddr("192.0.2.1"),
				Gateway:           netip.MustParseAddr("10.0.2.2"),
				PreferredSource:   netip.MustParseAddr("10.0.2.15"),
			},
			want: kernelRoute{
				ifIndex: 2,
				gateway: netip.MustParseAddr("10.0.2.2"),
				src:     netip.MustParseAddr("10.0.2.15"),
				table:   254,
			},
		},
		{
			name: "wg-quick table without gateway",
			dst:  "192.0.2.1",
			route: netlink.RouteMessage{
				Family:          linuxAFInet,
				Type:            netlink.RouteTypeUnicast,
				Table:           51820,
				OutputInterface: 7,
				PreferredSource: netip.MustParseAddr("10.8.0.2"),
			},
			want: kernelRoute{
				ifIndex: 7,
				src:     netip.MustParseAddr("10.8.0.2"),
				table:   51820,
			},
		},
		{
			name: "ipv6 link-local gateway",
			dst:  "2001:db8::1",
			route: netlink.RouteMessage{
				Family:          linuxAFInet6,
				Type:            netlink.RouteTypeUnicast,
				Table:           254,
				OutputInterface: 2,
				Gateway:         netip.MustParseAddr("fe80::1"),
				PreferredSource: netip.MustParseAddr("2001:db8:1::2"),
			},
			want: kernelRoute{
				ifIndex: 2,
				gateway: netip.MustParseAddr("fe80::1"),
				src:     netip.MustParseAddr("2001:db8:1::2"),
				table:   254,
			},
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			got, err := kernelRouteFromNetlink(tc.route, netip.MustParseAddr(tc.dst))
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestKernelRouteFromNetlink_Errors(t *testing.T) {
	dst4 := netip.MustParseAddr("192.0.2.1")
	unicast4 := netlink.RouteMessage{
		Family:          linuxAFInet,
		Type:            netlink.RouteTypeUnicast,
		Table:           254,
		OutputInterface: 2,
	}
	with := func(edit func(r *netlink.RouteMessage)) netlink.RouteMessage {
		r := unicast4
		edit(&r)
		return r
	}

	for _, typ := range []uint8{
		netlink.RouteTypeBlackhole, netlink.RouteTypeUnreachable,
		netlink.RouteTypeProhibit, netlink.RouteTypeThrow,
	} {
		_, err := kernelRouteFromNetlink(
			with(func(r *netlink.RouteMessage) { r.Type = typ }),
			dst4,
		)
		assert.ErrorIs(t, err, ErrNoIPv4, "type %d", typ)
	}
	_, err := kernelRouteFromNetlink(
		with(func(r *netlink.RouteMessage) {
			r.Family = linuxAFInet6
			r.Type = netlink.RouteTypeUnreachable
		}),
		netip.MustParseAddr("2001:db8::1"),
	)
	assert.ErrorIs(t, err, ErrNoIPv6)

	tcs := []struct {
		name    string
		route   netlink.RouteMessage
		wantMsg string
	}{
		{
			// Type 2 is RTN_LOCAL.
			name:    "local route",
			route:   with(func(r *netlink.RouteMessage) { r.Type = 2 }),
			wantMsg: "not unicast",
		},
		{
			name:    "RTA_VIA",
			route:   with(func(r *netlink.RouteMessage) { r.Via = true }),
			wantMsg: "RTA_VIA",
		},
		{
			name:    "no output interface",
			route:   with(func(r *netlink.RouteMessage) { r.OutputInterface = 0 }),
			wantMsg: "no output interface",
		},
		{
			name:    "other family",
			route:   with(func(r *netlink.RouteMessage) { r.Family = linuxAFInet6 }),
			wantMsg: "address family",
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			_, err := kernelRouteFromNetlink(tc.route, dst4)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantMsg)
		})
	}
}

// TestPrefixFromNetlink reads routes the way the kernel answers an
// RTM_F_FIB_MATCH lookup: the matched entry, with its own prefix length.
func TestPrefixFromNetlink(t *testing.T) {
	route := func(family, dstLen uint8) netlink.RouteMessage {
		return netlink.RouteMessage{
			Family:            family,
			DestinationLength: dstLen,
			Type:              netlink.RouteTypeUnicast,
			Table:             254,
		}
	}

	tcs := []struct {
		name  string
		dst   string
		route netlink.RouteMessage
		want  string
	}{
		{
			name:  "default route",
			dst:   "10.0.0.1",
			route: route(linuxAFInet, 0),
			want:  "0.0.0.0/0",
		},
		{
			name:  "vpn route to 10.0.0.0/8",
			dst:   "10.1.2.1",
			route: route(linuxAFInet, 8),
			want:  "10.0.0.0/8",
		},
		{
			name:  "full-tunnel /1 half",
			dst:   "192.0.2.1",
			route: route(linuxAFInet, 1),
			want:  "128.0.0.0/1",
		},
		{
			name:  "kernel without RTM_F_FIB_MATCH reports the full length",
			dst:   "192.0.2.1",
			route: route(linuxAFInet, 32),
			want:  "192.0.2.1/32",
		},
		{
			name:  "ipv6 route",
			dst:   "2001:db8::1",
			route: route(linuxAFInet6, 32),
			want:  "2001:db8::/32",
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			got, err := prefixFromNetlink(tc.route, netip.MustParseAddr(tc.dst))
			require.NoError(t, err)
			assert.Equal(t, netip.MustParsePrefix(tc.want), got)
		})
	}
}

func TestPrefixFromNetlink_Errors(t *testing.T) {
	dst4 := netip.MustParseAddr("10.0.0.1")
	route := func(family, dstLen, typ uint8) netlink.RouteMessage {
		return netlink.RouteMessage{
			Family:            family,
			DestinationLength: dstLen,
			Type:              typ,
			Table:             254,
		}
	}

	// Types 2 and 3 are RTN_LOCAL and RTN_BROADCAST.
	for _, typ := range []uint8{
		2, 3, netlink.RouteTypeBlackhole, netlink.RouteTypeUnreachable,
		netlink.RouteTypeProhibit, netlink.RouteTypeThrow,
	} {
		_, err := prefixFromNetlink(route(linuxAFInet, 8, typ), dst4)
		assert.ErrorIs(t, err, ErrNoIPv4, "type %d", typ)
	}
	_, err := prefixFromNetlink(
		route(linuxAFInet6, 64, netlink.RouteTypeUnreachable),
		netip.MustParseAddr("2001:db8::1"),
	)
	assert.ErrorIs(t, err, ErrNoIPv6)

	tcs := []struct {
		name    string
		route   netlink.RouteMessage
		wantMsg string
	}{
		{
			name:    "other family",
			route:   route(linuxAFInet6, 0, netlink.RouteTypeUnicast),
			wantMsg: "address family",
		},
		{
			name:    "prefix length out of range",
			route:   route(linuxAFInet, 33, netlink.RouteTypeUnicast),
			wantMsg: "prefix length 33 is out of range",
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			_, err := prefixFromNetlink(tc.route, dst4)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantMsg)
		})
	}
}
