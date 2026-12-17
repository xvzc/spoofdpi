package route

import (
	"net/netip"
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/sysnet/netlink"
)

// ipRouteGetResult is what `ip -o route get` prints for one destination.
type ipRouteGetResult struct {
	dev     string
	gateway netip.Addr
	src     netip.Addr
}

// ipRouteGet runs `ip -o route get` for dst. ok is false when ip reports
// no route. It skips the test when the tool is missing.
func ipRouteGet(t *testing.T, dst netip.Addr) (res ipRouteGetResult, ok bool) {
	t.Helper()
	bin, err := exec.LookPath("ip")
	if err != nil {
		t.Skip("ip not found")
	}
	out, err := exec.Command(bin, "-o", "route", "get", dst.String()).CombinedOutput()
	if err != nil {
		t.Logf("ip -o route get %s: %v: %s", dst, err, out)
		return ipRouteGetResult{}, false
	}

	fields := strings.Fields(string(out))
	for i := 0; i+1 < len(fields); i++ {
		switch fields[i] {
		case "dev":
			res.dev = fields[i+1]
		case "via":
			res.gateway, _ = netip.ParseAddr(fields[i+1])
		case "src":
			res.src, _ = netip.ParseAddr(fields[i+1])
		}
	}
	return res, res.dev != ""
}

func TestLookup_MatchesIPRouteGet(t *testing.T) {
	for _, fam := range []netutil.Family{netutil.FamilyV4, netutil.FamilyV6} {
		t.Run(fam.String(), func(t *testing.T) {
			dst := testDst(fam)
			want, ok := ipRouteGet(t, dst)
			got, err := Lookup(dst)
			if !ok {
				noRoute := ErrNoIPv4
				if fam == netutil.FamilyV6 {
					noRoute = ErrNoIPv6
				}
				require.ErrorIs(t, err, noRoute)
				t.Skipf("ip reports no route to %s", dst)
			}
			require.NoError(t, err)
			t.Logf(
				"ip: dev=%s via=%s src=%s; Lookup: iface=%s gateway=%s src=%s table=%d",
				want.dev, want.gateway, want.src,
				got.Iface.Name, got.Gateway, got.Src, got.Table,
			)
			assert.Equal(t, want.dev, got.Iface.Name)
			assert.Equal(t, want.gateway, got.Gateway)
			assert.Equal(t, want.src, got.Src)
		})
	}
}

// ipRouteGetPrefix runs `ip -o route get fibmatch` for dst and returns the
// prefix of the route it reports. ok is false when ip reports no route or
// a route of another type than unicast. It skips the test when the tool is
// missing or does not know fibmatch.
func ipRouteGetPrefix(t *testing.T, dst netip.Addr) (_ netip.Prefix, ok bool) {
	t.Helper()
	bin, err := exec.LookPath("ip")
	if err != nil {
		t.Skip("ip not found")
	}
	out, err := exec.Command(bin, "-o", "route", "get", "fibmatch", dst.String()).
		CombinedOutput()
	if strings.Contains(string(out), "garbage") {
		t.Skipf("ip does not know fibmatch: %s", out)
	}
	if err != nil {
		t.Logf("ip -o route get fibmatch %s: %v: %s", dst, err, out)
		return netip.Prefix{}, false
	}

	fields := strings.Fields(string(out))
	require.NotEmpty(t, fields, "ip printed nothing")
	// ip prints the type first unless it is unicast.
	switch fields[0] {
	case "unreachable", "blackhole", "prohibit", "throw", "local", "broadcast",
		"anycast", "multicast", "nat":
		return netip.Prefix{}, false
	case "default":
		return netip.PrefixFrom(netip.IPv4Unspecified(), 0), true
	}
	if p, err := netip.ParsePrefix(fields[0]); err == nil {
		return p, true
	}
	addr, err := netip.ParseAddr(fields[0])
	require.NoError(t, err, "destination in %s", out)
	return netip.PrefixFrom(addr, addr.BitLen()), true
}

func TestPrefixTo_MatchesIPRouteGet(t *testing.T) {
	for _, dst := range liveDstsV4 {
		t.Run(dst.String(), func(t *testing.T) {
			want, ok := ipRouteGetPrefix(t, dst)
			got, err := PrefixTo(dst)
			if !ok {
				require.ErrorIs(t, err, ErrNoIPv4)
				t.Skipf("ip reports no unicast route to %s", dst)
			}
			require.NoError(t, err)
			t.Logf("ip: %s; PrefixTo: %s", want, got)
			assert.Equal(t, want, got)
		})
	}
}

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
