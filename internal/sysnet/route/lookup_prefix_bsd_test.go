//go:build darwin || freebsd

package route

import (
	"net"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/sysnet/internal/rtsock"
	"github.com/xvzc/spoofdpi/internal/sysnet/internal/rtsock/rtsocktest"
	xroute "golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// prefixFromBytes parses b, one routing socket read, and reads the prefix
// of the route to dst from its RTM_GET reply of pid 100 and seq 7.
func prefixFromBytes(t *testing.T, b []byte, dst string) (netip.Prefix, error) {
	t.Helper()
	msgs, err := xroute.ParseRIB(xroute.RIBTypeRoute, b)
	require.NoError(t, err)
	m := rtsock.MatchReply(msgs, 100, 7)
	require.NotNil(t, m)
	return prefixFromReply(m, netip.MustParseAddr(dst))
}

func TestPrefixFromReply(t *testing.T) {
	en0 := &xroute.LinkAddr{Index: 4, Name: "en0"}
	upGw := unix.RTF_UP | unix.RTF_GATEWAY

	tcs := []struct {
		name string
		dst  string
		m    *xroute.RouteMessage
		want string
	}{
		{
			name: "default route",
			dst:  "10.0.0.1",
			m: rtsocktest.Reply(upGw|unix.RTF_STATIC, 4, rtsocktest.Addrs(
				rtsocktest.Inet4("0.0.0.0"),
				rtsocktest.Inet4("192.168.1.1"),
				rtsocktest.Inet4("0.0.0.0"),
				en0,
				nil,
			)...),
			want: "0.0.0.0/0",
		},
		{
			name: "network route",
			dst:  "172.20.10.1",
			m: rtsocktest.Reply(unix.RTF_UP|unix.RTF_STATIC, 20, rtsocktest.Addrs(
				rtsocktest.Inet4("172.20.10.0"),
				&xroute.LinkAddr{Index: 20},
				rtsocktest.Inet4("255.255.255.0"),
				nil,
				nil,
			)...),
			want: "172.20.10.0/24",
		},
		{
			name: "host route",
			dst:  "10.0.0.2",
			m: rtsocktest.Reply(upGw|unix.RTF_HOST, 4, rtsocktest.Addrs(
				rtsocktest.Inet4("10.0.0.2"), rtsocktest.Inet4("192.168.1.1"), nil, en0, nil,
			)...),
			want: "10.0.0.2/32",
		},
		{
			name: "host flag wins over a netmask",
			dst:  "10.0.0.2",
			m: rtsocktest.Reply(upGw|unix.RTF_HOST, 4, rtsocktest.Addrs(
				rtsocktest.Inet4("10.0.0.2"),
				rtsocktest.Inet4("192.168.1.1"),
				rtsocktest.Inet4("255.0.0.0"),
				en0,
				nil,
			)...),
			want: "10.0.0.2/32",
		},
		{
			name: "ipv6 network route",
			dst:  "2001:db8::1",
			m: rtsocktest.Reply(upGw, 4, rtsocktest.Addrs(
				rtsocktest.Inet6("2001:db8::"),
				rtsocktest.Inet6("fe80::1"),
				rtsocktest.Inet6("ffff:ffff::"),
				en0,
				nil,
			)...),
			want: "2001:db8::/32",
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			m := rtsock.MatchReply(rtsocktest.Parse(t, tc.m), 100, 7)
			require.NotNil(t, m)

			got, err := prefixFromReply(m, netip.MustParseAddr(tc.dst))
			require.NoError(t, err)
			assert.Equal(t, netip.MustParsePrefix(tc.want), got)
		})
	}
}

func TestPrefixFromReply_Errors(t *testing.T) {
	en0 := &xroute.LinkAddr{Index: 4, Name: "en0"}
	dst := netip.MustParseAddr("10.0.0.1")

	for _, flag := range []int{unix.RTF_REJECT, unix.RTF_BLACKHOLE} {
		m := rtsocktest.Reply(unix.RTF_UP|flag, 4, rtsocktest.Addrs(
			rtsocktest.Inet4("10.0.0.0"),
			rtsocktest.Inet4("127.0.0.1"),
			rtsocktest.Inet4("255.0.0.0"),
			en0,
			nil,
		)...)
		_, err := prefixFromReply(rtsocktest.Parse(t, m)[0].(*xroute.RouteMessage), dst)
		assert.ErrorIs(t, err, ErrNoIPv4, "flag %#x", flag)
		var reject *rejectRouteError
		require.ErrorAs(t, err, &reject, "flag %#x", flag)
		assert.Equal(t, netip.MustParsePrefix("10.0.0.0/8"), reject.prefix)
		assert.EqualError(t, err,
			"route lookup 10.0.0.1: no IPv4 default route (reject route 10.0.0.0/8)")
	}

	// A reject route without a readable netmask is no route of unknown
	// prefix.
	m := rtsocktest.Reply(unix.RTF_UP|unix.RTF_BLACKHOLE, 4, rtsocktest.Addrs(
		rtsocktest.Inet4("10.0.0.0"), rtsocktest.Inet4("127.0.0.1"), nil, en0, nil,
	)...)
	_, err := prefixFromReply(rtsocktest.Parse(t, m)[0].(*xroute.RouteMessage), dst)
	assert.ErrorIs(t, err, ErrNoIPv4)
	var reject *rejectRouteError
	assert.NotErrorAs(t, err, &reject)

	tcs := []struct {
		name    string
		m       *xroute.RouteMessage
		wantMsg string
	}{
		{
			name: "no netmask on a network route",
			m: rtsocktest.Reply(unix.RTF_UP, 4, rtsocktest.Addrs(
				rtsocktest.Inet4("10.0.0.0"), rtsocktest.Inet4("192.168.1.1"), nil, en0, nil,
			)...),
			wantMsg: "no netmask",
		},
		{
			name: "non-contiguous netmask",
			m: rtsocktest.Reply(unix.RTF_UP, 4, rtsocktest.Addrs(
				rtsocktest.Inet4("10.0.0.0"),
				rtsocktest.Inet4("192.168.1.1"),
				rtsocktest.Inet4("255.0.255.0"),
				en0,
				nil,
			)...),
			wantMsg: "netmask 255.0.255.0 is not a prefix",
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			m := rtsock.MatchReply(rtsocktest.Parse(t, tc.m), 100, 7)
			require.NotNil(t, m)
			_, err := prefixFromReply(m, dst)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantMsg)
		})
	}
}

// routeGetPrefix runs `route -n get` for dst and returns the prefix of the
// route it reports: its destination and mask, "default" for 0.0.0.0/0, and
// the destination alone for a host route, which has no mask. ok is false
// when route reports no route. It skips the test when the tool is missing
// or fails.
func routeGetPrefix(t *testing.T, dst netip.Addr) (_ netip.Prefix, ok bool) {
	t.Helper()
	bin, err := exec.LookPath("route")
	if err != nil {
		t.Skip("route not found")
	}
	out, err := exec.Command(bin, "-n", "get", dst.String()).CombinedOutput()
	if err != nil {
		t.Skipf("route -n get %s: %v: %s", dst, err, out)
	}
	// route exits with 0 even when the kernel has no route.
	if strings.Contains(string(out), "not in table") {
		return netip.Prefix{}, false
	}

	var destination, mask string
	for line := range strings.Lines(string(out)) {
		key, value, found := strings.Cut(strings.TrimSpace(line), ":")
		if !found {
			continue
		}
		value = strings.TrimSpace(value)
		if value == "default" {
			value = "0.0.0.0"
		}
		switch key {
		case "destination":
			destination = value
		case "mask":
			mask = value
		}
	}
	addr, err := netip.ParseAddr(destination)
	require.NoError(t, err, "destination in %s", out)
	if mask == "" {
		return netip.PrefixFrom(addr, addr.BitLen()), true
	}
	m, err := netip.ParseAddr(mask)
	require.NoError(t, err, "mask in %s", out)
	ones, _ := net.IPMask(m.AsSlice()).Size()
	return netip.PrefixFrom(addr, ones), true
}

func TestRoutePrefixTo_MatchesRouteCommand(t *testing.T) {
	dsts := []netip.Addr{
		probeDstV4,
		netip.MustParseAddr("127.0.0.1"),
		netip.MustParseAddr("169.254.1.1"),
	}
	add := func(a netip.Addr) {
		if !slices.Contains(dsts, a) {
			dsts = append(dsts, a)
		}
	}
	for _, r := range tunCandidateRanges {
		local := r.Addr().Next()
		add(local)
		add(local.Next())
	}
	if cidr, err := FindSafeCIDR(); err == nil {
		local := netip.MustParsePrefix(cidr).Addr().Next()
		add(local)
		add(local.Next())
	}
	// The neighbors of the interface addresses take the routes of their
	// networks, such as a LAN's or a VPN's.
	addrs, err := net.InterfaceAddrs()
	require.NoError(t, err)
	for _, n := range interfaceNetsV4(addrs) {
		if !n.Addr().IsLoopback() {
			add(n.Addr().Next())
		}
	}

	for _, dst := range dsts {
		t.Run(dst.String(), func(t *testing.T) {
			want, ok := routeGetPrefix(t, dst)
			got, err := routePrefixTo(dst)
			if !ok {
				require.ErrorIs(t, err, ErrNoIPv4)
				t.Skipf("route reports no route to %s", dst)
			}
			require.NoError(t, err)
			t.Logf("route: %s; routePrefixTo: %s", want, got)
			assert.Equal(t, want, got)
		})
	}
}
