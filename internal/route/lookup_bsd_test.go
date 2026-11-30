//go:build darwin || freebsd

package route

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/route/internal/rtsock/rtsocktest"
	xroute "golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// kernelRouteFromBytes parses b, one routing socket read, and reads the
// route to dst from its RTM_GET reply of pid 100 and seq 7.
func kernelRouteFromBytes(t *testing.T, b []byte, dst string) kernelRoute {
	t.Helper()
	msgs, err := xroute.ParseRIB(xroute.RIBTypeRoute, b)
	require.NoError(t, err)
	m := matchRTMReply(msgs, 100, 7)
	require.NotNil(t, m)
	kr, err := kernelRouteFromReply(m, netip.MustParseAddr(dst))
	require.NoError(t, err)
	return kr
}

func TestMatchRTMReply(t *testing.T) {
	other := rtsocktest.Reply(unix.RTF_UP, 4)
	other.ID = 200
	oldSeq := rtsocktest.Reply(unix.RTF_UP, 4)
	oldSeq.Seq = 6
	change := rtsocktest.Reply(unix.RTF_UP, 4)
	change.Type = unix.RTM_CHANGE
	ours := rtsocktest.Reply(unix.RTF_UP|unix.RTF_GATEWAY, 5)

	msgs := rtsocktest.Parse(t, other, oldSeq, change, ours)
	got := matchRTMReply(msgs, 100, 7)
	require.NotNil(t, got)
	assert.Equal(t, 5, got.Index)

	assert.Nil(t, matchRTMReply(msgs[:3], 100, 7))
}

func TestKernelRouteFromReply(t *testing.T) {
	en0 := &xroute.LinkAddr{Index: 4, Name: "en0"}
	utun := &xroute.LinkAddr{Index: 20, Name: "utun4"}
	upGw := unix.RTF_UP | unix.RTF_GATEWAY

	tcs := []struct {
		name string
		dst  string
		m    *xroute.RouteMessage
		want kernelRoute
	}{
		{
			name: "ipv4 default via gateway",
			dst:  "192.0.2.1",
			m: rtsocktest.Reply(upGw|unix.RTF_STATIC, 4, rtsocktest.Addrs(
				rtsocktest.Inet4("0.0.0.0"),
				rtsocktest.Inet4("192.168.1.1"),
				rtsocktest.Inet4("0.0.0.0"),
				en0,
				rtsocktest.Inet4("192.168.1.11"),
			)...),
			want: kernelRoute{
				ifIndex: 4,
				gateway: netip.MustParseAddr("192.168.1.1"),
				src:     netip.MustParseAddr("192.168.1.11"),
			},
		},
		{
			name: "link-layer gateway is an interface route",
			dst:  "192.0.2.1",
			m: rtsocktest.Reply(upGw, 20, rtsocktest.Addrs(
				rtsocktest.Inet4("0.0.0.0"), &xroute.LinkAddr{Index: 20}, nil,
				utun, rtsocktest.Inet4("10.8.0.2"),
			)...),
			want: kernelRoute{
				ifIndex: 20,
				src:     netip.MustParseAddr("10.8.0.2"),
			},
		},
		{
			name: "ip gateway without RTF_GATEWAY is an interface route",
			dst:  "127.0.0.1",
			m: rtsocktest.Reply(unix.RTF_UP|unix.RTF_HOST, 1, rtsocktest.Addrs(
				rtsocktest.Inet4("127.0.0.1"), rtsocktest.Inet4("127.0.0.1"), nil,
				&xroute.LinkAddr{Index: 1, Name: "lo0"}, rtsocktest.Inet4("127.0.0.1"),
			)...),
			want: kernelRoute{
				ifIndex: 1,
				src:     netip.MustParseAddr("127.0.0.1"),
			},
		},
		{
			name: "interface index from the message when ifp is missing",
			dst:  "192.0.2.1",
			m: rtsocktest.Reply(upGw, 4, rtsocktest.Addrs(
				rtsocktest.Inet4("0.0.0.0"), rtsocktest.Inet4("192.168.1.1"), nil, nil, nil,
			)...),
			want: kernelRoute{
				ifIndex: 4,
				gateway: netip.MustParseAddr("192.168.1.1"),
			},
		},
		{
			name: "ifp index wins over the message index",
			dst:  "192.0.2.1",
			m: rtsocktest.Reply(upGw, 1, rtsocktest.Addrs(
				rtsocktest.Inet4("0.0.0.0"), rtsocktest.Inet4("192.168.1.1"), nil, en0, nil,
			)...),
			want: kernelRoute{
				ifIndex: 4,
				gateway: netip.MustParseAddr("192.168.1.1"),
			},
		},
		{
			name: "ipv6 link-local gateway loses its zone",
			dst:  "2001:db8::1",
			m: rtsocktest.Reply(upGw, 4, rtsocktest.Addrs(
				rtsocktest.Inet6("::"),
				&xroute.Inet6Addr{
					IP:     netip.MustParseAddr("fe80::1").As16(),
					ZoneID: 4,
				},
				rtsocktest.Inet6("::"),
				en0,
				rtsocktest.Inet6("2001:db8:1::2"),
			)...),
			want: kernelRoute{
				ifIndex: 4,
				gateway: netip.MustParseAddr("fe80::1"),
				src:     netip.MustParseAddr("2001:db8:1::2"),
			},
		},
		{
			name: "link-local interface address is no source",
			dst:  "2001:db8::1",
			m: rtsocktest.Reply(upGw, 4, rtsocktest.Addrs(
				rtsocktest.Inet6("::"),
				rtsocktest.Inet6("fe80::1"),
				nil,
				en0,
				rtsocktest.Inet6("fe80::2"),
			)...),
			want: kernelRoute{
				ifIndex: 4,
				gateway: netip.MustParseAddr("fe80::1"),
			},
		},
		{
			name: "interface address of the other family is no source",
			dst:  "192.0.2.1",
			m: rtsocktest.Reply(upGw, 4, rtsocktest.Addrs(
				rtsocktest.Inet4("0.0.0.0"),
				rtsocktest.Inet4("192.168.1.1"),
				nil,
				en0,
				rtsocktest.Inet6("2001:db8:1::2"),
			)...),
			want: kernelRoute{
				ifIndex: 4,
				gateway: netip.MustParseAddr("192.168.1.1"),
			},
		},
		{
			name: "ipv6 gateway with the scope embedded the KAME way",
			dst:  "2001:db8::1",
			m: rtsocktest.Reply(upGw, 4, rtsocktest.Addrs(
				rtsocktest.Inet6("::"), rtsocktest.Inet6("fe80:4::1"), nil, en0, nil,
			)...),
			want: kernelRoute{
				ifIndex: 4,
				gateway: netip.MustParseAddr("fe80::1"),
			},
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			msgs := rtsocktest.Parse(t, tc.m)
			m := matchRTMReply(msgs, 100, 7)
			require.NotNil(t, m)

			got, err := kernelRouteFromReply(m, netip.MustParseAddr(tc.dst))
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestKernelRouteFromReply_Errors(t *testing.T) {
	en0 := &xroute.LinkAddr{Index: 4, Name: "en0"}

	for _, flag := range []int{unix.RTF_REJECT, unix.RTF_BLACKHOLE} {
		m := rtsocktest.Reply(unix.RTF_UP|flag, 4, rtsocktest.Addrs(
			rtsocktest.Inet4("0.0.0.0"), rtsocktest.Inet4("127.0.0.1"), nil, en0, nil,
		)...)
		_, err := kernelRouteFromReply(
			rtsocktest.Parse(t, m)[0].(*xroute.RouteMessage),
			netip.MustParseAddr("192.0.2.1"),
		)
		assert.ErrorIs(t, err, ErrNoIPv4)
	}

	m := rtsocktest.Reply(
		unix.RTF_UP,
		0,
		rtsocktest.Addrs(rtsocktest.Inet6("::"), nil, nil, nil, nil)...)
	_, err := kernelRouteFromReply(
		rtsocktest.Parse(t, m)[0].(*xroute.RouteMessage),
		netip.MustParseAddr("2001:db8::1"),
	)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no output interface")
}

func TestChoosePrimaryLink(t *testing.T) {
	en0 := LinkInfo{Index: 4, Name: "en0", Kind: LinkPhysical}
	en1 := LinkInfo{Index: 5, Name: "en1", Kind: LinkPhysical}
	utun := LinkInfo{Index: 20, Name: "utun4", Kind: LinkOther}
	ppp := LinkInfo{Index: 9, Name: "ppp0", Kind: LinkOther}
	unknown := LinkInfo{Index: 30, Name: "x0", Kind: LinkOther}

	tcs := []struct {
		name         string
		primary      LinkInfo
		defaults     []LinkInfo
		want         LinkInfo
		wantFellBack bool
	}{
		{
			name:     "physical primary",
			primary:  en0,
			defaults: []LinkInfo{utun, en1},
			want:     en0,
		},
		{
			name:         "vpn primary falls back to the scoped physical default",
			primary:      utun,
			defaults:     []LinkInfo{utun, en0, en1},
			want:         en0,
			wantFellBack: true,
		},
		{
			name:         "ppp primary next to a physical default",
			primary:      ppp,
			defaults:     []LinkInfo{ppp, en1},
			want:         en1,
			wantFellBack: true,
		},
		{
			name:         "unknown primary next to a physical default",
			primary:      unknown,
			defaults:     []LinkInfo{en0},
			want:         en0,
			wantFellBack: true,
		},
		{
			name:     "vpn primary without a physical default",
			primary:  utun,
			defaults: []LinkInfo{utun},
			want:     utun,
		},
		{name: "ppp uplink alone", primary: ppp, defaults: []LinkInfo{ppp}, want: ppp},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			listed := false
			defaults := func(fam netutil.Family) ([]LinkInfo, error) {
				assert.Equal(t, netutil.FamilyV4, fam)
				listed = true
				return tc.defaults, nil
			}
			got, fellBack, err := choosePrimaryLink(tc.primary, defaults)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
			assert.Equal(t, tc.wantFellBack, fellBack)
			assert.Equal(t, tc.primary.Kind != LinkPhysical, listed,
				"the defaults are listed only for a primary that is not physical")
		})
	}

	t.Run("defaults fail", func(t *testing.T) {
		boom := errors.New("IPv4 default routes: boom")
		failing := func(netutil.Family) ([]LinkInfo, error) { return nil, boom }
		got, fellBack, err := choosePrimaryLink(utun, failing)
		assert.Equal(t, utun, got)
		assert.False(t, fellBack)
		assert.Same(t, boom, err)
	})
}

// TestConnectSource checks the source the kernel picks for a connected UDP
// socket, on loopback, which every host routes.
func TestConnectSource(t *testing.T) {
	assert.Equal(t, netip.MustParseAddr("127.0.0.1"),
		connectSource(netip.MustParseAddr("127.0.0.1")))
	// Loopback ::1 is not link-local, so it counts as a source when the
	// host has IPv6 loopback.
	if got := connectSource(netip.MustParseAddr("::1")); got.IsValid() {
		assert.Equal(t, netip.MustParseAddr("::1"), got)
	}
}
