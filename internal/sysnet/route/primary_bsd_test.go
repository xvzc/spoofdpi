//go:build darwin || freebsd

package route

import (
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/sysnet/internal/rtsock/rtsocktest"
	"github.com/xvzc/spoofdpi/internal/sysnet/link"
	xroute "golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// dumpRoute returns a routing table dump entry with flags, index and the
// addresses dst, gateway and netmask, any of which may be nil.
func dumpRoute(
	flags, index int,
	dst, gateway, netmask xroute.Addr,
) *xroute.RouteMessage {
	m := rtsocktest.Reply(
		flags,
		index,
		rtsocktest.Addrs(dst, gateway, netmask, nil, nil)...)
	m.Seq = 0
	return m
}

func TestDefaultRouteIndexes(t *testing.T) {
	upGw := unix.RTF_UP | unix.RTF_GATEWAY
	gw4, gw6 := rtsocktest.Inet4("192.168.1.1"), rtsocktest.Inet6("fe80::1")
	zero4, zero6 := rtsocktest.Inet4("0.0.0.0"), rtsocktest.Inet6("::")
	utunGw := &xroute.LinkAddr{Index: 20}

	msgs := rtsocktest.Parse(
		t,
		// IPv4 defaults: en0, utun (interface route), en0 again.
		dumpRoute(upGw, 4, zero4, gw4, zero4),
		dumpRoute(upGw, 20, zero4, utunGw, nil),
		dumpRoute(upGw, 4, zero4, gw4, nil),
		// Not IPv4 defaults.
		dumpRoute(
			upGw,
			5,
			rtsocktest.Inet4("10.0.0.0"),
			gw4,
			rtsocktest.Inet4("255.0.0.0"),
		),
		dumpRoute(upGw, 5, zero4, gw4, rtsocktest.Inet4("255.0.0.0")),
		dumpRoute(upGw|unix.RTF_HOST, 5, zero4, gw4, nil),
		dumpRoute(upGw|unix.RTF_REJECT, 5, zero4, gw4, nil),
		dumpRoute(upGw|unix.RTF_BLACKHOLE, 5, zero4, gw4, nil),
		dumpRoute(unix.RTF_GATEWAY, 5, zero4, gw4, nil),
		dumpRoute(upGw, 0, zero4, gw4, nil),
		dumpRoute(upGw, 5, nil, gw4, nil),
		// IPv6 defaults.
		dumpRoute(upGw, 4, zero6, gw6, zero6),
		dumpRoute(upGw, 8, zero6, utunGw, nil),
	)

	assert.Equal(t, []int{4, 20}, defaultRouteIndexes(msgs, netutil.FamilyV4))
	assert.Equal(t, []int{4, 8}, defaultRouteIndexes(msgs, netutil.FamilyV6))
	assert.Empty(t, defaultRouteIndexes(msgs[3:11], netutil.FamilyV4))
}

func TestChoosePrimaryLink(t *testing.T) {
	en0 := link.Info{Index: 4, Name: "en0", Kind: link.Physical}
	en1 := link.Info{Index: 5, Name: "en1", Kind: link.Physical}
	utun := link.Info{Index: 20, Name: "utun4", Kind: link.Other}
	ppp := link.Info{Index: 9, Name: "ppp0", Kind: link.Other}
	unknown := link.Info{Index: 30, Name: "x0", Kind: link.Other}

	tcs := []struct {
		name         string
		primary      link.Info
		defaults     []link.Info
		want         link.Info
		wantFellBack bool
	}{
		{
			name:     "physical primary",
			primary:  en0,
			defaults: []link.Info{utun, en1},
			want:     en0,
		},
		{
			name:         "vpn primary falls back to the scoped physical default",
			primary:      utun,
			defaults:     []link.Info{utun, en0, en1},
			want:         en0,
			wantFellBack: true,
		},
		{
			name:         "ppp primary next to a physical default",
			primary:      ppp,
			defaults:     []link.Info{ppp, en1},
			want:         en1,
			wantFellBack: true,
		},
		{
			name:         "unknown primary next to a physical default",
			primary:      unknown,
			defaults:     []link.Info{en0},
			want:         en0,
			wantFellBack: true,
		},
		{
			name:     "vpn primary without a physical default",
			primary:  utun,
			defaults: []link.Info{utun},
			want:     utun,
		},
		{
			name:     "ppp uplink alone",
			primary:  ppp,
			defaults: []link.Info{ppp},
			want:     ppp,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			listed := false
			defaults := func(fam netutil.Family) ([]link.Info, error) {
				assert.Equal(t, netutil.FamilyV4, fam)
				listed = true
				return tc.defaults, nil
			}
			got, fellBack, err := choosePrimaryLink(tc.primary, defaults)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
			assert.Equal(t, tc.wantFellBack, fellBack)
			assert.Equal(t, tc.primary.Kind != link.Physical, listed,
				"the defaults are listed only for a primary that is not physical")
		})
	}

	t.Run("defaults fail", func(t *testing.T) {
		boom := errors.New("IPv4 default routes: boom")
		failing := func(netutil.Family) ([]link.Info, error) { return nil, boom }
		got, fellBack, err := choosePrimaryLink(utun, failing)
		assert.Equal(t, utun, got)
		assert.False(t, fellBack)
		assert.Same(t, boom, err)
	})
}

func TestResolveLinks(t *testing.T) {
	lookup := func(index int) (link.Info, error) {
		if index == 20 {
			return link.Info{}, fmt.Errorf("link %d: no such interface", index)
		}
		return link.Info{Index: index, Kind: link.Physical}, nil
	}

	got := resolveLinks([]int{4, 20, 5}, lookup)
	assert.Equal(t, []link.Info{
		{Index: 4, Kind: link.Physical},
		{Index: 5, Kind: link.Physical},
	}, got)

	none := resolveLinks([]int{20}, lookup)
	assert.Empty(t, none)
	assert.NotNil(t, none)

	failAll := func(int) (link.Info, error) { return link.Info{}, errors.New("boom") }
	assert.Empty(t, resolveLinks([]int{1, 2}, failAll))
}

func TestPrimaryInterface_MatchesRouteCommand(t *testing.T) {
	want, ok := routeGet(t, "default")
	got, fallback, err := PrimaryInterface()
	if !ok {
		require.ErrorIs(t, err, ErrNoIPv4)
		t.Skip("route reports no default route")
	}
	require.NoError(t, err)
	require.NoError(t, fallback.DefaultsErr)
	if skipped := fallback.Skipped; skipped != nil {
		// A VPN holds the primary default; route reports its interface.
		t.Logf(
			"route: iface=%s; PrimaryInterface: %s, skipped %s",
			want.iface, got.Name, describeLink(*skipped),
		)
		assert.Equal(t, want.iface, skipped.Name)
		assert.NotEqual(t, want.iface, got.Name)
		return
	}
	t.Logf("route: iface=%s; PrimaryInterface: %s", want.iface, got.Name)
	assert.Equal(t, want.iface, got.Name)
}

// TestDefaultLinks_Live reads the real routing table, which needs no
// privileges. The host may have no default route at all.
func TestDefaultLinks_Live(t *testing.T) {
	for _, fam := range []netutil.Family{netutil.FamilyV4, netutil.FamilyV6} {
		links, err := defaultLinks(fam)
		require.NoError(t, err, fam)
		for _, info := range links {
			t.Logf("%s default: %s", fam, describeLink(info))
			assert.Positive(t, info.Index)
			assert.NotEmpty(t, info.Name)
		}
	}
}
