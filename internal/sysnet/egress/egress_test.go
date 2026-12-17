package egress

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/sysnet/netif/ifinfo"
	"github.com/xvzc/spoofdpi/internal/sysnet/route"
)

// ipNet parses cidr into an interface address, keeping the host part
// (e.g. 192.168.1.11/24) the way net.Interface.Addrs reports it.
func ipNet(cidr string) *net.IPNet {
	ip, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		panic(err)
	}
	ipnet.IP = ip
	return ipnet
}

// fakeLookup makes the route lookup return path, or err when it is not
// nil, and the address lookup of an interface return addrs.
func fakeLookup(t *testing.T, path *route.Path, err error, addrs []net.Addr) {
	t.Helper()
	origRoute, origAddrs := lookupRoute, addrsOf
	t.Cleanup(func() { lookupRoute, addrsOf = origRoute, origAddrs })
	lookupRoute = func(netip.Addr) (*route.Path, error) {
		if err != nil {
			return nil, err
		}
		return path, nil
	}
	addrsOf = func(*net.Interface) ([]net.Addr, error) { return addrs, nil }
}

// noRoute returns the error of a lookup of dst that finds no route.
func noRoute(dst netip.Addr) error {
	return fmt.Errorf("route lookup %s: %w", dst, errNoRoute(netutil.FamilyOf(dst)))
}

func TestProbeDst(t *testing.T) {
	assert.Equal(t, netip.MustParseAddr("192.0.2.1"), ProbeDst(netutil.FamilyV4))
	assert.Equal(
		t,
		netip.MustParseAddr("2001:4860:4860::8888"),
		ProbeDst(netutil.FamilyV6),
	)
}

func TestInternetInterface(t *testing.T) {
	utun := net.Interface{Index: 7, Name: "utun4", Flags: net.FlagUp}
	utunPath := &route.Path{
		Family: netutil.FamilyV4,
		Dst:    ProbeDst(netutil.FamilyV4),
		Iface:  utun,
	}

	t.Run("interface route needs no gateway", func(t *testing.T) {
		fakeLookup(t, utunPath, nil, []net.Addr{ipNet("10.8.0.2/32")})

		iface, localIP, err := InternetInterface()
		require.NoError(t, err)
		assert.Equal(t, "utun4", iface.Name)
		assert.Equal(t, "10.8.0.2", localIP.String())
	})

	t.Run("no route", func(t *testing.T) {
		fakeLookup(t, nil, noRoute(ProbeDst(netutil.FamilyV4)), nil)

		_, _, err := InternetInterface()
		require.ErrorIs(t, err, route.ErrNoIPv4)
	})

	t.Run("no IPv4 address", func(t *testing.T) {
		fakeLookup(t, utunPath, nil, nil)

		_, _, err := InternetInterface()
		assert.ErrorContains(t, err, "interface utun4 has no IPv4 address")
	})
}

func TestEgress_GatewayString(t *testing.T) {
	tcs := []struct {
		name  string
		route Egress
		want  string
	}{
		{
			name:  "ipv4",
			route: Egress{Family: netutil.FamilyV4, Gateway: net.ParseIP("192.168.1.1")},
			want:  "192.168.1.1",
		},
		{
			name:  "ipv6 global",
			route: Egress{Family: netutil.FamilyV6, Gateway: net.ParseIP("2001:db8::1")},
			want:  "2001:db8::1",
		},
		{
			name: "ipv6 link-local with zone",
			route: Egress{
				Family:  netutil.FamilyV6,
				Gateway: net.ParseIP("fe80::1"),
				Zone:    "en0",
			},
			want: "fe80::1%en0",
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, tc.route.GatewayString())
		})
	}
}

func TestInternetInterface_MatchesLookup(t *testing.T) {
	path, err := route.Lookup(ProbeDst(netutil.FamilyV4))
	if err != nil {
		t.Skipf("no route to the probe destination: %v", err)
	}

	iface, localIP, err := InternetInterface()
	require.NoError(t, err)
	assert.Equal(t, path.Iface.Index, iface.Index)
	assert.NotNil(t, localIP.To4())
}

func TestHasIPv6(t *testing.T) {
	// Whether the host has IPv6 egress depends on where the test runs; the
	// probe must only complete without panicking.
	_ = HasIPv6()
}

// fakeLinks makes the link lookup return the given answers.
func fakeLinks(t *testing.T, infos map[int]ifinfo.Interface, infoErr error) {
	t.Helper()
	orig := linkInfoOf
	t.Cleanup(func() { linkInfoOf = orig })
	linkInfoOf = func(index int) (ifinfo.Interface, error) {
		if infoErr != nil {
			return ifinfo.Interface{}, infoErr
		}
		return infos[index], nil
	}
}

func TestEgressOf(t *testing.T) {
	en0 := ifinfo.Interface{
		Index:  4,
		Name:   "en0",
		Kind:   ifinfo.Physical,
		Detail: "IFT_ETHER",
	}
	utun := ifinfo.Interface{
		Index:  20,
		Name:   "utun4",
		Kind:   ifinfo.Other,
		Detail: "IFT_OTHER p2p",
	}
	ppp := ifinfo.Interface{
		Index:  8,
		Name:   "ppp0",
		Kind:   ifinfo.Other,
		Detail: "ARPHRD_PPP",
	}
	unk := ifinfo.Interface{
		Index:  10,
		Name:   "x0",
		Kind:   ifinfo.Other,
		Detail: "kind=dummy",
	}
	lo := ifinfo.Interface{
		Index:  1,
		Name:   "lo0",
		Kind:   ifinfo.Loopback,
		Detail: "IFT_LOOP",
	}

	pathOn := func(fam netutil.Family, info ifinfo.Interface) *route.Path {
		return &route.Path{
			Family:  fam,
			Dst:     ProbeDst(fam),
			Iface:   net.Interface{Index: info.Index, Name: info.Name},
			Gateway: netip.MustParseAddr("192.168.1.1"),
			Src:     netip.MustParseAddr("192.168.1.11"),
		}
	}

	tcs := []struct {
		name    string
		fam     netutil.Family
		link    ifinfo.Interface
		infoErr error
		wantErr error
	}{
		{name: "physical", fam: netutil.FamilyV4, link: en0},
		{name: "vpn", fam: netutil.FamilyV4, link: utun},
		{name: "ppp", fam: netutil.FamilyV4, link: ppp},
		{name: "unknown link", fam: netutil.FamilyV4, link: unk},
		{
			name:    "unreadable link",
			fam:     netutil.FamilyV4,
			link:    en0,
			infoErr: errors.New("boom"),
		},
		{
			name:    "loopback is no IPv4 route",
			fam:     netutil.FamilyV4,
			link:    lo,
			wantErr: route.ErrNoIPv4,
		},
		{
			name:    "loopback is no IPv6 route",
			fam:     netutil.FamilyV6,
			link:    lo,
			wantErr: route.ErrNoIPv6,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			fakeLinks(t, map[int]ifinfo.Interface{tc.link.Index: tc.link}, tc.infoErr)

			egress, err := egressOf(pathOn(tc.fam, tc.link))
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
				assert.ErrorContains(t, err, "goes through loopback lo0")
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.link.Index, egress.Iface.Index)
			assert.Equal(t, "192.168.1.1", egress.Gateway.String())
			assert.Equal(t, "192.168.1.11", egress.LocalIP.String())
		})
	}
}

func TestDiscover_Route(t *testing.T) {
	en0 := net.Interface{Index: 4, Name: "en0", Flags: net.FlagUp}
	info := ifinfo.Interface{
		Index:  4,
		Name:   "en0",
		Kind:   ifinfo.Physical,
		Detail: "IFT_ETHER",
	}
	fakeLookup(t, &route.Path{
		Family:  netutil.FamilyV4,
		Dst:     ProbeDst(netutil.FamilyV4),
		Iface:   en0,
		Gateway: netip.MustParseAddr("192.168.1.1"),
		Src:     netip.MustParseAddr("192.168.1.11"),
	}, nil, nil)
	fakeLinks(t, map[int]ifinfo.Interface{4: info}, nil)

	egress, err := Discover(netutil.FamilyV4)
	require.NoError(t, err)
	assert.Equal(t, "en0", egress.Iface.Name)
	assert.Equal(t, "192.168.1.1", egress.Gateway.String())
}

func TestDiscover_NoRoute(t *testing.T) {
	fakeLookup(t, nil, noRoute(ProbeDst(netutil.FamilyV6)), nil)
	fakeLinks(t, nil, nil)

	_, err := Discover(netutil.FamilyV6)
	assert.ErrorIs(t, err, route.ErrNoIPv6)
}

func TestDiscover_Errors(t *testing.T) {
	t.Run("lookup errors are returned", func(t *testing.T) {
		fakeLookup(t, nil, errors.New("netlink down"), nil)
		fakeLinks(t, nil, nil)

		_, err := Discover(netutil.FamilyV6)
		assert.ErrorContains(t, err, "netlink down")
	})

	t.Run("loopback route is an error", func(t *testing.T) {
		lo := net.Interface{Index: 1, Name: "lo0", Flags: net.FlagUp | net.FlagLoopback}
		fakeLookup(t, &route.Path{
			Family: netutil.FamilyV6,
			Dst:    ProbeDst(netutil.FamilyV6),
			Iface:  lo,
		}, nil, nil)
		fakeLinks(t, map[int]ifinfo.Interface{
			1: {Index: 1, Name: "lo0", Kind: ifinfo.Loopback},
		}, nil)

		_, err := Discover(netutil.FamilyV6)
		assert.ErrorIs(t, err, route.ErrNoIPv6)
	})
}

func TestDiscover_MatchesLookup(t *testing.T) {
	for _, fam := range []netutil.Family{netutil.FamilyV4, netutil.FamilyV6} {
		t.Run(fam.String(), func(t *testing.T) {
			path, err := route.Lookup(ProbeDst(fam))
			if err != nil {
				t.Skipf("no route to the probe destination: %v", err)
			}

			egress, err := Discover(fam)
			if err != nil {
				// A loopback route is the only reason to fail here.
				require.ErrorIs(t, err, errNoRoute(fam))
				t.Skipf("route is not an egress: %v", err)
			}
			assert.Equal(t, path.Iface.Index, egress.Iface.Index)
			t.Logf("%s egress: iface=%s", fam, egress.Iface.Name)
		})
	}
}

func TestFromPath(t *testing.T) {
	en0 := net.Interface{Index: 4, Name: "en0"}

	t.Run("with gateway and source", func(t *testing.T) {
		p := route.Path{
			Family:  netutil.FamilyV6,
			Iface:   en0,
			Gateway: netip.MustParseAddr("fe80::1"),
			Zone:    "en0",
			Src:     netip.MustParseAddr("2001:db8:1::2"),
		}
		r := fromPath(&p)
		assert.Equal(t, netutil.FamilyV6, r.Family)
		assert.Equal(t, en0, r.Iface)
		assert.Equal(t, net.ParseIP("fe80::1"), r.Gateway)
		assert.Equal(t, net.ParseIP("2001:db8:1::2"), r.LocalIP)
		assert.Equal(t, "fe80::1%en0", r.GatewayString())
	})

	t.Run("interface route", func(t *testing.T) {
		p := route.Path{Family: netutil.FamilyV4, Iface: en0}
		r := fromPath(&p)
		assert.Nil(t, r.Gateway)
		assert.Nil(t, r.LocalIP)
		assert.Empty(t, r.Zone)
	})

	t.Run("ipv4 addresses are 4 bytes", func(t *testing.T) {
		p := route.Path{
			Family:  netutil.FamilyV4,
			Iface:   en0,
			Gateway: netip.MustParseAddr("192.168.1.1"),
			Src:     netip.MustParseAddr("192.168.1.11"),
		}
		r := fromPath(&p)
		assert.Equal(t, net.IP{192, 168, 1, 1}, r.Gateway)
		assert.Equal(t, net.IP{192, 168, 1, 11}, r.LocalIP)
	})
}
