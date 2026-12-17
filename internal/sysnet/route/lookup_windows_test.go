package route

import (
	"net/netip"
	"slices"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"golang.org/x/sys/windows"
)

// sockaddrInetOf returns addr as a SOCKADDR_INET for tests, or one of
// family AF_UNSPEC for the zero Addr.
func sockaddrInetOf(addr netip.Addr) windows.RawSockaddrInet {
	if !addr.IsValid() {
		return windows.RawSockaddrInet{}
	}
	return rawSockaddrInetOf(addr)
}

func TestRawSockaddrInetOf(t *testing.T) {
	t.Run("ipv4", func(t *testing.T) {
		sa := rawSockaddrInetOf(netip.MustParseAddr("192.0.2.1"))
		sa4 := (*windows.RawSockaddrInet4)(unsafe.Pointer(&sa))
		assert.Equal(t, uint16(windows.AF_INET), sa4.Family)
		assert.Equal(t, uint16(0), sa4.Port)
		assert.Equal(t, [4]byte{192, 0, 2, 1}, sa4.Addr)
		assert.Equal(t, [8]uint8{}, sa4.Zero)
	})

	t.Run("ipv6", func(t *testing.T) {
		addr := netip.MustParseAddr("2001:4860:4860::8888")
		sa := rawSockaddrInetOf(addr)
		sa6 := (*windows.RawSockaddrInet6)(unsafe.Pointer(&sa))
		assert.Equal(t, uint16(windows.AF_INET6), sa6.Family)
		assert.Equal(t, uint16(0), sa6.Port)
		assert.Equal(t, addr.As16(), sa6.Addr)
		assert.Equal(t, uint32(0), sa6.Scope_id)
	})
}

func TestAddrOfSockaddrInet(t *testing.T) {
	tcs := []struct {
		name string
		addr netip.Addr
	}{
		{name: "ipv4", addr: netip.MustParseAddr("10.0.2.2")},
		{name: "ipv4 unspecified", addr: netip.IPv4Unspecified()},
		{name: "ipv6 global", addr: netip.MustParseAddr("2001:db8::1")},
		{name: "ipv6 link-local", addr: netip.MustParseAddr("fe80::1")},
		{name: "af_unspec", addr: netip.Addr{}},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			sa := sockaddrInetOf(tc.addr)
			assert.Equal(t, tc.addr, addrOfSockaddrInet(&sa))
		})
	}

	t.Run("ipv6 scope id is dropped", func(t *testing.T) {
		sa := rawSockaddrInetOf(netip.MustParseAddr("fe80::1"))
		(*windows.RawSockaddrInet6)(unsafe.Pointer(&sa)).Scope_id = 12
		assert.Equal(t, netip.MustParseAddr("fe80::1"), addrOfSockaddrInet(&sa))
	})
}

func TestIsNoRouteErrno(t *testing.T) {
	tcs := []struct {
		name string
		err  windows.Errno
		want bool
	}{
		{name: "network unreachable", err: windows.ERROR_NETWORK_UNREACHABLE, want: true},
		{name: "not found", err: windows.ERROR_NOT_FOUND, want: true},
		{name: "no stack of the family", err: windows.ERROR_NOT_SUPPORTED, want: true},
		{name: "invalid parameter", err: windows.ERROR_INVALID_PARAMETER, want: false},
		{name: "interface not found", err: windows.ERROR_FILE_NOT_FOUND, want: false},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, isNoRouteErrno(tc.err))
		})
	}
}

func TestKernelRouteFromRow(t *testing.T) {
	tcs := []struct {
		name    string
		dst     string
		ifIndex uint32
		nextHop netip.Addr
		src     netip.Addr
		want    kernelRoute
	}{
		{
			name:    "ipv4 via gateway",
			dst:     "192.0.2.1",
			ifIndex: 12,
			nextHop: netip.MustParseAddr("192.168.1.1"),
			src:     netip.MustParseAddr("192.168.1.10"),
			want: kernelRoute{
				ifIndex: 12,
				gateway: netip.MustParseAddr("192.168.1.1"),
				src:     netip.MustParseAddr("192.168.1.10"),
			},
		},
		{
			name:    "ipv4 on-link route",
			dst:     "192.168.1.20",
			ifIndex: 12,
			nextHop: netip.IPv4Unspecified(),
			src:     netip.MustParseAddr("192.168.1.10"),
			want: kernelRoute{
				ifIndex: 12,
				gateway: netip.IPv4Unspecified(),
				src:     netip.MustParseAddr("192.168.1.10"),
			},
		},
		{
			name:    "ipv6 via link-local gateway",
			dst:     "2001:4860:4860::8888",
			ifIndex: 7,
			nextHop: netip.MustParseAddr("fe80::1"),
			src:     netip.MustParseAddr("2001:db8::10"),
			want: kernelRoute{
				ifIndex: 7,
				gateway: netip.MustParseAddr("fe80::1"),
				src:     netip.MustParseAddr("2001:db8::10"),
			},
		},
		{
			name:    "no source address",
			dst:     "192.0.2.1",
			ifIndex: 3,
			nextHop: netip.MustParseAddr("10.0.0.1"),
			want: kernelRoute{
				ifIndex: 3,
				gateway: netip.MustParseAddr("10.0.0.1"),
			},
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			row := windows.MibIpForwardRow2{
				InterfaceIndex: tc.ifIndex,
				NextHop:        sockaddrInetOf(tc.nextHop),
			}
			src := sockaddrInetOf(tc.src)
			got, err := kernelRouteFromRow(&row, &src, netip.MustParseAddr(tc.dst))
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}

	t.Run("no output interface", func(t *testing.T) {
		row := windows.MibIpForwardRow2{
			NextHop: sockaddrInetOf(netip.MustParseAddr("10.0.0.1")),
		}
		var src windows.RawSockaddrInet
		_, err := kernelRouteFromRow(&row, &src, netip.MustParseAddr("192.0.2.1"))
		assert.ErrorContains(t, err, "no output interface")
	})
}

// forwardRows returns the IP route entries of fam from GetIpForwardTable2.
func forwardRows(t *testing.T, fam netutil.Family) []windows.MibIpForwardRow2 {
	t.Helper()
	af := uint16(windows.AF_INET)
	if fam == netutil.FamilyV6 {
		af = windows.AF_INET6
	}
	var table *windows.MibIpForwardTable2
	require.NoError(t, windows.GetIpForwardTable2(af, &table))
	defer windows.FreeMibTable(unsafe.Pointer(table))
	return slices.Clone(table.Rows())
}

// rowPrefix returns the destination prefix of row for a route of fam. The
// address of a default route may be of family AF_UNSPEC.
func rowPrefix(row *windows.MibIpForwardRow2, fam netutil.Family) netip.Prefix {
	addr := addrOfSockaddrInet(&row.DestinationPrefix.Prefix)
	if !addr.IsValid() {
		addr = netip.IPv4Unspecified()
		if fam == netutil.FamilyV6 {
			addr = netip.IPv6Unspecified()
		}
	}
	return netip.PrefixFrom(addr, int(row.DestinationPrefix.PrefixLength))
}

func TestLookup_MatchesDefaultRoute(t *testing.T) {
	for _, fam := range []netutil.Family{netutil.FamilyV4, netutil.FamilyV6} {
		t.Run(fam.String(), func(t *testing.T) {
			dst := probeDst(fam)
			got, err := Lookup(dst)
			if err != nil {
				require.ErrorIs(t, err, noRouteError(fam))
				t.Skipf("no route to %s: %v", dst, err)
			}
			prefix, err := routePrefixTo(dst)
			require.NoError(t, err)
			if prefix.Bits() != 0 {
				t.Skipf("the route to %s is %s, not a default route", dst, prefix)
			}
			t.Logf(
				"Lookup: iface=%s (%d) gateway=%s src=%s",
				got.Iface.Name, got.Iface.Index, got.Gateway, got.Src,
			)

			var defaults []string
			for _, row := range forwardRows(t, fam) {
				if row.DestinationPrefix.PrefixLength != 0 {
					continue
				}
				gw := addrOfSockaddrInet(&row.NextHop)
				defaults = append(defaults, gw.String())
				if int(row.InterfaceIndex) != got.Iface.Index {
					continue
				}
				if gw.IsUnspecified() {
					gw = netip.Addr{}
				}
				if gw == got.Gateway {
					return
				}
			}
			assert.Failf(t, "no default route matches Lookup",
				"default route gateways: %v", defaults)
		})
	}
}

func TestPrefixFromRow(t *testing.T) {
	tcs := []struct {
		name   string
		dst    string
		prefix string
		want   string
	}{
		{
			name:   "ipv4 default route",
			dst:    "192.0.2.1",
			prefix: "0.0.0.0/0",
			want:   "0.0.0.0/0",
		},
		{
			name:   "ipv4 lan route",
			dst:    "192.168.1.20",
			prefix: "192.168.1.0/24",
			want:   "192.168.1.0/24",
		},
		{
			name:   "ipv4 host route",
			dst:    "10.0.0.5",
			prefix: "10.0.0.5/32",
			want:   "10.0.0.5/32",
		},
		{
			name:   "ipv6 default route",
			dst:    "2001:4860:4860::8888",
			prefix: "::/0",
			want:   "::/0",
		},
		{
			name:   "ipv6 global prefix",
			dst:    "2001:db8:1::5",
			prefix: "2001:db8::/32",
			want:   "2001:db8::/32",
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			p := netip.MustParsePrefix(tc.prefix)
			row := windows.MibIpForwardRow2{
				DestinationPrefix: windows.IpAddressPrefix{
					Prefix:       rawSockaddrInetOf(p.Addr()),
					PrefixLength: uint8(p.Bits()),
				},
			}
			got, err := prefixFromRow(&row, netip.MustParseAddr(tc.dst))
			require.NoError(t, err)
			assert.Equal(t, netip.MustParsePrefix(tc.want), got)
		})
	}

	t.Run("prefix length out of range", func(t *testing.T) {
		row := windows.MibIpForwardRow2{
			DestinationPrefix: windows.IpAddressPrefix{PrefixLength: 255},
		}
		_, err := prefixFromRow(&row, netip.MustParseAddr("192.0.2.1"))
		assert.ErrorContains(t, err, "out of range")
	})
}

func TestRoutePrefixTo_MatchesForwardTable(t *testing.T) {
	dsts := []netip.Addr{probeDstV4}
	for _, r := range tunCandidateRanges {
		local := r.Addr().Next()
		dsts = append(dsts, local, local.Next())
	}
	rows := forwardRows(t, netutil.FamilyV4)

	for _, dst := range dsts {
		t.Run(dst.String(), func(t *testing.T) {
			got, err := routePrefixTo(dst)
			if err != nil {
				require.ErrorIs(t, err, ErrNoIPv4)
				t.Skipf("no route to %s: %v", dst, err)
			}
			t.Logf("routePrefixTo: %s", got)
			for i := range rows {
				if rowPrefix(&rows[i], netutil.FamilyV4).Masked() == got {
					return
				}
			}
			assert.Failf(t, "no route of the table has the prefix", "prefix %s", got)
		})
	}
}
