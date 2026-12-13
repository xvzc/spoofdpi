//go:build network && windows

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
