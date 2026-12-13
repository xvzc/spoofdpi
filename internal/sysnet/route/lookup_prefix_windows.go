package route

import (
	"fmt"
	"net/netip"

	"golang.org/x/sys/windows"
)

func routePrefixTo(dst netip.Addr) (netip.Prefix, error) {
	row, _, err := bestRoute(dst)
	if err != nil {
		return netip.Prefix{}, err
	}
	return prefixFromRow(&row, dst)
}

// prefixFromRow reads the prefix of the route that matched dst from row,
// the route GetBestRoute2 returned. MIB_IPFORWARD_ROW2 has no reject or
// blackhole flag, so every route counts as one that forwards dst.
func prefixFromRow(
	row *windows.MibIpForwardRow2,
	dst netip.Addr,
) (netip.Prefix, error) {
	bits := int(row.DestinationPrefix.PrefixLength)
	if bits > dst.BitLen() {
		return netip.Prefix{}, fmt.Errorf(
			"route lookup %s: prefix length %d is out of range", dst, bits,
		)
	}
	return netip.PrefixFrom(dst, bits).Masked(), nil
}
