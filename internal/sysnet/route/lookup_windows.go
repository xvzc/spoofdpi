package route

import (
	"errors"
	"fmt"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
)

// GetBestRoute2 writes its answer into windows.MibIpForwardRow2 and
// windows.RawSockaddrInet, so their Go layouts must match the C structs of
// netioapi.h and ws2ipdef.h. The sizes and offsets below follow from the
// member types that Microsoft documents for each struct, laid out with
// MSVC's natural alignment:
//
//   - SOCKADDR_INET: a union of SOCKADDR_IN (16 bytes) and SOCKADDR_IN6
//     (ADDRESS_FAMILY, USHORT port, ULONG flow info, IN6_ADDR, ULONG scope:
//     28 bytes), 4-byte aligned: 28 bytes.
//   - IP_ADDRESS_PREFIX: SOCKADDR_INET Prefix at 0 and UINT8 PrefixLength
//     at 28, padded to 4: 32 bytes.
//   - MIB_IPFORWARD_ROW2: NET_LUID InterfaceLuid (8) at 0, NET_IFINDEX
//     InterfaceIndex at 8, IP_ADDRESS_PREFIX DestinationPrefix at 12,
//     SOCKADDR_INET NextHop at 44, UCHAR SitePrefixLength at 72, ULONG
//     ValidLifetime at 76, PreferredLifetime at 80, Metric at 84,
//     NL_ROUTE_PROTOCOL Protocol at 88, four BOOLEANs at 92 to 95, ULONG Age
//     at 96 and NL_ROUTE_ORIGIN Origin at 100, padded to 8: 104 bytes.
//
// None of the members is pointer-sized, so the layout is the same on every
// Windows architecture.
const (
	sizeofSockaddrInet     = 28
	sizeofIPAddressPrefix  = 32
	sizeofMibIPForwardRow2 = 104
)

// Each assertion fails to compile when the Go layout differs: a negative
// difference overflows uintptr, and a positive one makes an array type that
// is not [0]struct{}.
var (
	_ [0]struct{} = [unsafe.Sizeof(windows.RawSockaddrInet{}) - sizeofSockaddrInet]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(windows.IpAddressPrefix{}) - sizeofIPAddressPrefix]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(windows.MibIpForwardRow2{}) - sizeofMibIPForwardRow2]struct{}{}

	_ [0]struct{} = [unsafe.Offsetof(windows.IpAddressPrefix{}.PrefixLength) - 28]struct{}{}

	_ [0]struct{} = [unsafe.Offsetof(windows.MibIpForwardRow2{}.InterfaceIndex) - 8]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(windows.MibIpForwardRow2{}.DestinationPrefix) - 12]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(windows.MibIpForwardRow2{}.NextHop) - 44]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(windows.MibIpForwardRow2{}.SitePrefixLength) - 72]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(windows.MibIpForwardRow2{}.Protocol) - 88]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(windows.MibIpForwardRow2{}.Loopback) - 92]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(windows.MibIpForwardRow2{}.Origin) - 100]struct{}{}
)

// procGetBestRoute2 is iphlpapi's GetBestRoute2, which x/sys/windows does
// not wrap.
var procGetBestRoute2 = windows.NewLazySystemDLL("iphlpapi.dll").
	NewProc("GetBestRoute2")

func routeTo(dst netip.Addr) (kernelRoute, error) {
	row, src, err := bestRoute(dst)
	if err != nil {
		return kernelRoute{}, err
	}
	return kernelRouteFromRow(&row, &src, dst)
}

// bestRoute asks GetBestRoute2 for the route to dst over any interface,
// and returns the route and the source address it picks. A lookup that
// finds no route, or no IP stack of dst's family, is the error of
// errNoRoute.
func bestRoute(
	dst netip.Addr,
) (windows.MibIpForwardRow2, windows.RawSockaddrInet, error) {
	dstAddr := rawSockaddrInetOf(dst)
	var row windows.MibIpForwardRow2
	var src windows.RawSockaddrInet
	// A nil InterfaceLuid and an InterfaceIndex of 0 leave the interface
	// to the route, and a nil SourceAddress leaves the source to it too.
	// AddressSortOptions is unused.
	r, _, _ := procGetBestRoute2.Call(
		0,
		0,
		0,
		uintptr(unsafe.Pointer(&dstAddr)),
		0,
		uintptr(unsafe.Pointer(&row)),
		uintptr(unsafe.Pointer(&src)),
	)
	if r == 0 {
		return row, src, nil
	}
	err := windows.Errno(r)
	if isNoRouteErrno(err) {
		return row, src, errNoRoute(dst)
	}
	return row, src, fmt.Errorf("route lookup %s: GetBestRoute2: %w", dst, err)
}

// isNoRouteErrno reports whether GetBestRoute2 failed with err because it
// has no route: it found none, or the OS has no IP stack of the family
// (ERROR_NOT_SUPPORTED).
func isNoRouteErrno(err windows.Errno) bool {
	switch err {
	case windows.ERROR_NETWORK_UNREACHABLE, windows.ERROR_NOT_FOUND,
		windows.ERROR_NOT_SUPPORTED:
		return true
	default:
		return false
	}
}

// kernelRouteFromRow reads the route to dst from row and src, the route
// and source address that GetBestRoute2 returned. NextHop is unspecified
// for an on-link route, which newPath reads as no gateway.
func kernelRouteFromRow(
	row *windows.MibIpForwardRow2,
	src *windows.RawSockaddrInet,
	dst netip.Addr,
) (kernelRoute, error) {
	if row.InterfaceIndex == 0 {
		return kernelRoute{}, fmt.Errorf("route lookup %s: no output interface", dst)
	}
	// InterfaceIndex is the NET_IFINDEX that net.InterfaceByIndex matches
	// as IP_ADAPTER_ADDRESSES.IfIndex, or Ipv6IfIndex when IfIndex is 0.
	return kernelRoute{
		ifIndex: int(row.InterfaceIndex),
		gateway: addrOfSockaddrInet(&row.NextHop),
		src:     addrOfSockaddrInet(src),
	}, nil
}

// rawSockaddrInetOf returns addr as a SOCKADDR_INET with port 0.
func rawSockaddrInetOf(addr netip.Addr) windows.RawSockaddrInet {
	var sa windows.RawSockaddrInet
	if addr.Is4() {
		sa4 := (*windows.RawSockaddrInet4)(unsafe.Pointer(&sa))
		sa4.Family = windows.AF_INET
		sa4.Addr = addr.As4()
		return sa
	}
	sa6 := (*windows.RawSockaddrInet6)(unsafe.Pointer(&sa))
	sa6.Family = windows.AF_INET6
	sa6.Addr = addr.As16()
	return sa
}

// addrOfSockaddrInet returns the address in sa, without a zone, or the
// zero Addr when sa is of neither IP family.
func addrOfSockaddrInet(sa *windows.RawSockaddrInet) netip.Addr {
	switch sa.Family {
	case windows.AF_INET:
		return netip.AddrFrom4((*windows.RawSockaddrInet4)(unsafe.Pointer(sa)).Addr)
	case windows.AF_INET6:
		return netip.AddrFrom16((*windows.RawSockaddrInet6)(unsafe.Pointer(sa)).Addr)
	default:
		return netip.Addr{}
	}
}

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

func lookupDefaultV4() (*Path, error) {
	return nil, errors.ErrUnsupported
}
