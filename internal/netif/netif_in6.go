//go:build darwin || (freebsd && (amd64 || arm64 || riscv64))

// The IPv6 address ioctls take a struct in6_aliasreq that holds time_t
// values, so its layout here is the one of 64-bit platforms, where time_t
// and its alignment are 64 bits. Other FreeBSD architectures get the stubs
// of netif_in6_unsupported.go.

package netif

import (
	"fmt"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/unix"
)

// in6IfreqAddr is struct in6_ifreq of <netinet6/in6_var.h> with an IPv6
// address in ifr_addr. The layout is the same on darwin and FreeBSD: the
// union ifr_ifru is as large as its largest member, struct icmp6_ifstat of
// 34 64-bit counters, 272 bytes.
type in6IfreqAddr struct {
	Name [unix.IFNAMSIZ]byte
	Addr unix.RawSockaddrInet6
	_    [272 - unix.SizeofSockaddrInet6]byte
}

// in6Addrlifetime is struct in6_addrlifetime of <netinet6/in6_var.h> with
// a 64-bit time_t.
type in6Addrlifetime struct {
	Expire    int64
	Preferred int64
	Vltime    uint32
	Pltime    uint32
}

const (
	// siocDIFADDRIn6 is SIOCDIFADDR_IN6 of <netinet6/in6_var.h>,
	// _IOW('i', 25, struct in6_ifreq), the same on darwin and FreeBSD.
	siocDIFADDRIn6 = 0x81206919
	// in6IffNodad is IN6_IFF_NODAD of <netinet6/in6_var.h>.
	in6IffNodad = 0x20
	// nd6InfiniteLifetime is ND6_INFINITE_LIFETIME of <netinet6/nd6.h>.
	nd6InfiniteLifetime = 0xffffffff
)

// AddAddr6 adds the IPv6 address of local, with the prefix length of
// local, to the interface name, as `ifconfig name inet6 local alias`
// does, with infinite valid and preferred lifetimes.
//
// It sets no destination address: both kernels accept an address without
// one on a point-to-point interface, such as a utun.
//
// It asks the kernel to skip duplicate address detection
// (IN6_IFF_NODAD), so that the address is usable at once instead of
// tentative. darwin honors the flag. FreeBSD ignores it and skips
// detection only on an interface with ND6_IFF_NO_DAD, which the tun that
// tun.CreateTUN of wireguard-go creates has; elsewhere the address stays
// tentative until detection ends.
func AddAddr6(name string, local netip.Prefix) error {
	if !local.IsValid() || !isIPv6(local.Addr()) {
		return fmt.Errorf("add address to %s: %s is not an IPv6 prefix", name, local)
	}
	ifName, err := interfaceName(name)
	if err != nil {
		return err
	}

	req := in6Aliasreq{
		Name:       ifName,
		Addr:       sockaddrInet6(local.Addr()),
		Prefixmask: sockaddrInet6(netmask6(local.Bits())),
		Flags:      in6IffNodad,
		Lifetime: in6Addrlifetime{
			Vltime: nd6InfiniteLifetime,
			Pltime: nd6InfiniteLifetime,
		},
	}
	if err := ioctl(unix.AF_INET6, siocAIFADDRIn6, unsafe.Pointer(&req)); err != nil {
		return fmt.Errorf("add address %s to %s: %w", local, name, err)
	}
	return nil
}

// DelAddr6 deletes the IPv6 address addr from the interface name, as
// `ifconfig name inet6 addr delete` does. It fails with EADDRNOTAVAIL
// when the interface does not have addr.
func DelAddr6(name string, addr netip.Addr) error {
	if !isIPv6(addr) {
		return fmt.Errorf("delete address from %s: %s is not an IPv6 address", name, addr)
	}
	ifName, err := interfaceName(name)
	if err != nil {
		return err
	}

	req := in6IfreqAddr{Name: ifName, Addr: sockaddrInet6(addr)}
	if err := ioctl(unix.AF_INET6, siocDIFADDRIn6, unsafe.Pointer(&req)); err != nil {
		return fmt.Errorf("delete address %s from %s: %w", addr, name, err)
	}
	return nil
}

// isIPv6 reports whether addr is an IPv6 address that a sockaddr_in6
// carries whole: not an IPv4-mapped one, without a zone, which
// sockaddrInet6 would drop, and not link-local or multicast, whose scope
// sockaddrInet6 does not set.
func isIPv6(addr netip.Addr) bool {
	return addr.Is6() && !addr.Is4In6() && addr.Zone() == "" &&
		!addr.IsLinkLocalUnicast() && !addr.IsMulticast()
}

func sockaddrInet6(addr netip.Addr) unix.RawSockaddrInet6 {
	return unix.RawSockaddrInet6{
		Len:    unix.SizeofSockaddrInet6,
		Family: unix.AF_INET6,
		Addr:   addr.As16(),
	}
}

// netmask6 returns the IPv6 netmask of a prefix of bits bits.
func netmask6(bits int) netip.Addr {
	var mask [16]byte
	for i := range bits / 8 {
		mask[i] = 0xff
	}
	if bits%8 != 0 {
		mask[bits/8] = ^byte(0) << (8 - bits%8)
	}
	return netip.AddrFrom16(mask)
}
