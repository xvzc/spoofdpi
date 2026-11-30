package netutil

import (
	"net"
	"net/netip"
)

// Family is an IP address family.
type Family uint8

const (
	FamilyV4 Family = iota + 1
	FamilyV6
)

func (f Family) String() string {
	switch f {
	case FamilyV4:
		return "ipv4"
	case FamilyV6:
		return "ipv6"
	default:
		return "unknown"
	}
}

// FamilyOf returns the family of addr, which is valid and unmapped.
func FamilyOf(addr netip.Addr) Family {
	if addr.Is4() {
		return FamilyV4
	}
	return FamilyV6
}

// FamilyOfIP returns the family of ip: FamilyV4 for an IPv4 or IPv4-mapped
// address, FamilyV6 for any other 16-byte address, and the zero Family for a
// nil or malformed ip.
func FamilyOfIP(ip net.IP) Family {
	switch {
	case ip.To4() != nil:
		return FamilyV4
	case ip.To16() != nil:
		return FamilyV6
	default:
		return 0
	}
}

// FamilySet is a set of IP address families. The zero value is empty.
type FamilySet uint8

// NewFamilySet returns the set of fams.
func NewFamilySet(fams ...Family) FamilySet {
	var s FamilySet
	for _, f := range fams {
		s |= 1 << f
	}
	return s
}

// Has reports whether f is in s.
func (s FamilySet) Has(f Family) bool {
	return s&(1<<f) != 0
}
