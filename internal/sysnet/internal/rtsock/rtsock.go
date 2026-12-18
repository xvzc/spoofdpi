//go:build darwin || freebsd

package rtsock

import (
	"net/netip"
	"sync/atomic"

	"github.com/xvzc/spoofdpi/internal/netutil"
	xroute "golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// rtmSeq numbers the routing messages this process sends, RTM_GET
// requests and table writes, so that the reply to an RTM_GET can be told
// apart from the other messages on the routing socket.
var rtmSeq atomic.Uint32

// Socket opens a routing socket of addressFamily, closed on exec.
func Socket(addressFamily int) (int, error) {
	return socket(addressFamily)
}

// NextSequence returns the sequence number of the next routing message
// this process sends.
func NextSequence() int {
	return int(rtmSeq.Add(1))
}

// AddressFamily returns the address family constant of fam.
func AddressFamily(fam netutil.Family) int {
	if fam == netutil.FamilyV6 {
		return unix.AF_INET6
	}
	return unix.AF_INET
}

// Address returns addr as a routing socket address.
func Address(addr netip.Addr) xroute.Addr {
	if addr.Is4() {
		return &xroute.Inet4Addr{IP: addr.As4()}
	}
	return &xroute.Inet6Addr{IP: addr.As16()}
}

// AddressAt returns the address at index i of addrs, or nil if there is
// none.
func AddressAt(addrs []xroute.Addr, i int) xroute.Addr {
	if i < len(addrs) {
		return addrs[i]
	}
	return nil
}

// IP returns a as an IP address without zone, or the zero Addr if it
// is not one. x/net/route has already moved the scope that the kernel
// embeds in a link-local address out of it.
func IP(a xroute.Addr) netip.Addr {
	switch a := a.(type) {
	case *xroute.Inet4Addr:
		return netip.AddrFrom4(a.IP)
	case *xroute.Inet6Addr:
		return netip.AddrFrom16(a.IP)
	default:
		return netip.Addr{}
	}
}
