package route

import (
	"errors"
	"fmt"
	"net"
	"net/netip"

	"github.com/xvzc/spoofdpi/internal/ipv6"
	"github.com/xvzc/spoofdpi/internal/netutil"
)

// Probe destinations stand for "the internet" in route lookups. Lookup
// sends no packet to them. The IPv4 one is a documentation address (RFC
// 5737). The IPv6 one is a global address, Google Public DNS, because
// the documentation range 2001:db8::/32 may be blackholed.
var (
	probeDstV4 = netip.MustParseAddr("192.0.2.1")
	probeDstV6 = netip.MustParseAddr("2001:4860:4860::8888")
)

// probeDst returns the probe destination of fam, which stands for "the
// internet" in route lookups.
func probeDst(fam netutil.Family) netip.Addr {
	if fam == netutil.FamilyV6 {
		return probeDstV6
	}
	return probeDstV4
}

// Path is the kernel's route to one destination.
type Path struct {
	Family netutil.Family
	Dst    netip.Addr
	// Iface is the output interface.
	Iface net.Interface
	// Gateway is the next hop, or the zero Addr for an interface route,
	// which reaches Dst through Iface without a gateway.
	Gateway netip.Addr
	// Zone is Iface's name when Gateway is an IPv6 link-local address,
	// and empty otherwise.
	Zone string
	// Src is the route's interface address on darwin and FreeBSD, or else
	// the source of a connected UDP socket, the kernel's preferred source
	// address on Linux, and the source address GetBestRoute2 picks on
	// Windows. It may be the zero Addr.
	Src netip.Addr
	// Table is the Linux routing table that holds the route, and 0 on
	// other OSes.
	Table int
}

// Egress returns the path as an Egress. Its Gateway is nil for an interface
// route, and its LocalIP is nil when Src is unknown.
func (p *Path) Egress() *Egress {
	r := &Egress{Family: p.Family, Iface: p.Iface, Zone: p.Zone}
	if p.Gateway.IsValid() {
		r.Gateway = net.IP(p.Gateway.AsSlice())
	}
	if p.Src.IsValid() {
		r.LocalIP = net.IP(p.Src.AsSlice())
	}
	return r
}

// kernelRoute is the kernel's answer to a route lookup, before the output
// interface is resolved.
type kernelRoute struct {
	ifIndex int
	// gateway is the zero Addr when the route has no gateway.
	gateway netip.Addr
	// src is the zero Addr when the kernel did not report it.
	src   netip.Addr
	table int
}

// osRouteTo asks the kernel for its route to dst, which is valid, unzoned
// and not an IPv4-mapped IPv6 address. It returns ErrNoIPv4 or
// ErrNoIPv6, wrapped, when there is none. It backs Lookup. Tests replace
// it.
var osRouteTo = routeTo

// interfaceByIndex resolves the output interface of a route. Tests
// replace it.
var interfaceByIndex = net.InterfaceByIndex

// Lookup returns the kernel's route to dst, as the kernel would choose it
// for a socket connected to dst. It sends no packet and needs no
// privileges. An IPv4-mapped IPv6 address is looked up as IPv4. IPv6
// link-local and multicast destinations are refused: their route depends
// on a zone or an interface that Lookup cannot express.
//
// Loopback lookups differ by OS, so callers should not rely on them:
// darwin and FreeBSD return the loopback interface, Linux reports a local
// route, which Lookup returns as an error, and on Windows the result is
// whatever route GetBestRoute2 picks.
func Lookup(dst netip.Addr) (*Path, error) {
	if !dst.IsValid() {
		return nil, errors.New("route lookup: invalid destination")
	}
	if dst.Zone() != "" {
		return nil, fmt.Errorf("route lookup %s: zoned destinations are not supported", dst)
	}
	dst = dst.Unmap()
	if dst.IsMulticast() {
		return nil, fmt.Errorf(
			"route lookup %s: multicast destinations are not supported",
			dst,
		)
	}
	if ipv6.NeedsZone(dst) {
		return nil, fmt.Errorf(
			"route lookup %s: link-local destinations need a zone, which is not supported",
			dst,
		)
	}

	kr, err := osRouteTo(dst)
	if err != nil {
		return nil, err
	}
	iface, err := interfaceByIndex(kr.ifIndex)
	if err != nil {
		return nil, fmt.Errorf(
			"route lookup %s: output interface %d: %w", dst, kr.ifIndex, err,
		)
	}
	return newPath(dst, *iface, kr)
}

// newPath builds the Path to dst through iface from the kernel's answer.
func newPath(dst netip.Addr, iface net.Interface, kr kernelRoute) (*Path, error) {
	p := &Path{
		Family: netutil.FamilyOf(dst),
		Dst:    dst,
		Iface:  iface,
		Table:  kr.table,
	}
	if gw := kr.gateway.Unmap(); gw.IsValid() && !gw.IsUnspecified() {
		if gw.Is4() != dst.Is4() {
			return nil, fmt.Errorf(
				"route lookup %s: gateway %s is of the other address family",
				dst,
				gw,
			)
		}
		p.Gateway = gw.WithZone("")
		if ipv6.NeedsZone(p.Gateway) {
			p.Zone = iface.Name
		}
	}
	if src := kr.src.Unmap(); src.IsValid() && src.Is4() == dst.Is4() {
		p.Src = src.WithZone("")
	}
	return p, nil
}

// PrefixTo returns the prefix of the route the kernel matches for dst. It
// returns ErrNoIPv4 or ErrNoIPv6, wrapped, when there is none or the route
// rejects or drops dst; a *RejectError carries that route's prefix when the
// kernel reports it. Unlike Lookup, it does not check dst, which must be
// valid, unzoned, not an IPv4-mapped IPv6 address and not multicast.
func PrefixTo(dst netip.Addr) (netip.Prefix, error) {
	return routePrefixTo(dst)
}

// errNoRoute returns the error for a destination the kernel has no route
// to.
func errNoRoute(dst netip.Addr) error {
	return fmt.Errorf("route lookup %s: %w", dst, noRouteError(netutil.FamilyOf(dst)))
}

// noRouteError returns the sentinel for a missing route of fam.
func noRouteError(fam netutil.Family) error {
	if fam == netutil.FamilyV6 {
		return ErrNoIPv6
	}
	return ErrNoIPv4
}

// RejectError is the no-route error of PrefixTo when dst matched a reject
// or blackhole route whose prefix the kernel reported. It unwraps to Err,
// which wraps ErrNoIPv4 or ErrNoIPv6.
type RejectError struct {
	// Prefix is the prefix of the reject or blackhole route.
	Prefix netip.Prefix
	Err    error
}

func (e *RejectError) Error() string {
	return fmt.Sprintf("%v (reject route %s)", e.Err, e.Prefix)
}

func (e *RejectError) Unwrap() error { return e.Err }
