package tables

import (
	"errors"
	"fmt"
	"net/netip"
	"os"

	xroute "golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// callerRouteFlags are the flags of TableRoute.Flags that a write keeps.
// The others are the kernel's, such as RTF_LLDATA.
const callerRouteFlags = unix.RTF_PROTO1 | unix.RTF_PROTO2 | unix.RTF_PROTO3 |
	unix.RTF_BLACKHOLE | unix.RTF_REJECT

// checkFIB refuses a negative fib, which no socket option or sysctl takes.
// The kernel refuses one that is too large.
func checkFIB(fib int) error {
	if fib < 0 {
		return fmt.Errorf("fib %d: negative", fib)
	}
	return nil
}

// deleteMatchesGateway is true: FreeBSD deletes only the route through
// the gateway of a delete request that has one.
const deleteMatchesGateway = true

// linkGateway returns the sockaddr_dl of the interface with index. FreeBSD
// reads only the index of a link gateway.
func linkGateway(index int) (*xroute.LinkAddr, error) {
	return &xroute.LinkAddr{Index: index}, nil
}

// linkLocalGatewayAddrs returns the addresses of the IPv6 link-local
// gateway gw on the interface with index scope, as FreeBSD takes them: the
// gateway with the scope in sin6_scope_id and not embedded in the address,
// and RTAX_IFP, the sockaddr_dl of that interface, without which the
// kernel refuses the gateway with ENETUNREACH. Without a scope the kernel
// accepts the route, but it does not work, so it is refused here. So is a
// gateway with bytes 2 and 3 set, the KAME form that embeds a scope in the
// address, which the scope would contradict.
func linkLocalGatewayAddrs(
	gw netip.Addr,
	scope int,
) (gateway, ifp xroute.Addr, _ error) {
	if scope <= 0 {
		return nil, nil, fmt.Errorf("link-local gateway %s: no gateway scope", gw)
	}
	if ip := gw.As16(); ip[2] != 0 || ip[3] != 0 {
		return nil, nil, fmt.Errorf(
			"link-local gateway %s: bytes 2 and 3 set, an embedded scope; "+
				"pass the address without it and the scope in GatewayScope",
			gw,
		)
	}
	return &xroute.Inet6Addr{IP: gw.As16(), ZoneID: scope},
		&xroute.LinkAddr{Index: scope}, nil
}

// marshalRouteMessage returns the wire form of m.
func marshalRouteMessage(m *xroute.RouteMessage) ([]byte, error) {
	return m.Marshal()
}

// setRouteSocketFIB makes the routing socket fd write to the routing table
// of fib. A new socket uses the FIB of the process.
func setRouteSocketFIB(fd, fib int) error {
	err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_SETFIB, fib)
	if err != nil {
		return os.NewSyscallError("setsockopt SO_SETFIB", err)
	}
	return nil
}

// routeDumpTries bounds the reads of a routing table dump that grows
// between sizing it and reading it.
const routeDumpTries = 3

// fetchRouteDump returns the routing table dump of address family af in
// fib. The FIB is the extra element of the NET_RT_DUMP name, after its
// argument; x/net/route's FetchRIB cannot pass it. FreeBSD names the
// PF_ROUTE node (CTL_NET.PF_ROUTE) "net.routetable"; "net.route" there is an
// unrelated node of routing tunables, unlike on darwin.
func fetchRouteDump(af, fib int) ([]byte, error) {
	for try := 1; ; try++ {
		b, err := unix.SysctlRaw("net.routetable", 0, af, unix.NET_RT_DUMP, 0, fib)
		if errors.Is(err, unix.ENOMEM) && try < routeDumpTries {
			continue
		}
		if err != nil {
			return nil, os.NewSyscallError("sysctl", err)
		}
		return b, nil
	}
}
