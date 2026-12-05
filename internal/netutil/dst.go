package netutil

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
)

// Destination identifies *where* to dial — domain name, candidate
// IPs, and port. An IPv6 link-local address in Addrs carries the zone,
// such as an interface name, that it is dialed with. Per-dial concerns
// (timeout, bind hook, etc.) are passed to DialFastest separately so a
// Destination value can be reused across rule lookups without carrying
// stale settings.
type Destination struct {
	Host  string
	Addrs []netip.Addr
	Port  int
}

func (d *Destination) String() string {
	return net.JoinHostPort(d.Host, strconv.Itoa(d.Port))
}

// IsValid reports whether d may be dialed by a proxy listening on
// listenAddr. It refuses an unspecified address (0.0.0.0, ::) on any port,
// as Go dials it as the local host, and a loopback or local interface
// address on the listen port, which is the proxy itself.
func (d *Destination) IsValid(listenAddr *net.TCPAddr) (bool, error) {
	for _, ip := range d.Addrs {
		ip = ip.Unmap()
		if ip.IsUnspecified() {
			return false, fmt.Errorf("unspecified addr detected %v", ip.String())
		}
	}

	if d.Port != listenAddr.Port {
		return true, nil
	}

	ifAddrs, err := net.InterfaceAddrs()
	if err != nil {
		return false, err
	}

	for _, ip := range d.Addrs {
		ip = ip.Unmap()
		if ip.IsLoopback() {
			return false, fmt.Errorf("loopback addr detected %v", ip.String())
		}

		for _, addr := range ifAddrs {
			ipnet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			ifaceAddr, ok := netip.AddrFromSlice(ipnet.IP)
			if ok && ifaceAddr.Unmap() == ip.WithZone("") {
				return false, fmt.Errorf("interface addr detected %v", ipnet.String())
			}
		}
	}

	return true, nil
}
