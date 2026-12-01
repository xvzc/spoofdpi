package netutil

import (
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
