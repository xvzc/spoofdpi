//go:build e2e && unix

package e2e

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
)

// ipv6EgressProbe is the global IPv6 address that hasIPv6Egress asks the
// kernel to route to, as spoofdpi does. Connecting a UDP socket to it sends
// no packet.
var ipv6EgressProbe = &net.UDPAddr{IP: net.ParseIP("2001:4860:4860::8888"), Port: 53}

// ipv6RouteProbe is the global IPv6 address whose route physicalIface6 looks
// up. It is the address spoofdpi probes for its route to the internet, kept
// as a separate copy so that the harness does not import spoofdpi.
const ipv6RouteProbe = "2001:4860:4860::8888"

// ipv6OnlyRefusals are the starts of the errors with which spoofdpi refuses TUN
// mode on an IPv6-only host whose setup it cannot use:
//
//   - "interface": an interface has an address in the TUN's unique local
//     range (darwin).
//   - "the TUN cannot forward IPv6": on FreeBSD, the FIB has an IPv6 default
//     route, the IPv6 gateway is not link-local, or an interface has an
//     address in the TUN's unique local range; on Linux, the egress
//     interface has no IPv6 prefix that the TUN can forward from.
//   - "IPv6 is disabled on": IPv6 is disabled on the TUN (Linux).
var ipv6OnlyRefusals = []string{
	"IPv6-only network: interface ",
	"IPv6-only network: the TUN cannot forward IPv6",
	"IPv6-only network: IPv6 is disabled on ",
}

// physicalIfaces are the interfaces that the fakes of each family leave
// through: those of the IPv4 and the IPv6 route to the internet, or "" for a
// family without one. By network kind:
//
//   - IPv4-only: the IPv4 one, from an IPv4 default route.
//   - Dual-stack on one interface: that interface for both families.
//   - Dual-stack on two interfaces: one per family (see misroutedFakes).
//   - IPv6-only: the IPv6 one, from an IPv6 route, which in TUN mode needs a
//     source address of global scope (see selectPhysicalIfaces). spoofdpi
//     logs such a network as `network; egress6=<if> kind=ipv6-only`.
type physicalIfaces struct {
	v4, v6 string
}

// findPhysicalIfaces reads the physical interfaces with the OS's own route
// commands rather than spoofdpi's route code, for TUN mode when tun is set
// and for the proxy mode otherwise (see selectPhysicalIfaces). On darwin and
// FreeBSD they are the interface of `route -n get default` and of
// `route -n get -inet6 2001:4860:4860::8888`; on Linux, the dev of
// `ip -4 route get 1.1.1.1` and of `ip -6 route get 2001:4860:4860::8888`.
func findPhysicalIfaces(tun bool) physicalIfaces {
	return selectPhysicalIfaces(
		physicalIface4(),
		physicalIface6(),
		tun,
		tun && hasIPv6Egress(),
	)
}

// selectPhysicalIfaces returns the physical interfaces of a mode from route4
// and route6, the interfaces of the IPv4 and the IPv6 route to the internet, or
// "". It mirrors spoofdpi: the proxy mode sends IPv6 fakes through any IPv6
// route, while TUN mode uses IPv6 only when egressSource6 tells that the kernel
// picks a source address of global scope, a unique local one included, for a
// global destination. In TUN mode, a host with link-local IPv6 addresses only
// has no IPv6 interface.
func selectPhysicalIfaces(
	route4, route6 string,
	tun, egressSource6 bool,
) physicalIfaces {
	p := physicalIfaces{v4: route4, v6: route6}
	if tun && !egressSource6 {
		p.v6 = ""
	}
	return p
}

// ipv6Only reports an IPv6-only network: an IPv6 route to the internet and
// no IPv4 one.
func (p physicalIfaces) ipv6Only() bool { return p.v4 == "" && p.v6 != "" }

// captureIfaces returns the interfaces to capture on, each once, the IPv4
// one first.
func (p physicalIfaces) captureIfaces() []string {
	var names []string
	for _, name := range []string{p.v4, p.v6} {
		if name != "" && !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	return names
}

// String returns p as `ipv4=<if> ipv6=<if>`, with "-" for a family without
// an interface, the form of the tests' `physical interfaces:` log line.
func (p physicalIfaces) String() string {
	return fmt.Sprintf("ipv4=%s ipv6=%s", orDash(p.v4), orDash(p.v6))
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// misroutedFakes describes the fakes that a capture on iface saw, fakes4 IPv4
// ones and fakes6 IPv6 ones, of a family whose physical interface in p is
// another one, such as IPv4 fakes on the IPv6 interface of a dual-stack host
// with two interfaces. A family without a physical interface has nothing to
// compare with, so its fakes count as routed.
func misroutedFakes(p physicalIfaces, iface string, fakes4, fakes6 int) []string {
	var misrouted []string
	for _, f := range []struct {
		family, want string
		fakes        int
	}{{"IPv4", p.v4, fakes4}, {"IPv6", p.v6, fakes6}} {
		if f.fakes > 0 && f.want != "" && f.want != iface {
			misrouted = append(misrouted, fmt.Sprintf(
				"%d %s fakes on %s, not on %s", f.fakes, f.family, iface, f.want))
		}
	}
	return misrouted
}

// ipv6OnlyRefusal returns the line of log, spoofdpi's output, that holds one of
// the ipv6OnlyRefusals, or "" when there is none.
func ipv6OnlyRefusal(log string) string {
	for _, line := range strings.Split(log, "\n") {
		for _, refusal := range ipv6OnlyRefusals {
			if strings.Contains(line, refusal) {
				return strings.TrimSpace(line)
			}
		}
	}
	return ""
}

// hasIPv6Egress reports whether the kernel picks a source address for a
// global IPv6 destination that reaches the internet. It sends no packet.
func hasIPv6Egress() bool {
	conn, err := net.DialUDP("udp6", nil, ipv6EgressProbe)
	if err != nil {
		return false
	}
	defer func() { _ = conn.Close() }()
	return isIPv6EgressSource(conn.LocalAddr().(*net.UDPAddr).IP)
}

// isIPv6EgressSource reports whether ip is an IPv6 address of global scope,
// a unique local one (fc00::/7) included, as behind NAT66.
func isIPv6EgressSource(ip net.IP) bool {
	return ip.To4() == nil && ip.IsGlobalUnicast()
}

// ipRouteDev returns the interface after "dev" in the output of Linux's
// "ip route get", or "" when it names none, as when there is no route.
func ipRouteDev(out string) string {
	f := strings.Fields(out)
	for i := 0; i+1 < len(f); i++ {
		if f[i] == "dev" {
			return f[i+1]
		}
	}
	return ""
}

// routeGetField returns the value of field, such as "interface:", in the
// output of BSD's "route -n get", or "" when it has none, as when there is
// no route.
func routeGetField(out, field string) string {
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Fields(line); len(f) == 2 && f[0] == field {
			return f[1]
		}
	}
	return ""
}

// hasDefaultRoute reports whether a "netstat -rn" table has a default route.
func hasDefaultRoute(table string) bool {
	for _, line := range strings.Split(table, "\n") {
		if strings.HasPrefix(line, "default") {
			return true
		}
	}
	return false
}

// freebsdIPv6Refusal returns why spoofdpi refuses IPv6 in TUN mode with
// --freebsd-fib fib, or "" when it does not: fibTable6, the "netstat -rn -f
// inet6" table of fib, has a default route, or gateway6, the gateway of the
// host's IPv6 route, is not a link-local address. gateway6 is "" or an
// interface name for a route without a gateway. A link-local gateway passes
// with or without a zone, as spoofdpi gives every link-local gateway the zone
// of its interface. It mirrors part of spoofdpi's checks only: the conflict
// with the TUN's unique local range is not mirrored, and runFakeEgress skips
// on spoofdpi's own refusal instead (see ipv6OnlyRefusals).
func freebsdIPv6Refusal(fib, fibTable6, gateway6 string) string {
	if hasDefaultRoute(fibTable6) {
		return fmt.Sprintf("FIB %s already has an IPv6 default route", fib)
	}
	if gw, err := netip.ParseAddr(gateway6); err == nil && !gw.IsLinkLocalUnicast() {
		return fmt.Sprintf("the IPv6 gateway %s is not link-local", gateway6)
	}
	return ""
}
