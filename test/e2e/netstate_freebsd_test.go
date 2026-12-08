//go:build e2e && freebsd

package e2e

import (
	"maps"
	"slices"
	"strconv"
	"strings"
)

// snapshot returns the network state that a TUN run must restore: the routing
// table of every FIB, and the interface names.
func snapshot() string {
	fibs := 1
	if n, err := strconv.Atoi(
		strings.TrimSpace(output("sysctl", "-n", "net.fibs")),
	); err == nil {
		fibs = n
	}
	var b strings.Builder
	for fib := range fibs {
		n := strconv.Itoa(fib)
		b.WriteString("### setfib " + n + " netstat -rn\n")
		b.WriteString(stripRouteColumns(output("setfib", n, "netstat", "-rn")))
	}
	b.WriteString("### ifconfig -l\n" + interfaceNames())
	return b.String()
}

// tunIface returns the TUN interface, or "" while it does not exist yet.
func tunIface(string) string {
	if ifaceExists("tun-spoofdpi") {
		return "tun-spoofdpi"
	}
	return ""
}

// familyState returns the part of snap, a snapshot, that holds the routes
// of family, "ipv4" or "ipv6", in every FIB: the Internet or the Internet6
// table of each, headed by its FIB.
func familyState(snap, family string) string {
	sections := snapshotSections(snap)
	headers := slices.Sorted(maps.Keys(sections))
	var b strings.Builder
	for _, header := range headers {
		if !strings.HasPrefix(header, "setfib ") {
			continue
		}
		v4, v6, _ := strings.Cut(sections[header], "Internet6:")
		part := v4
		if family == "ipv6" {
			part = v6
		}
		b.WriteString("### " + header + "\n" + part)
	}
	return b.String()
}
