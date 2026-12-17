// Package routetest runs `route -n get` for tests that compare the
// kernel's routes with what the tool reports, on darwin and FreeBSD.
package routetest

import (
	"net"
	"net/netip"
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// Result is what `route -n get` prints for one destination.
type Result struct {
	Iface string
	// Gateway is the zero Addr when route prints no IP gateway or the
	// route lacks the GATEWAY flag.
	Gateway netip.Addr
}

// Get runs `route -n get` with args. ok is false when route reports no
// route. It skips the test when the tool is missing or fails.
func Get(t testing.TB, args ...string) (res Result, ok bool) {
	t.Helper()
	bin, err := exec.LookPath("route")
	if err != nil {
		t.Skip("route not found")
	}
	out, err := exec.Command(bin, append([]string{"-n", "get"}, args...)...).
		CombinedOutput()
	if err != nil {
		t.Skipf("route -n get %s: %v: %s", strings.Join(args, " "), err, out)
	}

	// route exits with 0 even when the kernel has no route.
	if strings.Contains(string(out), "not in table") {
		return Result{}, false
	}

	var gateway string
	var hasGatewayFlag bool
	for line := range strings.Lines(string(out)) {
		key, value, found := strings.Cut(strings.TrimSpace(line), ":")
		if !found {
			continue
		}
		value = strings.TrimSpace(value)
		switch key {
		case "interface":
			res.Iface = value
		case "gateway":
			gateway = value
		case "flags":
			hasGatewayFlag = strings.Contains(value, "GATEWAY")
		}
	}
	if addr, err := netip.ParseAddr(gateway); err == nil && hasGatewayFlag {
		res.Gateway = addr.WithZone("")
	}
	return res, res.Iface != ""
}

// GetPrefix runs `route -n get` for dst and returns the prefix of the
// route it reports: its destination and mask, "default" for 0.0.0.0/0, and
// the destination alone for a host route, which has no mask. ok is false
// when route reports no route. It skips the test when the tool is missing
// or fails.
func GetPrefix(t testing.TB, dst netip.Addr) (_ netip.Prefix, ok bool) {
	t.Helper()
	bin, err := exec.LookPath("route")
	if err != nil {
		t.Skip("route not found")
	}
	out, err := exec.Command(bin, "-n", "get", dst.String()).CombinedOutput()
	if err != nil {
		t.Skipf("route -n get %s: %v: %s", dst, err, out)
	}
	// route exits with 0 even when the kernel has no route.
	if strings.Contains(string(out), "not in table") {
		return netip.Prefix{}, false
	}

	var destination, mask string
	for line := range strings.Lines(string(out)) {
		key, value, found := strings.Cut(strings.TrimSpace(line), ":")
		if !found {
			continue
		}
		value = strings.TrimSpace(value)
		if value == "default" {
			value = "0.0.0.0"
		}
		switch key {
		case "destination":
			destination = value
		case "mask":
			mask = value
		}
	}
	addr, err := netip.ParseAddr(destination)
	require.NoError(t, err, "destination in %s", out)
	if mask == "" {
		return netip.PrefixFrom(addr, addr.BitLen()), true
	}
	m, err := netip.ParseAddr(mask)
	require.NoError(t, err, "mask in %s", out)
	ones, _ := net.IPMask(m.AsSlice()).Size()
	return netip.PrefixFrom(addr, ones), true
}
