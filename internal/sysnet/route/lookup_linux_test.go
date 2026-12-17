package route

import (
	"net/netip"
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/netutil"
)

// ipRouteGetResult is what `ip -o route get` prints for one destination.
type ipRouteGetResult struct {
	dev     string
	gateway netip.Addr
	src     netip.Addr
}

// ipRouteGet runs `ip -o route get` for dst. ok is false when ip reports
// no route. It skips the test when the tool is missing.
func ipRouteGet(t *testing.T, dst netip.Addr) (res ipRouteGetResult, ok bool) {
	t.Helper()
	bin, err := exec.LookPath("ip")
	if err != nil {
		t.Skip("ip not found")
	}
	out, err := exec.Command(bin, "-o", "route", "get", dst.String()).CombinedOutput()
	if err != nil {
		t.Logf("ip -o route get %s: %v: %s", dst, err, out)
		return ipRouteGetResult{}, false
	}

	fields := strings.Fields(string(out))
	for i := 0; i+1 < len(fields); i++ {
		switch fields[i] {
		case "dev":
			res.dev = fields[i+1]
		case "via":
			res.gateway, _ = netip.ParseAddr(fields[i+1])
		case "src":
			res.src, _ = netip.ParseAddr(fields[i+1])
		}
	}
	return res, res.dev != ""
}

func TestLookup_MatchesIPRouteGet(t *testing.T) {
	for _, fam := range []netutil.Family{netutil.FamilyV4, netutil.FamilyV6} {
		t.Run(fam.String(), func(t *testing.T) {
			dst := probeDst(fam)
			want, ok := ipRouteGet(t, dst)
			got, err := Lookup(dst)
			if !ok {
				noRoute := ErrNoIPv4
				if fam == netutil.FamilyV6 {
					noRoute = ErrNoIPv6
				}
				require.ErrorIs(t, err, noRoute)
				t.Skipf("ip reports no route to %s", dst)
			}
			require.NoError(t, err)
			t.Logf(
				"ip: dev=%s via=%s src=%s; Lookup: iface=%s gateway=%s src=%s table=%d",
				want.dev, want.gateway, want.src,
				got.Iface.Name, got.Gateway, got.Src, got.Table,
			)
			assert.Equal(t, want.dev, got.Iface.Name)
			assert.Equal(t, want.gateway, got.Gateway)
			assert.Equal(t, want.src, got.Src)
		})
	}
}

// ipRouteGetPrefix runs `ip -o route get fibmatch` for dst and returns the
// prefix of the route it reports. ok is false when ip reports no route or
// a route of another type than unicast. It skips the test when the tool is
// missing or does not know fibmatch.
func ipRouteGetPrefix(t *testing.T, dst netip.Addr) (_ netip.Prefix, ok bool) {
	t.Helper()
	bin, err := exec.LookPath("ip")
	if err != nil {
		t.Skip("ip not found")
	}
	out, err := exec.Command(bin, "-o", "route", "get", "fibmatch", dst.String()).
		CombinedOutput()
	if strings.Contains(string(out), "garbage") {
		t.Skipf("ip does not know fibmatch: %s", out)
	}
	if err != nil {
		t.Logf("ip -o route get fibmatch %s: %v: %s", dst, err, out)
		return netip.Prefix{}, false
	}

	fields := strings.Fields(string(out))
	require.NotEmpty(t, fields, "ip printed nothing")
	// ip prints the type first unless it is unicast.
	switch fields[0] {
	case "unreachable", "blackhole", "prohibit", "throw", "local", "broadcast",
		"anycast", "multicast", "nat":
		return netip.Prefix{}, false
	case "default":
		return netip.PrefixFrom(netip.IPv4Unspecified(), 0), true
	}
	if p, err := netip.ParsePrefix(fields[0]); err == nil {
		return p, true
	}
	addr, err := netip.ParseAddr(fields[0])
	require.NoError(t, err, "destination in %s", out)
	return netip.PrefixFrom(addr, addr.BitLen()), true
}

func TestRoutePrefixTo_MatchesIPRouteGet(t *testing.T) {
	dsts := []netip.Addr{probeDstV4}
	for _, r := range tunCandidateRanges {
		local := r.Addr().Next()
		dsts = append(dsts, local, local.Next())
	}

	for _, dst := range dsts {
		t.Run(dst.String(), func(t *testing.T) {
			want, ok := ipRouteGetPrefix(t, dst)
			got, err := routePrefixTo(dst)
			if !ok {
				require.ErrorIs(t, err, ErrNoIPv4)
				t.Skipf("ip reports no unicast route to %s", dst)
			}
			require.NoError(t, err)
			t.Logf("ip: %s; routePrefixTo: %s", want, got)
			assert.Equal(t, want, got)
		})
	}
}
