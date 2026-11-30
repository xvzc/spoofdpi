package ipv6

import (
	"net"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
)

func parseAddr(t *testing.T, s string) netip.Addr {
	t.Helper()
	if s == "" {
		return netip.Addr{}
	}
	return netip.MustParseAddr(s)
}

func TestClassification(t *testing.T) {
	tcs := []struct {
		addr          string
		globalUnicast bool
		uniqueLocal   bool
		needsZone     bool
		egressSource  bool
	}{
		{addr: "2001:db8::1", globalUnicast: true, egressSource: true},
		{addr: "2000::1", globalUnicast: true, egressSource: true},
		{addr: "3fff::1", globalUnicast: true, egressSource: true},
		{addr: "4000::1", egressSource: true},
		{addr: "64:ff9b::1.2.3.4", egressSource: true},
		{addr: "fc00::1", uniqueLocal: true, egressSource: true},
		{addr: "fd00::1", uniqueLocal: true, egressSource: true},
		{addr: "fec0::1", egressSource: true},
		{addr: "fe80::1", needsZone: true},
		{addr: "fe80::1%en0", needsZone: true},
		{addr: "febf::1", needsZone: true},
		{addr: "ff02::1"},
		{addr: "::"},
		{addr: "::1"},
		{addr: "::ffff:1.2.3.4"},
		{addr: "::ffff:169.254.1.1"},
		{addr: "::ffff:fe80:1"},
		{addr: "::ffff:1.2.3.4%en0"},
		{addr: "1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", egressSource: true},
		{addr: "2000::", globalUnicast: true, egressSource: true},
		{
			addr:          "3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
			globalUnicast: true,
			egressSource:  true,
		},
		{addr: "4000::", egressSource: true},
		{addr: "fbff::1", egressSource: true},
		{addr: "fc00::", uniqueLocal: true, egressSource: true},
		{
			addr:         "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
			uniqueLocal:  true,
			egressSource: true,
		},
		{addr: "fe00::1", egressSource: true},
		{addr: "fe80::", needsZone: true},
		{addr: "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff", needsZone: true},
		{addr: "ff00::"},
		{addr: "2001:db8::1%en0", globalUnicast: true, egressSource: true},
		{addr: "fd00::1%en0", uniqueLocal: true, egressSource: true},
		{addr: "1.2.3.4"},
		{addr: "169.254.1.1"},
		{addr: ""},
	}
	for _, tc := range tcs {
		t.Run(tc.addr, func(t *testing.T) {
			a := parseAddr(t, tc.addr)
			assert.Equal(t, tc.globalUnicast, IsGlobalUnicast(a), "IsGlobalUnicast")
			assert.Equal(t, tc.uniqueLocal, IsUniqueLocal(a), "IsUniqueLocal")
			assert.Equal(t, tc.needsZone, NeedsZone(a), "NeedsZone")
			assert.Equal(t, tc.egressSource, IsEgressSource(a), "IsEgressSource")
		})
	}
}

// TestMatchesNetIP pins IsEgressSource and NeedsZone to equivalent net.IP
// expressions.
func TestMatchesNetIP(t *testing.T) {
	addrs := []string{
		"::", "::1", "fe80::1", "fe80::1%en0", "ff02::1", "fc00::1", "fd00::1",
		"fec0::1", "2001:db8::1", "64:ff9b::1.2.3.4", "::ffff:1.2.3.4",
		"1.2.3.4", "4000::1", "3fff::1", "", "169.254.1.1", "::ffff:fe80:1",
		"::ffff:1.2.3.4%en0", "1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
		"2000::", "3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "4000::",
		"fbff::1", "fc00::", "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
		"fe00::1", "fe80::", "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
		"ff00::", "2001:db8::1%en0", "fd00::1%en0",
	}
	for _, s := range addrs {
		t.Run(s, func(t *testing.T) {
			a := parseAddr(t, s)
			// A zero Addr has no net.IP form; AsSlice returns nil, which
			// every net.IP predicate rejects.
			ip := net.IP(a.WithZone("").AsSlice())

			assert.Equal(t,
				ip.To4() == nil && ip.IsGlobalUnicast(),
				IsEgressSource(a), "IsEgressSource")
			assert.Equal(t,
				ip.To4() == nil && ip.IsLinkLocalUnicast(),
				NeedsZone(a), "NeedsZone")
		})
	}
}
