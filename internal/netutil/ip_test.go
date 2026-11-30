package netutil

import (
	"net"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestNormalizeAddr(t *testing.T) {
	tcs := []struct {
		name string
		in   netip.Addr
		want netip.Addr
	}{
		{
			"4in6 unmapped",
			netip.MustParseAddr("::ffff:192.0.2.1"),
			netip.MustParseAddr("192.0.2.1"),
		},
		{
			"link-local keeps zone",
			netip.MustParseAddr("fe80::1%en0"),
			netip.MustParseAddr("fe80::1%en0"),
		},
		{
			"global drops zone",
			netip.MustParseAddr("2001:db8::1%en0"),
			netip.MustParseAddr("2001:db8::1"),
		},
		{
			"multicast drops zone",
			netip.MustParseAddr("ff02::1%en0"),
			netip.MustParseAddr("ff02::1"),
		},
		{"zero stays zero", netip.Addr{}, netip.Addr{}},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, NormalizeAddr(tc.in))
		})
	}
}

func TestIPKeyFromAddr(t *testing.T) {
	for _, s := range []string{
		"192.0.2.1", "::ffff:192.0.2.1", "2001:db8::1", "fe80::1%en0", "::",
	} {
		t.Run(s, func(t *testing.T) {
			a := netip.MustParseAddr(s)
			assert.Equal(t, NewIPKey(net.IP(a.AsSlice())), IPKeyFromAddr(a))
		})
	}

	assert.Equal(t, IPKey{}, IPKeyFromAddr(netip.Addr{}))
}
