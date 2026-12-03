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

func TestIsLinkScoped(t *testing.T) {
	tcs := []struct {
		ip   net.IP
		want bool
	}{
		{net.ParseIP("169.254.1.1"), true},
		{net.ParseIP("fe80::1"), true},
		{net.ParseIP("224.0.0.251"), true},
		{net.ParseIP("ff02::fb"), true},
		{net.ParseIP("203.0.113.1"), false},
		{net.ParseIP("2001:db8::1"), false},
		{nil, false},
	}

	for _, tc := range tcs {
		t.Run(tc.ip.String(), func(t *testing.T) {
			assert.Equal(t, tc.want, IsLinkScoped(tc.ip))
		})
	}
}
