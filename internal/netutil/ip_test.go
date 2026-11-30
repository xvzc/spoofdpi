package netutil

import (
	"net"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestIPsFromAddrs(t *testing.T) {
	got := IPsFromAddrs([]netip.Addr{
		netip.MustParseAddr("192.0.2.1"),
		netip.MustParseAddr("2001:db8::1"),
	})

	assert.Equal(t, []net.IP{
		net.ParseIP("192.0.2.1").To4(),
		net.ParseIP("2001:db8::1"),
	}, got)
	assert.Empty(t, IPsFromAddrs(nil))
}

func TestNeedsZone(t *testing.T) {
	tcs := []struct {
		ip   string
		want bool
	}{
		{"fe80::1", true},
		{"febf::1", true},
		{"2001:db8::1", false},
		{"::1", false},
		{"ff02::1", false},
		{"169.254.1.1", false},
		{"::ffff:169.254.1.1", false},
	}
	for _, tc := range tcs {
		t.Run(tc.ip, func(t *testing.T) {
			assert.Equal(t, tc.want, NeedsZone(net.ParseIP(tc.ip)))
		})
	}
	t.Run("nil", func(t *testing.T) {
		assert.False(t, NeedsZone(nil))
	})
	t.Run("4-byte IPv4", func(t *testing.T) {
		assert.False(t, NeedsZone(net.IP{169, 254, 1, 1}))
	})
}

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

func TestAddrsFromIPs(t *testing.T) {
	got := AddrsFromIPs([]net.IP{
		net.IPv4(192, 0, 2, 1).To4(),
		net.IPv4(192, 0, 2, 2),
		net.ParseIP("2001:db8::1"),
		nil,
		{1, 2, 3},
	})

	assert.Equal(t, []netip.Addr{
		netip.MustParseAddr("192.0.2.1"),
		netip.MustParseAddr("192.0.2.2"),
		netip.MustParseAddr("2001:db8::1"),
	}, got)
	assert.Empty(t, AddrsFromIPs(nil))
}

func TestZoneOf(t *testing.T) {
	assert.Equal(t, "en0", ZoneOf([]netip.Addr{
		netip.MustParseAddr("192.0.2.1"),
		netip.MustParseAddr("fe80::1%en0"),
		netip.MustParseAddr("fe80::2%en1"),
	}))
	assert.Equal(t, "", ZoneOf([]netip.Addr{netip.MustParseAddr("192.0.2.1")}))
	assert.Equal(t, "", ZoneOf(nil))
}
