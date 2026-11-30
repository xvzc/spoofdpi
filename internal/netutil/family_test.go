package netutil

import (
	"net"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestFamily_String(t *testing.T) {
	assert.Equal(t, "ipv4", FamilyV4.String())
	assert.Equal(t, "ipv6", FamilyV6.String())
	assert.Equal(t, "unknown", Family(0).String())
}

func TestFamilyOf(t *testing.T) {
	assert.Equal(t, FamilyV4, FamilyOf(netip.MustParseAddr("192.0.2.1")))
	assert.Equal(t, FamilyV6, FamilyOf(netip.MustParseAddr("2001:db8::1")))
}

func TestFamilyOfIP(t *testing.T) {
	tcs := []struct {
		name string
		ip   net.IP
		want Family
	}{
		{"nil", nil, 0},
		{"malformed", net.IP{1, 2, 3}, 0},
		{"ipv4 4 bytes", net.IP{192, 0, 2, 1}, FamilyV4},
		{"ipv4 16 bytes", net.ParseIP("192.0.2.1"), FamilyV4},
		{"ipv4-mapped", net.ParseIP("::ffff:192.0.2.1"), FamilyV4},
		{"ipv6", net.ParseIP("2001:db8::1"), FamilyV6},
		{"ipv6 link-local", net.ParseIP("fe80::1"), FamilyV6},
		{"ipv6 unspecified", net.IPv6zero, FamilyV6},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, FamilyOfIP(tc.ip))
		})
	}
}

func TestFamilySet_Has(t *testing.T) {
	tcs := []struct {
		name   string
		set    FamilySet
		v4, v6 bool
	}{
		{"empty", FamilySet(0), false, false},
		{"ipv4", NewFamilySet(FamilyV4), true, false},
		{"ipv6", NewFamilySet(FamilyV6), false, true},
		{"both", NewFamilySet(FamilyV6, FamilyV4), true, true},
		{"repeated", NewFamilySet(FamilyV4, FamilyV4), true, false},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.v4, tc.set.Has(FamilyV4))
			assert.Equal(t, tc.v6, tc.set.Has(FamilyV6))
			assert.False(t, tc.set.Has(Family(0)))
		})
	}
}
