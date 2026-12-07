package rule

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestCIDRTrie_SearchAll(t *testing.T) {
	tr := newCIDRTrie[string]()
	tr.Add(mustPrefix(t, "192.168.1.0/24"), "lan")
	tr.Add(mustPrefix(t, "10.0.0.0/8"), "private")
	tr.Add(mustPrefix(t, "172.16.0.0/16"), "wide")
	tr.Add(mustPrefix(t, "172.16.1.0/24"), "narrow")
	tr.Add(mustPrefix(t, "172.16.1.5/32"), "host")
	tr.Add(mustPrefix(t, "0.0.0.0/0"), "all")
	tr.Add(mustPrefix(t, "2001:db8::/32"), "v6")
	tr.Add(mustPrefix(t, "2001:db8:1::/48"), "v6 narrow")

	tcs := []struct {
		name string
		ip   netip.Addr
		want []string
	}{
		{
			"one prefix and the default",
			netip.MustParseAddr("192.168.1.10"),
			[]string{"all", "lan"},
		},
		{
			"every containing prefix, shortest first",
			netip.MustParseAddr("172.16.1.5"),
			[]string{"all", "wide", "narrow", "host"},
		},
		{
			"the wider prefix alone",
			netip.MustParseAddr("172.16.2.5"),
			[]string{"all", "wide"},
		},
		{"the default alone", netip.MustParseAddr("172.128.0.1"), []string{"all"}},
		{
			"ipv6 prefixes",
			netip.MustParseAddr("2001:db8:1::1"),
			[]string{"v6", "v6 narrow"},
		},
		{"zoned ipv6", netip.MustParseAddr("2001:db8::1%en0"), []string{"v6"}},
		{"ipv6 outside", netip.MustParseAddr("2001:db9::1"), nil},
		{"invalid address", netip.Addr{}, nil},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, tr.SearchAll(tc.ip))
		})
	}
}

func TestCIDRTrie_Add_IPv4Mapped(t *testing.T) {
	tr := newCIDRTrie[string]()
	tr.Add(mustPrefix(t, "::ffff:10.0.0.0/104"), "mapped")
	tr.Add(mustPrefix(t, "::ffff:192.0.2.1/128"), "host")

	tcs := []struct {
		name string
		ip   string
		want []string
	}{
		{"ipv4 in prefix", "10.1.2.3", []string{"mapped"}},
		{"ipv4-mapped in prefix", "::ffff:10.1.2.3", []string{"mapped"}},
		{"ipv4 outside prefix", "11.0.0.1", nil},
		{"ipv4 host", "192.0.2.1", []string{"host"}},
		{"ipv4 next to host", "192.0.2.2", nil},
		{"ipv6", "2001:db8::1", nil},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, tr.SearchAll(netip.MustParseAddr(tc.ip)))
		})
	}
}

func TestCIDRTrie_Add_IPv4MappedAll(t *testing.T) {
	tr := newCIDRTrie[string]()
	tr.Add(mustPrefix(t, "::ffff:0:0/96"), "all ipv4")

	assert.Equal(
		t,
		[]string{"all ipv4"},
		tr.SearchAll(netip.MustParseAddr("203.0.113.7")),
	)
	assert.Nil(t, tr.SearchAll(netip.MustParseAddr("2001:db8::1")))
}
