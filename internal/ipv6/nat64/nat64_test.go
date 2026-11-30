package nat64

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func mustParsePrefix(t *testing.T, s string) Prefix {
	t.Helper()
	p, err := ParsePrefix(s)
	require.NoError(t, err)
	return p
}

func TestParsePrefix(t *testing.T) {
	tcs := []struct {
		in      string
		wantErr bool
	}{
		{"64:ff9b::/96", false},
		{"2001:db8::/32", false},
		{"2001:db8:100::/40", false},
		{"2001:db8:122::/48", false},
		{"2001:db8:122:300::/56", false},
		{"2001:db8:122:344::/64", false},
		{"2001:db8:122:344::/80", true},
		{"2001:db8::/33", true},
		{"64:ff9b::1/96", true},
		{"2001:db8:0:0:100::/96", true},
		{"::ffff:0:0/96", true},
		{"192.0.2.0/24", true},
		{"not a prefix", true},
	}
	for _, tc := range tcs {
		t.Run(tc.in, func(t *testing.T) {
			p, err := ParsePrefix(tc.in)
			if tc.wantErr {
				assert.Error(t, err)
				assert.Equal(t, Prefix{}, p)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, netip.MustParsePrefix(tc.in), p.Prefix())
		})
	}
}

func TestPrefix_Contains(t *testing.T) {
	p := mustParsePrefix(t, "64:ff9b::/96")
	assert.True(t, p.Contains(netip.MustParseAddr("64:ff9b::c000:221")))
	assert.False(t, p.Contains(netip.MustParseAddr("64:ff9b:1::c000:221")))
	assert.False(t, p.Contains(netip.MustParseAddr("192.0.2.33")))
	assert.False(t, Prefix{}.Contains(netip.MustParseAddr("64:ff9b::c000:221")))
}

// The examples of RFC 6052, section 2.4, which embed 192.0.2.33.
func TestPrefix_Extract(t *testing.T) {
	tcs := []struct {
		prefix string
		addr   string
	}{
		{"2001:db8::/32", "2001:db8:c000:221::"},
		{"2001:db8:100::/40", "2001:db8:1c0:2:21::"},
		{"2001:db8:122::/48", "2001:db8:122:c000:2:2100::"},
		{"2001:db8:122:300::/56", "2001:db8:122:3c0:0:221::"},
		{"2001:db8:122:344::/64", "2001:db8:122:344:c0:2:2100:0"},
		{"2001:db8:122:344::/96", "2001:db8:122:344::192.0.2.33"},
		{"64:ff9b::/96", "64:ff9b::192.0.2.33"},
	}
	for _, tc := range tcs {
		t.Run(tc.prefix, func(t *testing.T) {
			v4, ok := mustParsePrefix(t, tc.prefix).Extract(netip.MustParseAddr(tc.addr))
			require.True(t, ok)
			assert.Equal(t, netip.MustParseAddr("192.0.2.33"), v4)
		})
	}
}

func TestPrefix_ExtractRefuses(t *testing.T) {
	tcs := []struct {
		name   string
		prefix string
		addr   string
	}{
		{"outside the prefix", "64:ff9b::/96", "64:ff9b:1::c000:221"},
		{"u-octet set below 96", "2001:db8::/32", "2001:db8:c000:221:100::"},
		{"IPv4 address", "64:ff9b::/96", "192.0.2.33"},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			_, ok := mustParsePrefix(t, tc.prefix).Extract(netip.MustParseAddr(tc.addr))
			assert.False(t, ok)
		})
	}
}

// The examples of RFC 6052, section 2.4: synthesizing 192.0.2.33 gives
// the address of each, which Extract turns back into 192.0.2.33.
func TestPrefix_Synthesize(t *testing.T) {
	tcs := []struct {
		prefix string
		addr   string
	}{
		{"2001:db8::/32", "2001:db8:c000:221::"},
		{"2001:db8:100::/40", "2001:db8:1c0:2:21::"},
		{"2001:db8:122::/48", "2001:db8:122:c000:2:2100::"},
		{"2001:db8:122:300::/56", "2001:db8:122:3c0:0:221::"},
		{"2001:db8:122:344::/64", "2001:db8:122:344:c0:2:2100:0"},
		{"2001:db8:122:344::/96", "2001:db8:122:344::192.0.2.33"},
		{"64:ff9b::/96", "64:ff9b::192.0.2.33"},
	}
	v4 := netip.MustParseAddr("192.0.2.33")
	for _, tc := range tcs {
		t.Run(tc.prefix, func(t *testing.T) {
			p := mustParsePrefix(t, tc.prefix)
			got, ok := p.Synthesize(v4)
			require.True(t, ok)
			assert.Equal(t, netip.MustParseAddr(tc.addr), got)

			back, ok := p.Extract(got)
			require.True(t, ok)
			assert.Equal(t, v4, back)
		})
	}

	t.Run("IPv4-mapped address", func(t *testing.T) {
		got, ok := mustParsePrefix(t, "64:ff9b::/96").
			Synthesize(netip.MustParseAddr("::ffff:192.0.2.33"))
		require.True(t, ok)
		assert.Equal(t, netip.MustParseAddr("64:ff9b::c000:221"), got)
	})
	t.Run("IPv6 address", func(t *testing.T) {
		_, ok := mustParsePrefix(
			t,
			"64:ff9b::/96",
		).Synthesize(netip.MustParseAddr("2001:db8::1"))
		assert.False(t, ok)
	})
	t.Run("zero prefix", func(t *testing.T) {
		_, ok := Prefix{}.Synthesize(v4)
		assert.False(t, ok)
	})
}

func TestPrefix_Translatable(t *testing.T) {
	tcs := []struct {
		addr      string
		wellKnown bool
		specific  bool
	}{
		{"8.8.8.8", true, true},
		{"1.2.3.4", true, true},
		{"192.0.2.33", false, true},
		{"198.18.0.1", false, true},
		{"198.19.255.255", false, true},
		{"198.20.0.1", true, true},
		{"198.51.100.1", false, true},
		{"203.0.113.1", false, true},
		{"::ffff:8.8.8.8", true, true},
		{"10.1.2.3", false, true},
		{"172.16.0.1", false, true},
		{"172.31.255.255", false, true},
		{"172.32.0.1", true, true},
		{"192.168.1.1", false, true},
		{"100.64.0.1", false, true},
		{"192.0.0.170", false, true},
		{"192.0.0.8", false, true},
		{"192.0.0.9", true, true},
		{"192.0.0.10", true, true},
		{"192.0.0.11", false, true},
		{"192.88.99.1", true, true},
		{"192.88.99.2", false, true},
		{"192.31.196.1", true, true},
		{"192.52.193.1", true, true},
		{"192.175.48.1", true, true},
		{"192.0.0.0", false, true},
		{"192.0.0.7", false, true},
		{"192.0.0.171", false, true},
		{"192.0.0.255", false, true},
		{"192.0.1.0", true, true},
		{"192.88.99.0", true, true},
		{"192.88.99.3", true, true},
		{"0.1.2.3", false, true},
		{"240.0.0.1", false, true},
		{"127.0.0.1", false, false},
		{"169.254.1.1", false, false},
		{"224.0.0.1", false, false},
		{"239.255.255.250", false, false},
		{"255.255.255.255", false, false},
		{"0.0.0.0", false, false},
		{"2001:db8::1", false, false},
	}
	wkp := mustParsePrefix(t, "64:ff9b::/96")
	nsp := mustParsePrefix(t, "2001:db8:64::/96")
	for _, tc := range tcs {
		t.Run(tc.addr, func(t *testing.T) {
			a := netip.MustParseAddr(tc.addr)
			assert.Equal(t, tc.wellKnown, wkp.Translatable(a), "well-known prefix")
			assert.Equal(t, tc.specific, nsp.Translatable(a), "network-specific prefix")
		})
	}

	t.Run("local-use prefix is network-specific", func(t *testing.T) {
		p := mustParsePrefix(t, "64:ff9b:1::/48")
		assert.True(t, p.Translatable(netip.MustParseAddr("10.1.2.3")))
	})
	t.Run("zero prefix", func(t *testing.T) {
		assert.False(t, Prefix{}.Translatable(netip.MustParseAddr("8.8.8.8")))
	})
}

func TestCheckUsable(t *testing.T) {
	tcs := []struct {
		prefix string
		ok     bool
	}{
		{"64:ff9b::/96", true},
		{"64:ff9b:1::/48", true},
		{"64:ff9b:1:2::/64", true},
		{"64:ff9b:2::/48", false},
		{"64::/32", false},
		{"64:ff9b::/32", false},
		{"2001:db8:64::/96", true},
		{"fd00:64::/64", true},
		{"::/96", false},
		{"::/32", false},
		{"0:ff9b::/96", false},
		{"fe80::/96", false},
		{"febf:ffff::/32", false},
		{"ff02::/96", false},
	}
	for _, tc := range tcs {
		t.Run(tc.prefix, func(t *testing.T) {
			err := CheckUsable(mustParsePrefix(t, tc.prefix))
			if tc.ok {
				assert.NoError(t, err)
			} else {
				assert.Error(t, err)
			}
		})
	}
}

func TestFindPrefix(t *testing.T) {
	embedded := []netip.Addr{
		netip.MustParseAddr("192.0.0.170"),
		netip.MustParseAddr("192.0.0.171"),
	}
	tcs := []struct {
		name string
		addr string
		want string
	}{
		{"well-known /96", "64:ff9b::c000:aa", "64:ff9b::/96"},
		{"network-specific /64", "2001:db8:122:344:c0:0:aa00:0", "2001:db8:122:344::/64"},
		{"network-specific /40", "2001:db8:1c0:0:ab::", "2001:db8:100::/40"},
		{"no embedded address", "64:ff9b::c000:221", ""},
		{"u-octet set", "2001:db8:c000:aa:100::", ""},
		// 192.0.0.170 at /32 (bytes 4-7) and at /96 (bytes 12-15).
		{"ambiguous", "2001:db8:c000:aa::c000:aa", ""},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := FindPrefix(netip.MustParseAddr(tc.addr), embedded)
			if tc.want == "" {
				assert.False(t, ok)
				return
			}
			require.True(t, ok)
			assert.Equal(t, mustParsePrefix(t, tc.want), got)
		})
	}
}
