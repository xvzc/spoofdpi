package route

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

func TestPrefixFromRow(t *testing.T) {
	tcs := []struct {
		name   string
		dst    string
		prefix string
		want   string
	}{
		{
			name:   "ipv4 default route",
			dst:    "192.0.2.1",
			prefix: "0.0.0.0/0",
			want:   "0.0.0.0/0",
		},
		{
			name:   "ipv4 lan route",
			dst:    "192.168.1.20",
			prefix: "192.168.1.0/24",
			want:   "192.168.1.0/24",
		},
		{
			name:   "ipv4 host route",
			dst:    "10.0.0.5",
			prefix: "10.0.0.5/32",
			want:   "10.0.0.5/32",
		},
		{
			name:   "ipv6 default route",
			dst:    "2001:4860:4860::8888",
			prefix: "::/0",
			want:   "::/0",
		},
		{
			name:   "ipv6 global prefix",
			dst:    "2001:db8:1::5",
			prefix: "2001:db8::/32",
			want:   "2001:db8::/32",
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			p := netip.MustParsePrefix(tc.prefix)
			row := windows.MibIpForwardRow2{
				DestinationPrefix: windows.IpAddressPrefix{
					Prefix:       rawSockaddrInetOf(p.Addr()),
					PrefixLength: uint8(p.Bits()),
				},
			}
			got, err := prefixFromRow(&row, netip.MustParseAddr(tc.dst))
			require.NoError(t, err)
			assert.Equal(t, netip.MustParsePrefix(tc.want), got)
		})
	}

	t.Run("prefix length out of range", func(t *testing.T) {
		row := windows.MibIpForwardRow2{
			DestinationPrefix: windows.IpAddressPrefix{PrefixLength: 255},
		}
		_, err := prefixFromRow(&row, netip.MustParseAddr("192.0.2.1"))
		assert.ErrorContains(t, err, "out of range")
	})
}
