package desync

import (
	"net"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTCPEndpoints(t *testing.T) {
	t.Run("ipv4-mapped source", func(t *testing.T) {
		src, dst, err := tcpEndpoints(
			&net.TCPAddr{IP: net.ParseIP("192.0.2.1").To16(), Port: 50000},
			&net.TCPAddr{IP: net.ParseIP("203.0.113.1").To4(), Port: 443},
		)
		require.NoError(t, err)
		assert.Equal(t, netip.MustParseAddrPort("192.0.2.1:50000"), src)
		assert.Equal(t, netip.MustParseAddrPort("203.0.113.1:443"), dst)
	})

	t.Run("zones are dropped", func(t *testing.T) {
		src, _, err := tcpEndpoints(
			&net.TCPAddr{IP: net.ParseIP("2001:db8::1"), Port: 50000, Zone: "en0"},
			&net.TCPAddr{IP: net.ParseIP("2001:db8::2"), Port: 443},
		)
		require.NoError(t, err)
		assert.Equal(t, netip.MustParseAddrPort("[2001:db8::1]:50000"), src)
	})

	tcp := &net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 50000}
	udp := &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 1}
	tcs := []struct {
		name     string
		src, dst net.Addr
		want     string
	}{
		{name: "src not tcp", src: udp, dst: tcp, want: "src is not *net.TCPAddr"},
		{name: "dst not tcp", src: tcp, dst: udp, want: "dst is not *net.TCPAddr"},
		{
			name: "invalid addresses",
			src:  &net.TCPAddr{Port: 1},
			dst:  tcp,
			want: "invalid addresses",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := tcpEndpoints(tc.src, tc.dst)
			require.ErrorContains(t, err, tc.want)
		})
	}
}

func TestUDPEndpoints(t *testing.T) {
	t.Run("ipv4-mapped source", func(t *testing.T) {
		src, dst, err := udpEndpoints(
			&net.UDPAddr{IP: net.ParseIP("192.0.2.1").To16(), Port: 50000},
			&net.UDPAddr{IP: net.ParseIP("203.0.113.1").To4(), Port: 443},
		)
		require.NoError(t, err)
		assert.Equal(t, netip.MustParseAddrPort("192.0.2.1:50000"), src)
		assert.Equal(t, netip.MustParseAddrPort("203.0.113.1:443"), dst)
	})

	udp := &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 50000}
	tcp := &net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 1}
	_, _, err := udpEndpoints(tcp, udp)
	require.EqualError(t, err, "src is not *net.UDPAddr")
	_, _, err = udpEndpoints(udp, tcp)
	require.EqualError(t, err, "dst is not *net.UDPAddr")
	_, _, err = udpEndpoints(udp, &net.UDPAddr{Port: 1})
	require.ErrorContains(t, err, "invalid addresses")
}
