package desync

import (
	"encoding/binary"
	"net"
	"net/netip"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/packetio/inject"
	"github.com/xvzc/spoofdpi/internal/packetio/inject/injecttest"
)

var familyAddrPorts = map[string][2]string{
	"ipv4": {"192.0.2.1:50000", "203.0.113.1:443"},
	"ipv6": {"[2001:db8::1]:50000", "[2001:db8::2]:443"},
}

func TestSenders_WriteTCP(t *testing.T) {
	for name, addrs := range familyAddrPorts {
		t.Run(name, func(t *testing.T) {
			seg := inject.TCPSegment{
				Src:      netip.MustParseAddrPort(addrs[0]),
				Dst:      netip.MustParseAddrPort(addrs[1]),
				Seq:      1000,
				Ack:      5000,
				HopLimit: 8,
				Payload:  []byte("payload"),
			}
			for _, md5 := range []bool{false, true} {
				senders, v4, v6 := testSenders()
				seg := seg
				wantLen := 20 + len("payload")
				if md5 {
					seg.MD5Sig = md5Digest()
					wantLen += inject.MD5SigOptionLen
				}
				require.NoError(t, senders.WriteTCP(seg))

				p := sentPacket(t, v4, v6)
				sender := v4
				if seg.Dst.Addr().Is6() {
					sender = v6
				}
				assert.Len(t, sender.Packets(), 1, "sent through the sender of dst's family")
				assert.Equal(t, seg.Src.Addr(), p.Src)
				assert.Equal(t, seg.Dst.Addr(), p.Dst)
				assert.Equal(t, uint8(6), p.Proto)
				assert.Equal(t, uint8(8), p.HopLimit, "the TTL goes in the packet")
				assert.Len(t, p.L4, wantLen)
				assert.Equal(t, uint32(1000), binary.BigEndian.Uint32(p.L4[4:]))
				assert.True(t, l4ChecksumValid(p))
			}
		})
	}
}

func TestSenders_WriteUDP(t *testing.T) {
	for name, addrs := range familyAddrPorts {
		t.Run(name, func(t *testing.T) {
			senders, v4, v6 := testSenders()
			d := inject.UDPDatagram{
				Src:      netip.MustParseAddrPort(addrs[0]),
				Dst:      netip.MustParseAddrPort(addrs[1]),
				HopLimit: 5,
				Payload:  []byte("quic"),
			}
			require.NoError(t, senders.WriteUDP(d))

			p := sentPacket(t, v4, v6)
			assert.Equal(t, d.Src.Addr(), p.Src)
			assert.Equal(t, d.Dst.Addr(), p.Dst)
			assert.Equal(t, uint8(17), p.Proto)
			assert.Equal(t, uint8(5), p.HopLimit)
			assert.Len(t, p.L4, 8+len("quic"))
			assert.True(t, l4ChecksumValid(p))
		})
	}
}

func TestSenders_Errors(t *testing.T) {
	v4src := netip.MustParseAddrPort("192.0.2.1:50000")
	v4dst := netip.MustParseAddrPort("203.0.113.1:443")
	v6src := netip.MustParseAddrPort("[2001:db8::1]:50000")
	v6dst := netip.MustParseAddrPort("[2001:db8::2]:443")

	// write sends one TCP segment and one UDP datagram from src to dst,
	// and returns their errors.
	write := func(s Senders, src, dst netip.AddrPort, ttl uint8) []error {
		return []error{
			s.WriteTCP(inject.TCPSegment{Src: src, Dst: dst, HopLimit: ttl}),
			s.WriteUDP(inject.UDPDatagram{Src: src, Dst: dst, HopLimit: ttl}),
		}
	}

	t.Run("no sender for the family", func(t *testing.T) {
		v4 := &injecttest.Sender{}
		for _, err := range write(Senders{V4: v4}, v6src, v6dst, 8) {
			require.ErrorContains(t, err, "no ipv6 sender")
		}
		for _, err := range write(Senders{}, v4src, v4dst, 8) {
			require.ErrorContains(t, err, "no ipv4 sender")
		}
		assert.Empty(t, v4.Packets())
	})

	t.Run("hop limit 0", func(t *testing.T) {
		senders, v4, _ := testSenders()
		for _, err := range write(senders, v4src, v4dst, 0) {
			require.ErrorIs(t, err, errHopLimitZero)
		}
		assert.Empty(t, v4.Packets())
	})

	t.Run("families differ", func(t *testing.T) {
		senders, v4, v6 := testSenders()
		for _, err := range write(senders, v4src, v6dst, 8) {
			require.ErrorContains(t, err, "differ in family")
		}
		assert.Empty(t, append(v4.Packets(), v6.Packets()...))
	})

	t.Run("send fails", func(t *testing.T) {
		senders, v4, _ := testSenders()
		v4.SetErr(syscall.EPERM)
		for _, err := range write(senders, v4src, v4dst, 8) {
			var sendErr *inject.SendError
			require.ErrorAs(t, err, &sendErr)
			assert.Equal(t, inject.KindBlocked, sendErr.Kind)
		}
	})
}

func TestTCPEndpoints(t *testing.T) {
	t.Run("ipv4-mapped source", func(t *testing.T) {
		src, dst, err := tcpEndpoints(
			&net.TCPAddr{IP: net.ParseIP("192.0.2.1").To16(), Port: 50000},
			&net.TCPAddr{IP: net.ParseIP("203.0.113.1").To4(), Port: 443},
			8,
		)
		require.NoError(t, err)
		assert.Equal(t, netip.MustParseAddrPort("192.0.2.1:50000"), src)
		assert.Equal(t, netip.MustParseAddrPort("203.0.113.1:443"), dst)
	})

	t.Run("zones are dropped", func(t *testing.T) {
		src, _, err := tcpEndpoints(
			&net.TCPAddr{IP: net.ParseIP("2001:db8::1"), Port: 50000, Zone: "en0"},
			&net.TCPAddr{IP: net.ParseIP("2001:db8::2"), Port: 443},
			8,
		)
		require.NoError(t, err)
		assert.Equal(t, netip.MustParseAddrPort("[2001:db8::1]:50000"), src)
	})

	tcp := &net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 50000}
	udp := &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 1}
	tcs := []struct {
		name     string
		src, dst net.Addr
		ttl      uint8
		want     string
	}{
		{name: "src not tcp", src: udp, dst: tcp, ttl: 8, want: "src is not *net.TCPAddr"},
		{name: "dst not tcp", src: tcp, dst: udp, ttl: 8, want: "dst is not *net.TCPAddr"},
		{name: "hop limit 0", src: tcp, dst: tcp, ttl: 0, want: "hop limit 0"},
		{
			name: "invalid addresses",
			src:  &net.TCPAddr{Port: 1},
			dst:  tcp,
			ttl:  8,
			want: "invalid addresses",
		},
		{
			name: "type checked before hop limit",
			src:  udp,
			dst:  tcp,
			ttl:  0,
			want: "src is not *net.TCPAddr",
		},
		{
			name: "hop limit checked before addresses",
			src:  &net.TCPAddr{Port: 1},
			dst:  tcp,
			ttl:  0,
			want: "hop limit 0",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := tcpEndpoints(tc.src, tc.dst, tc.ttl)
			require.ErrorContains(t, err, tc.want)
		})
	}
}

func TestUDPEndpoints(t *testing.T) {
	t.Run("ipv4-mapped source", func(t *testing.T) {
		src, dst, err := udpEndpoints(
			&net.UDPAddr{IP: net.ParseIP("192.0.2.1").To16(), Port: 50000},
			&net.UDPAddr{IP: net.ParseIP("203.0.113.1").To4(), Port: 443},
			5,
		)
		require.NoError(t, err)
		assert.Equal(t, netip.MustParseAddrPort("192.0.2.1:50000"), src)
		assert.Equal(t, netip.MustParseAddrPort("203.0.113.1:443"), dst)
	})

	udp := &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 50000}
	tcp := &net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 1}
	_, _, err := udpEndpoints(tcp, udp, 5)
	require.EqualError(t, err, "src is not *net.UDPAddr")
	_, _, err = udpEndpoints(udp, tcp, 5)
	require.EqualError(t, err, "dst is not *net.UDPAddr")
	_, _, err = udpEndpoints(udp, udp, 0)
	require.ErrorIs(t, err, errHopLimitZero)
	_, _, err = udpEndpoints(udp, &net.UDPAddr{Port: 1}, 5)
	require.ErrorContains(t, err, "invalid addresses")
}
