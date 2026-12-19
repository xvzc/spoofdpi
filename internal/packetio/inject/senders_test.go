package inject

import (
	"encoding/binary"
	"net/netip"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// recordSender records the packets it is given, or fails them with err.
// It stands in for injecttest.Sender, which imports this package.
type recordSender struct {
	packets []Packet
	err     error
}

func (s *recordSender) Send(p Packet) error {
	if s.err != nil {
		return NewSendError(p.Dst, s.err)
	}
	s.packets = append(s.packets, p)
	return nil
}

func (s *recordSender) Close() error { return nil }

// testSenders returns Senders with a recording sender for each family.
func testSenders() (Senders, *recordSender, *recordSender) {
	v4, v6 := &recordSender{}, &recordSender{}
	return Senders{V4: v4, V6: v6}, v4, v6
}

// sentPacket returns the one packet that v4 or v6 was given.
func sentPacket(t *testing.T, v4, v6 *recordSender) Packet {
	t.Helper()
	sent := append(append([]Packet{}, v4.packets...), v6.packets...)
	require.Len(t, sent, 1)
	return sent[0]
}

func TestSenders_WriteTCP(t *testing.T) {
	for name, addrs := range familyAddrPorts {
		t.Run(name, func(t *testing.T) {
			seg := TCPSegment{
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
					seg.MD5Sig = &[MD5SigDigestLen]byte{1, 2, 3}
					wantLen += MD5SigOptionLen
				}
				require.NoError(t, senders.WriteTCP(seg))

				p := sentPacket(t, v4, v6)
				sender := v4
				if seg.Dst.Addr().Is6() {
					sender = v6
				}
				assert.Len(t, sender.packets, 1, "sent through the sender of dst's family")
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

func TestSenders_Send(t *testing.T) {
	for name, addrs := range familyAddrPorts {
		t.Run(name, func(t *testing.T) {
			senders, v4, v6 := testSenders()
			p, err := TCPPacket(TCPSegment{
				Src:      netip.MustParseAddrPort(addrs[0]),
				Dst:      netip.MustParseAddrPort(addrs[1]),
				HopLimit: 8,
			})
			require.NoError(t, err)
			require.NoError(t, senders.Send(p))

			assert.Equal(t, p, sentPacket(t, v4, v6))
			sender := v4
			if p.Dst.Is6() {
				sender = v6
			}
			assert.Len(t, sender.packets, 1, "sent through the sender of dst's family")
		})
	}

	t.Run("no sender for the family", func(t *testing.T) {
		p := Packet{
			Src:      netip.MustParseAddr("2001:db8::1"),
			Dst:      netip.MustParseAddr("2001:db8::2"),
			Proto:    6,
			HopLimit: 8,
		}
		v4 := &recordSender{}
		require.ErrorContains(t, Senders{V4: v4}.Send(p), "no ipv6 sender")
		assert.Empty(t, v4.packets)
	})

	t.Run("families differ", func(t *testing.T) {
		senders, v4, v6 := testSenders()
		err := senders.Send(Packet{
			Src:      netip.MustParseAddr("192.0.2.1"),
			Dst:      netip.MustParseAddr("2001:db8::2"),
			HopLimit: 8,
		})
		require.ErrorContains(t, err, "differ in family")
		assert.Empty(t, append(v4.packets, v6.packets...))
	})
}

func TestSenders_WriteUDP(t *testing.T) {
	for name, addrs := range familyAddrPorts {
		t.Run(name, func(t *testing.T) {
			senders, v4, v6 := testSenders()
			d := UDPDatagram{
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
	write := func(s Senders, src, dst netip.AddrPort) []error {
		return []error{
			s.WriteTCP(TCPSegment{Src: src, Dst: dst, HopLimit: 8}),
			s.WriteUDP(UDPDatagram{Src: src, Dst: dst, HopLimit: 8}),
		}
	}

	t.Run("no sender for the family", func(t *testing.T) {
		v4 := &recordSender{}
		for _, err := range write(Senders{V4: v4}, v6src, v6dst) {
			require.ErrorContains(t, err, "no ipv6 sender")
		}
		for _, err := range write(Senders{}, v4src, v4dst) {
			require.ErrorContains(t, err, "no ipv4 sender")
		}
		assert.Empty(t, v4.packets)
	})

	t.Run("families differ", func(t *testing.T) {
		senders, v4, v6 := testSenders()
		for _, err := range write(senders, v4src, v6dst) {
			require.ErrorContains(t, err, "differ in family")
		}
		assert.Empty(t, append(v4.packets, v6.packets...))
	})

	t.Run("send fails", func(t *testing.T) {
		senders, v4, _ := testSenders()
		v4.err = syscall.EPERM
		for _, err := range write(senders, v4src, v4dst) {
			var sendErr *SendError
			require.ErrorAs(t, err, &sendErr)
			assert.Equal(t, KindBlocked, sendErr.Kind)
		}
	})
}
