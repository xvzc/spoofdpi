package desync

import (
	"context"
	"math/rand/v2"
	"net"
	"net/netip"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/packetio/inject"
)

// TestSenders_SendMatchesInjectBuilders checks that inject.TCPPacket and
// inject.UDPPacket build the same packets as TCPWriter and UDPWriter.
func TestSenders_SendMatchesInjectBuilders(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	edges := []uint32{0, 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFE, 0xFFFFFFFF}
	u32 := func() uint32 {
		if rng.IntN(4) == 0 {
			return edges[rng.IntN(len(edges))]
		}
		return rng.Uint32()
	}
	randIP := func(n int) net.IP {
		ip := make(net.IP, n)
		for i := range ip {
			ip[i] = byte(rng.Uint32())
		}
		return ip
	}
	// addrs returns the source and destination the old writers get, in
	// one of the forms they accept.
	addrs := func() (net.IP, net.IP) {
		switch rng.IntN(4) {
		case 0:
			return randIP(4), randIP(4)
		case 1:
			return randIP(16), randIP(16)
		case 2:
			return randIP(4).To16(), randIP(4)
		default:
			return randIP(4), randIP(4).To16()
		}
	}
	unmapped := func(ip net.IP, port int) netip.AddrPort {
		a, ok := netip.AddrFromSlice(ip)
		require.True(t, ok)
		return netip.AddrPortFrom(a.Unmap(), uint16(port))
	}

	for i := range 10000 {
		srcIP, dstIP := addrs()
		srcPort, dstPort := rng.IntN(1<<16), rng.IntN(1<<16)
		ttl := uint8(1 + rng.IntN(255))
		payload := randIP(rng.IntN(1501))
		senders, v4, v6 := testSenders()
		src, dst := unmapped(srcIP, srcPort), unmapped(dstIP, dstPort)

		var want inject.Packet
		var err error
		switch kind := rng.IntN(3); kind {
		case 0, 1:
			fake := TCPFake{
				SeqAck:    SeqAck{Seq: u32(), Ack: u32()},
				BadMD5Sig: kind == 1,
			}
			_, err = NewTCPWriter(zerolog.Nop(), senders).WriteCraftedPacketWithSeq(
				context.Background(),
				&net.TCPAddr{IP: srcIP, Port: srcPort},
				&net.TCPAddr{IP: dstIP, Port: dstPort},
				ttl,
				payload,
				fake,
			)
			require.NoError(t, err, "case %d", i)
			want = sentPacket(t, v4, v6)
			seg := inject.TCPSegment{
				Src:      src,
				Dst:      dst,
				Seq:      fake.Seq,
				Ack:      fake.Ack,
				HopLimit: ttl,
				Payload:  payload,
			}
			if fake.BadMD5Sig {
				// The digest is random, so the one the old writer drew is
				// given to the builder.
				var digest [inject.MD5SigDigestLen]byte
				copy(digest[:], want.L4[24:40])
				seg.MD5Sig = &digest
			}
			got, err := inject.TCPPacket(seg)
			require.NoError(t, err, "case %d", i)
			require.Equal(t, want, got, "case %d: %+v", i, seg)
		default:
			_, err = NewUDPWriter(zerolog.Nop(), senders).WriteCraftedPacket(
				context.Background(),
				&net.UDPAddr{IP: srcIP, Port: srcPort},
				&net.UDPAddr{IP: dstIP, Port: dstPort},
				ttl,
				payload,
			)
			require.NoError(t, err, "case %d", i)
			want = sentPacket(t, v4, v6)
			d := inject.UDPDatagram{Src: src, Dst: dst, HopLimit: ttl, Payload: payload}
			got, err := inject.UDPPacket(d)
			require.NoError(t, err, "case %d", i)
			require.Equal(t, want, got, "case %d: %+v", i, d)
		}
	}
}
