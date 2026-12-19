package intercept

import (
	"context"
	"net"
	"net/netip"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/packetio/capture"
)

// synAckCapture has the method set of desync.SynAckCapture, which this
// package must not import.
type synAckCapture interface {
	StartSynAcks(fams netutil.FamilySet, fn func(capture.SynAck)) error
	Close()
}

var _ synAckCapture = (*Interceptor)(nil)

// fakePacket is one packet a fakePump hands to the dispatch.
type fakePacket struct {
	data    []byte
	inbound bool
}

// fakePump hands its packets to the dispatch in run, and records the
// verdicts.
type fakePump struct {
	packets  []fakePacket
	verdicts []Verdict
	closes   int
}

func (f *fakePump) run(
	_ context.Context,
	fn func(data []byte, inbound bool) Verdict,
) error {
	for _, p := range f.packets {
		f.verdicts = append(f.verdicts, fn(p.data, p.inbound))
	}
	return nil
}

func (f *fakePump) close() error {
	f.closes++
	return nil
}

func (f *fakePump) String() string { return "fake" }

// openFake returns an Interceptor open on a fakePump of packets.
func openFake(packets ...fakePacket) (*Interceptor, *fakePump) {
	p := &fakePump{packets: packets}
	i := New(Options{Port: DefaultPort, QueueNum: DefaultQueueNum})
	i.pump = p
	return i, p
}

// ipPacket serializes an IPv4 or IPv6 packet, by src's family, from src to
// dst with hopLimit, carrying tcp and payload.
func ipPacket(
	t *testing.T,
	src, dst netip.AddrPort,
	hopLimit uint8,
	tcp layers.TCP,
	payload []byte,
) []byte {
	t.Helper()
	tcp.SrcPort = layers.TCPPort(src.Port())
	tcp.DstPort = layers.TCPPort(dst.Port())
	if tcp.Window == 0 {
		tcp.Window = 1024
	}
	var ip gopacket.NetworkLayer
	if src.Addr().Is4() {
		ip = &layers.IPv4{
			Version:  4,
			TTL:      hopLimit,
			Protocol: layers.IPProtocolTCP,
			SrcIP:    src.Addr().AsSlice(),
			DstIP:    dst.Addr().AsSlice(),
		}
	} else {
		ip = &layers.IPv6{
			Version:    6,
			HopLimit:   hopLimit,
			NextHeader: layers.IPProtocolTCP,
			SrcIP:      src.Addr().AsSlice(),
			DstIP:      dst.Addr().AsSlice(),
		}
	}
	require.NoError(t, tcp.SetNetworkLayerForChecksum(ip))
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	require.NoError(t, gopacket.SerializeLayers(buf, opts,
		ip.(gopacket.SerializableLayer), &tcp, gopacket.Payload(payload)))
	return buf.Bytes()
}

// rawPacket serializes an IP packet of layers ls without checksums.
func rawPacket(t *testing.T, ls ...gopacket.SerializableLayer) []byte {
	t.Helper()
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true}
	require.NoError(t, gopacket.SerializeLayers(buf, opts, ls...))
	return buf.Bytes()
}

var (
	client4 = netip.MustParseAddrPort("192.0.2.1:40000")
	server4 = netip.MustParseAddrPort("203.0.113.9:443")
	client6 = netip.MustParseAddrPort("[2001:db8::1]:40000")
	server6 = netip.MustParseAddrPort("[2001:db8::9]:443")
)

func TestInterceptor_Run(t *testing.T) {
	synAck := layers.TCP{SYN: true, ACK: true, Seq: 100, Ack: 200}
	data := layers.TCP{PSH: true, ACK: true, Seq: 201, Ack: 101}
	both := netutil.NewFamilySet(netutil.FamilyV4, netutil.FamilyV6)

	t.Run("a SYN/ACK of a stored family goes to fn", func(t *testing.T) {
		i, p := openFake(
			fakePacket{data: ipPacket(t, server4, client4, 50, synAck, nil), inbound: true},
			fakePacket{data: ipPacket(t, server6, client6, 51, synAck, nil), inbound: true},
		)
		var got []capture.SynAck
		require.NoError(t, i.StartSynAcks(both, func(sa capture.SynAck) {
			got = append(got, sa)
		}))
		handled := 0
		require.NoError(t, i.Run(context.Background(), func(TCPPacket) Verdict {
			handled++
			return Drop
		}))

		assert.Equal(t, []Verdict{Accept, Accept}, p.verdicts)
		assert.Zero(t, handled, "inbound packets never go to the handler")
		require.Len(t, got, 2)
		assert.Equal(t, capture.SynAck{
			Src:     net.IP(server4.Addr().AsSlice()),
			Dst:     net.IP(client4.Addr().AsSlice()),
			SrcPort: 443,
			DstPort: 40000,
			Seq:     100,
			Ack:     200,
			TTLLeft: 50,
		}, got[0])
		assert.Equal(t, uint8(51), got[1].TTLLeft)
	})

	t.Run("a SYN/ACK of another family is accepted only", func(t *testing.T) {
		i, p := openFake(
			fakePacket{data: ipPacket(t, server6, client6, 51, synAck, nil), inbound: true},
		)
		called := false
		require.NoError(t, i.StartSynAcks(
			netutil.NewFamilySet(netutil.FamilyV4),
			func(capture.SynAck) { called = true },
		))
		require.NoError(t, i.Run(context.Background(), nil))
		assert.Equal(t, []Verdict{Accept}, p.verdicts)
		assert.False(t, called)
	})

	t.Run("inbound packets other than SYN/ACKs are accepted only", func(t *testing.T) {
		i, p := openFake(
			fakePacket{data: ipPacket(t, server4, client4, 50, data, nil), inbound: true},
			fakePacket{data: ipPacket(t, client4, client4, 50, synAck, nil), inbound: true},
		)
		called := false
		require.NoError(t, i.StartSynAcks(both, func(capture.SynAck) { called = true }))
		require.NoError(t, i.Run(context.Background(), nil))
		assert.Equal(t, []Verdict{Accept, Accept}, p.verdicts)
		assert.False(t, called)
	})

	t.Run("a SYN/ACK before StartSynAcks is accepted", func(t *testing.T) {
		i, p := openFake(
			fakePacket{data: ipPacket(t, server4, client4, 50, synAck, nil), inbound: true},
		)
		require.NoError(t, i.Run(context.Background(), nil))
		assert.Equal(t, []Verdict{Accept}, p.verdicts)
	})

	t.Run("outbound packets go to the handler", func(t *testing.T) {
		mappedClient := netip.AddrPortFrom(
			netip.AddrFrom16(client4.Addr().As16()), client4.Port())
		mappedServer := netip.AddrPortFrom(
			netip.AddrFrom16(server4.Addr().As16()), server4.Port())
		i, p := openFake(
			fakePacket{data: ipPacket(t, client4, server4, 64, data, []byte("hello"))},
			fakePacket{data: ipPacket(t, client6, server6, 63, data, nil)},
			fakePacket{data: ipPacket(t, mappedClient, mappedServer, 62, data, nil)},
		)
		var got []TCPPacket
		require.NoError(t, i.Run(context.Background(), func(pkt TCPPacket) Verdict {
			got = append(got, pkt)
			if len(got) == 1 {
				return Drop
			}
			return Accept
		}))

		assert.Equal(t, []Verdict{Drop, Accept, Accept}, p.verdicts)
		require.Len(t, got, 3)
		assert.Equal(t, client4, got[0].Src)
		assert.Equal(t, server4, got[0].Dst)
		assert.Equal(t, uint8(64), got[0].HopLimit)
		assert.Equal(t, uint32(201), got[0].TCP.Seq)
		assert.Equal(t, []byte("hello"), got[0].TCP.Payload)
		assert.Equal(t, client6, got[1].Src)
		assert.Equal(t, uint8(63), got[1].HopLimit)
		assert.Equal(t, client4, got[2].Src, "an IPv4-mapped address is unmapped")
		assert.Equal(t, server4, got[2].Dst)
	})

	t.Run("a packet is decoded with a copy", func(t *testing.T) {
		raw := ipPacket(t, client4, server4, 64, data, []byte("hello"))
		i, _ := openFake(fakePacket{data: raw})
		var got TCPPacket
		require.NoError(t, i.Run(context.Background(), func(pkt TCPPacket) Verdict {
			got = pkt
			return Accept
		}))
		clear(raw)
		assert.Equal(t, []byte("hello"), got.TCP.Payload)
	})

	t.Run("outbound packets without a handler are accepted", func(t *testing.T) {
		i, p := openFake(fakePacket{data: ipPacket(t, client4, server4, 64, data, nil)})
		require.NoError(t, i.Run(context.Background(), nil))
		assert.Equal(t, []Verdict{Accept}, p.verdicts)
	})

	t.Run("packets without a TCP layer are accepted", func(t *testing.T) {
		fragment := rawPacket(t,
			&layers.IPv4{
				Version:    4,
				TTL:        64,
				Protocol:   layers.IPProtocolTCP,
				FragOffset: 100,
				SrcIP:      client4.Addr().AsSlice(),
				DstIP:      server4.Addr().AsSlice(),
			},
			gopacket.Payload(make([]byte, 40)),
		)
		unknownHeader := rawPacket(t,
			&layers.IPv6{
				Version:    6,
				HopLimit:   64,
				NextHeader: layers.IPProtocol(253), // for experimentation
				SrcIP:      client6.Addr().AsSlice(),
				DstIP:      server6.Addr().AsSlice(),
			},
			gopacket.Payload(make([]byte, 40)),
		)
		i, p := openFake(
			fakePacket{data: fragment},
			fakePacket{data: unknownHeader},
			fakePacket{data: []byte{0x00, 0x01, 0x02}},
			fakePacket{data: nil},
			fakePacket{data: []byte{0x45}, inbound: true},
		)
		handled := 0
		require.NoError(t, i.Run(context.Background(), func(TCPPacket) Verdict {
			handled++
			return Drop
		}))
		assert.Equal(t, []Verdict{Accept, Accept, Accept, Accept, Accept}, p.verdicts)
		assert.Zero(t, handled)
	})

	t.Run("not open", func(t *testing.T) {
		i := New(Options{})
		assert.ErrorIs(t, i.Run(context.Background(), nil), errNotOpen)
	})
}

func TestInterceptor_StartSynAcks(t *testing.T) {
	i := New(Options{})
	fams := netutil.NewFamilySet(netutil.FamilyV4)
	require.NoError(t, i.StartSynAcks(fams, func(capture.SynAck) {}))
	assert.ErrorIs(t, i.StartSynAcks(fams, func(capture.SynAck) {}), errSynAckStarted)
}

func TestInterceptor_Open(t *testing.T) {
	i, p := openFake()
	assert.ErrorIs(t, i.Open(), errAlreadyOpen)
	assert.Same(t, p, i.pump, "a failed Open keeps the open pump")
}

func TestInterceptor_Close(t *testing.T) {
	i, p := openFake()
	i.Close()
	i.Close()
	assert.Equal(t, 1, p.closes)
	assert.ErrorIs(t, i.Run(context.Background(), nil), errNotOpen)

	assert.NotPanics(t, New(Options{}).Close, "closed")
}

func TestInterceptor_String(t *testing.T) {
	i, _ := openFake()
	assert.Equal(t, "fake", i.String())
	i.Close()
	assert.Equal(t, "interceptor (closed)", i.String())
}
