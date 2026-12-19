package inject

import (
	"fmt"
	"net/netip"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// MD5SigDigestLen is the length of the digest in a TCP MD5 signature
// option (RFC 2385).
const MD5SigDigestLen = 16

// MD5SigOptionLen is the number of bytes the MD5 signature option adds to
// the TCP header: two NOPs for alignment, then kind 19, length 18 and the
// digest.
const MD5SigOptionLen = 2 + 2 + MD5SigDigestLen

const (
	// tcpOptionKindMD5Sig is the TCP MD5 signature option, which gopacket
	// does not name.
	tcpOptionKindMD5Sig layers.TCPOptionKind = 19
	// md5SigOptionLength is the length field of the MD5 signature option:
	// kind, length and digest.
	md5SigOptionLength = 2 + MD5SigDigestLen
	// fakeWindow is the receive window of every TCP segment built here.
	fakeWindow = 12345
)

// TCPSegment is a TCP segment to build, with the PSH and ACK flags set as
// in an established flow.
type TCPSegment struct {
	// Src and Dst are of the same family.
	Src, Dst netip.AddrPort
	Seq, Ack uint32
	HopLimit uint8
	// MD5Sig, if not nil, is the digest of a TCP MD5 signature option the
	// segment carries.
	MD5Sig  *[MD5SigDigestLen]byte
	Payload []byte
}

// UDPDatagram is a UDP datagram to build.
type UDPDatagram struct {
	// Src and Dst are of the same family.
	Src, Dst netip.AddrPort
	HopLimit uint8
	Payload  []byte
}

// TCPPacket builds the Packet of seg, with its checksum over the
// pseudo-header of seg.Src and seg.Dst.
func TCPPacket(seg TCPSegment) (Packet, error) {
	tcp := &layers.TCP{
		SrcPort: layers.TCPPort(seg.Src.Port()),
		DstPort: layers.TCPPort(seg.Dst.Port()),
		Seq:     seg.Seq,
		Ack:     seg.Ack,
		PSH:     true,
		ACK:     true,
		Window:  fakeWindow,
	}
	if seg.MD5Sig != nil {
		tcp.Options = []layers.TCPOption{
			{OptionType: layers.TCPOptionKindNop},
			{OptionType: layers.TCPOptionKindNop},
			{
				OptionType:   tcpOptionKindMD5Sig,
				OptionLength: md5SigOptionLength,
				OptionData:   seg.MD5Sig[:],
			},
		}
	}
	return build(
		seg.Src.Addr(),
		seg.Dst.Addr(),
		seg.HopLimit,
		layers.IPProtocolTCP,
		tcp,
		seg.Payload,
	)
}

// TCPPacketFrom builds the Packet that carries tcp and payload from src to
// dst, with its checksum over the pseudo-header of src and dst. tcp is a
// header taken from a captured packet, with the sequence number the caller
// set; its ports, flags, window and options are kept. IPv4-mapped
// addresses are unmapped. tcp is not modified.
func TCPPacketFrom(
	src, dst netip.Addr,
	hopLimit uint8,
	tcp *layers.TCP,
	payload []byte,
) (Packet, error) {
	// Serializing sets the checksum, the data offset and the pseudo-header
	// of the layer, which would change the caller's header.
	header := *tcp
	return build(
		src.Unmap(),
		dst.Unmap(),
		hopLimit,
		layers.IPProtocolTCP,
		&header,
		payload,
	)
}

// UDPPacket builds the Packet of d, with its checksum over the
// pseudo-header of d.Src and d.Dst.
func UDPPacket(d UDPDatagram) (Packet, error) {
	udp := &layers.UDP{
		SrcPort: layers.UDPPort(d.Src.Port()),
		DstPort: layers.UDPPort(d.Dst.Port()),
	}
	return build(
		d.Src.Addr(),
		d.Dst.Addr(),
		d.HopLimit,
		layers.IPProtocolUDP,
		udp,
		d.Payload,
	)
}

// transportLayer is a transport header whose checksum covers the IP
// pseudo-header.
type transportLayer interface {
	gopacket.SerializableLayer
	SetNetworkLayerForChecksum(gopacket.NetworkLayer) error
}

// build serializes l4 and payload as the Packet of proto from src to dst,
// with its checksum over their pseudo-header.
func build(
	src, dst netip.Addr,
	hopLimit uint8,
	proto layers.IPProtocol,
	l4 transportLayer,
	payload []byte,
) (Packet, error) {
	if !src.IsValid() || !dst.IsValid() {
		return Packet{}, fmt.Errorf("invalid addresses %v -> %v", src, dst)
	}
	if src.Is4() != dst.Is4() {
		return Packet{}, fmt.Errorf("addresses %v -> %v differ in family", src, dst)
	}

	var network gopacket.NetworkLayer
	if dst.Is4() {
		network = &layers.IPv4{
			SrcIP:    src.AsSlice(),
			DstIP:    dst.AsSlice(),
			Protocol: proto,
		}
	} else {
		network = &layers.IPv6{
			SrcIP:      src.AsSlice(),
			DstIP:      dst.AsSlice(),
			NextHeader: proto,
		}
	}
	if err := l4.SetNetworkLayerForChecksum(network); err != nil {
		return Packet{}, err
	}

	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{ComputeChecksums: true, FixLengths: true}
	if err := gopacket.SerializeLayers(
		buf,
		opts,
		l4,
		gopacket.Payload(payload),
	); err != nil {
		return Packet{}, err
	}

	return Packet{
		Src:      src,
		Dst:      dst,
		Proto:    uint8(proto),
		HopLimit: hopLimit,
		L4:       buf.Bytes(),
	}, nil
}
