//go:build windows && amd64

package inject

import (
	"errors"
	"fmt"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// errTooBig is the error of a packet whose L4 does not fit the length field
// of its IP header.
var errTooBig = errors.New("packet too big")

// Largest L4 of an IPv4 packet, whose total length field counts the 20-byte
// header, and of an IPv6 packet, whose payload length field does not count
// the header. Neither sends jumbograms.
const (
	maxL4V4 = 0xFFFF - 20
	maxL4V6 = 0xFFFF
)

// marshalIP returns the IP packet of p, with the header the Unix raw
// sockets put on the wire, and p.L4 verbatim after it.
//
//   - IPv4: no options, TOS 0, ID id, no DF or MF, offset 0, and a computed
//     header checksum.
//   - IPv6: traffic class 0, flow label 0, and id unused.
//
// It fails with errTooBig when p.L4 does not fit the length field.
func marshalIP(p Packet, id uint16) ([]byte, error) {
	if len(p.L4) > maxL4V6 || (p.Src.Is4() && len(p.L4) > maxL4V4) {
		return nil, fmt.Errorf(
			"marshal IP packet: %w: %d bytes of L4",
			errTooBig,
			len(p.L4),
		)
	}
	var ip gopacket.SerializableLayer
	if p.Src.Is4() {
		ip = &layers.IPv4{
			Version:  4,
			IHL:      5,
			Id:       id,
			TTL:      p.HopLimit,
			Protocol: layers.IPProtocol(p.Proto),
			SrcIP:    p.Src.AsSlice(),
			DstIP:    p.Dst.AsSlice(),
		}
	} else {
		ip = &layers.IPv6{
			Version:    6,
			NextHeader: layers.IPProtocol(p.Proto),
			HopLimit:   p.HopLimit,
			SrcIP:      p.Src.AsSlice(),
			DstIP:      p.Dst.AsSlice(),
		}
	}
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(
		buf,
		opts,
		ip,
		gopacket.Payload(p.L4),
	); err != nil {
		return nil, fmt.Errorf("marshal IP packet: %w", err)
	}
	return buf.Bytes(), nil
}
