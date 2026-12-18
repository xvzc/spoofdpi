//go:build windows && amd64

package windivert

import (
	"encoding/binary"
	"unsafe"
)

// Address is WINDIVERT_ADDRESS: what WinDivert tells about a received
// packet, and what it reads about a packet to send. Its zero value is a
// packet of the network layer.
type Address struct {
	// Timestamp is when the packet arrived, on the clock of
	// QueryPerformanceCounter.
	Timestamp int64
	// bits holds the C bitfields, allocated from the least significant
	// bit: Layer:8, Event:8, then one bit each for Sniffed, Outbound,
	// Loopback, Impostor, IPv6, IPChecksum, TCPChecksum and UDPChecksum,
	// then 8 reserved bits.
	bits     uint32
	reserved uint32
	// data is the union of the per-layer data. At the network layer it
	// starts with the UINT32 IfIdx and SubIfIdx.
	data [64]byte
}

// sizeofAddress is the size of WINDIVERT_ADDRESS: INT64 Timestamp, two
// UINT32 words and a 64-byte union that holds UINT64 members, so it is
// 8-byte aligned.
const sizeofAddress = 80

// The assertion fails to compile when the size of Address differs: a
// negative difference overflows uintptr, and a positive one makes an array
// type that is not [0]struct{}.
var _ [0]struct{} = [unsafe.Sizeof(Address{}) - sizeofAddress]struct{}{}

// Positions of the bitfields of Address in bits.
const (
	layerShift  = 0
	eventShift  = 8
	sniffedBit  = 16
	outboundBit = 17
	loopbackBit = 18
	impostorBit = 19
	ipv6Bit     = 20
	ipCsumBit   = 21
	tcpCsumBit  = 22
	udpCsumBit  = 23
)

// Layer is the layer the packet was captured at.
func (a *Address) Layer() Layer { return Layer(uint8(a.bits >> layerShift)) }

// Event is the WINDIVERT_EVENT of the packet; it is 0 for a network packet.
func (a *Address) Event() uint8 { return uint8(a.bits >> eventShift) }

// Sniffed reports whether the packet was sniffed, not diverted.
func (a *Address) Sniffed() bool { return a.bit(sniffedBit) }

// SetSniffed sets whether the packet was sniffed.
func (a *Address) SetSniffed(v bool) { a.setBit(sniffedBit, v) }

// Outbound reports whether the packet is outbound. When sending at the
// network layer, it decides whether the packet is sent out or delivered
// to the host.
func (a *Address) Outbound() bool { return a.bit(outboundBit) }

// SetOutbound sets whether the packet is outbound.
func (a *Address) SetOutbound(v bool) { a.setBit(outboundBit, v) }

// Loopback reports whether the packet is a loopback packet.
func (a *Address) Loopback() bool { return a.bit(loopbackBit) }

// SetLoopback sets whether the packet is a loopback packet.
func (a *Address) SetLoopback(v bool) { a.setBit(loopbackBit, v) }

// Impostor reports whether the packet was injected by a driver instead of
// coming from the network or the Windows stack. WinDivert decrements the
// TTL or hop limit of an impostor packet that it sends.
func (a *Address) Impostor() bool { return a.bit(impostorBit) }

// SetImpostor sets whether the packet is an impostor.
func (a *Address) SetImpostor(v bool) { a.setBit(impostorBit, v) }

// IPv6 reports whether the packet is IPv6.
func (a *Address) IPv6() bool { return a.bit(ipv6Bit) }

// SetIPv6 sets whether the packet is IPv6.
func (a *Address) SetIPv6(v bool) { a.setBit(ipv6Bit, v) }

// IPChecksum reports whether the IPv4 header checksum is valid. WinDivert
// leaves the checksum of a packet to send as it is when the flag is set,
// and may recompute it otherwise.
func (a *Address) IPChecksum() bool { return a.bit(ipCsumBit) }

// SetIPChecksum sets whether the IPv4 header checksum is valid.
func (a *Address) SetIPChecksum(v bool) { a.setBit(ipCsumBit, v) }

// TCPChecksum reports whether the TCP checksum is valid. WinDivert
// leaves the checksum of a packet to send as it is when the flag is set,
// and may recompute it otherwise.
func (a *Address) TCPChecksum() bool { return a.bit(tcpCsumBit) }

// SetTCPChecksum sets whether the TCP checksum is valid.
func (a *Address) SetTCPChecksum(v bool) { a.setBit(tcpCsumBit, v) }

// UDPChecksum reports whether the UDP checksum is valid. WinDivert
// leaves the checksum of a packet to send as it is when the flag is set,
// and may recompute it otherwise.
func (a *Address) UDPChecksum() bool { return a.bit(udpCsumBit) }

// SetUDPChecksum sets whether the UDP checksum is valid.
func (a *Address) SetUDPChecksum(v bool) { a.setBit(udpCsumBit, v) }

// IfIdx is the index of the interface of a network layer packet.
func (a *Address) IfIdx() uint32 { return binary.LittleEndian.Uint32(a.data[0:4]) }

// SetIfIdx sets the index of the interface of a network layer packet.
func (a *Address) SetIfIdx(
	idx uint32,
) {
	binary.LittleEndian.PutUint32(a.data[0:4], idx)
}

// SubIfIdx is the index of the sub-interface of a network layer packet.
func (a *Address) SubIfIdx() uint32 { return binary.LittleEndian.Uint32(a.data[4:8]) }

// SetSubIfIdx sets the index of the sub-interface of a network layer
// packet.
func (a *Address) SetSubIfIdx(idx uint32) {
	binary.LittleEndian.PutUint32(a.data[4:8], idx)
}

func (a *Address) bit(n uint) bool { return a.bits&(1<<n) != 0 }

func (a *Address) setBit(n uint, v bool) {
	if v {
		a.bits |= 1 << n
	} else {
		a.bits &^= 1 << n
	}
}
