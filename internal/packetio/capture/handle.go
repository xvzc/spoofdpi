// Package capture opens raw packet capture handles and parses captured
// packets.
package capture

import (
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// Handle is a common interface for both AF_PACKET (Linux) and BPF devices
// (darwin and FreeBSD).
type Handle interface {
	// ReadPacketData reads the next packet from the wire.
	ReadPacketData() (data []byte, ci gopacket.CaptureInfo, err error)

	// SetFilter replaces the filter of the handle with f. A filter that
	// cannot be built for the handle leaves the previous one; a failure to
	// install it may not.
	SetFilter(f Filter) error

	LinkType() layers.LinkType

	// Close closes the handle.
	Close()
}

type BPFInstruction struct {
	Op uint16
	Jt uint8
	Jf uint8
	K  uint32
}
