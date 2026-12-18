// Package capture opens raw packet capture handles and parses captured
// packets.
package capture

import (
	"net"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// Handle is a common interface for AF_PACKET sockets (Linux), BPF devices
// (darwin and FreeBSD) and WinDivert handles (Windows amd64).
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

// NewHandle opens a capture handle on iface, whose reads block until a
// packet arrives. On systems that spoofdpi cannot capture packets on, it
// fails.
//
// On darwin and FreeBSD, it opens a BPF device. On Linux, it opens a raw
// socket using standard syscalls (via x/sys/unix), which ensures
// compatibility across all Linux architectures (including 386/MIPS).
//
// On Windows amd64, it opens a WinDivert handle, which needs Administrator
// rights, and WinDivert.dll and WinDivert64.sys next to the executable or
// in the directory that SPOOFDPI_WINDIVERT_DIR names, as an absolute path.
// It captures IP packets without a link-layer header, and Close is safe
// while ReadPacketData blocks.
func NewHandle(iface *net.Interface) (Handle, error) {
	return newHandle(iface)
}

// NewHandleWithReadTimeout is like NewHandle, but ReadPacketData returns an
// error for which IsReadTimeout is true when no packet arrives within d.
// It fails when d is not positive.
func NewHandleWithReadTimeout(iface *net.Interface, d time.Duration) (Handle, error) {
	return newHandleWithReadTimeout(iface, d)
}

// IsReadTimeout reports whether err is the error ReadPacketData returns
// when the read timeout of a handle from NewHandleWithReadTimeout expires.
// It reports false on systems that spoofdpi cannot capture packets on, where
// no handle opens.
func IsReadTimeout(err error) bool {
	return isReadTimeout(err)
}

type BPFInstruction struct {
	Op uint16
	Jt uint8
	Jf uint8
	K  uint32
}
