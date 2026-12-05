package capture

import (
	"errors"
	"fmt"
	"net"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/xvzc/spoofdpi/internal/netutil"
)

// errAlreadyStarted is returned by a start of a Live that already
// captures.
var errAlreadyStarted = errors.New("capture already started")

// Live is a capture handle that runs one capture in the background: it
// installs the filter of one kind of packet, reads the packets that pass
// it, and hands each one that parses as that kind to a callback. The
// filter and the parser of a kind always go together, so the callback
// only sees the packets the filter was meant for.
//
// A Live starts at most once. A start that fails leaves it open and
// unstarted, so it can be started again, for example with fewer address
// families. A started capture runs until the process ends: Live cannot
// stop it, and its handle stays open. A Live is not safe for concurrent
// use.
type Live struct {
	handle Handle
	// started is set once a capture runs on handle.
	started bool
}

// OpenLive opens a capture handle on iface for a Live. Its error is the
// one of the handle, which does not name iface.
func OpenLive(iface *net.Interface) (*Live, error) {
	return openLive(iface, NewHandle)
}

// openLive is OpenLive with the handle that open opens on iface.
func openLive(
	iface *net.Interface,
	open func(*net.Interface) (Handle, error),
) (*Live, error) {
	h, err := open(iface)
	if err != nil {
		return nil, err
	}
	return &Live{handle: h}, nil
}

// StartSynAcks starts capturing the TCP SYN/ACKs of the address families
// in fams: it installs SynAckFilter and calls fn with every packet that
// ParseSynAck accepts, in a background goroutine. fn runs on the goroutine
// that reads the handle, one packet at a time, and must not block: packets
// that arrive meanwhile wait in the handle's buffer, and are lost once it
// fills.
//
// StartSynAcks fails, without reading, if the filter cannot be built, in
// which case the error wraps ErrUnsupportedLinkType for a link type the
// filter does not support, or installed: the handle would then pass every
// packet up. The Live then stays open and can be started again. It also
// fails, without changing the running capture, if l already captures.
func (l *Live) StartSynAcks(fams netutil.FamilySet, fn func(SynAck)) error {
	return startLive(l, "SYN/ACK", fams, SynAckFilter, ParseSynAck, fn)
}

// StartUDP is like StartSynAcks for the UDP packets of the address
// families in fams, with UDPFilter and ParseUDP.
func (l *Live) StartUDP(fams netutil.FamilySet, fn func(UDPPacket)) error {
	return startLive(l, "UDP", fams, UDPFilter, ParseUDP, fn)
}

// Close closes the handle of a Live that has not started, or whose starts
// failed. It must not be called on a Live that captures: the capture
// goroutine would read a closed handle.
func (l *Live) Close() {
	l.handle.Close()
}

// startLive starts on l the capture of the packets of fams that filter
// accepts, and calls fn with each one that parse accepts. kind names the
// packets in the errors.
func startLive[P any](
	l *Live,
	kind string,
	fams netutil.FamilySet,
	filter func(layers.LinkType, netutil.FamilySet) ([]BPFInstruction, error),
	parse func(gopacket.Packet) (P, bool),
	fn func(P),
) error {
	if l.started {
		return errAlreadyStarted
	}

	// Detaching fails on a Linux socket that has no filter yet (ENOENT),
	// and attaching a filter replaces any previous one, so a failed clear
	// is harmless. Clearing first also drops the filter of a failed start.
	_ = l.handle.ClearBPF()
	prog, err := filter(l.handle.LinkType(), fams)
	if err != nil {
		return fmt.Errorf("build %s capture filter: %w", kind, err)
	}
	if err := l.handle.SetBPFRawInstructionFilter(prog); err != nil {
		return fmt.Errorf("set %s capture filter: %w", kind, err)
	}
	l.started = true

	packets := gopacket.NewPacketSource(l.handle, l.handle.LinkType()).Packets()
	go func() {
		for p := range packets {
			if v, ok := parse(p); ok {
				fn(v)
			}
		}
	}()
	return nil
}
