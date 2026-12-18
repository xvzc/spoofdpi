//go:build windows && amd64

package inject

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"sync"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/packetio/windivert"
	"golang.org/x/sys/windows"
)

// WinDivert on Windows amd64. A send-only handle at the network layer
// injects the packets that marshalIP builds; the Windows stack routes them.
//
//   - The checksum flags of every Address are set, so that WinDivert keeps
//     the transport bytes as built, deliberately wrong checksums included,
//     as the Unix kernel does. WinDivert recomputes a TCP checksum when its
//     flag is 0.
//   - Outbound is set, and Loopback too for a loopback destination: a
//     packet to a local socket is dropped unless it has both.
//   - Impostor is not set, since WinDivert would decrement the TTL of an
//     impostor packet.

// injectPriority is the priority of the send handle, one above the lowest,
// which the capture handles use. WinDivert hands an injected packet to the
// handles of a lower priority only, so spoofdpi's own captures see its fake
// packets while other WinDivert tools, which usually run at priority 0, do
// not.
const injectPriority = -29999

// sendFilter matches nothing: the send handle never receives.
const sendFilter = "false"

// divertHandle is the part of *windivert.Handle that the sender uses.
type divertHandle interface {
	Send(packet []byte, addr *windivert.Address) (int, error)
	Param(p windivert.Param) (uint64, error)
	Close() error
}

// divertOpener opens a WinDivert handle.
type divertOpener func(
	filter string, layer windivert.Layer, priority int16, flags windivert.Flag,
) (divertHandle, error)

// openDivert opens a real handle. It returns a nil interface on error, not
// a typed nil pointer.
func openDivert(
	filter string, layer windivert.Layer, priority int16, flags windivert.Flag,
) (divertHandle, error) {
	h, err := windivert.Open(filter, layer, priority, flags)
	if err != nil {
		return nil, err
	}
	return h, nil
}

// openSender opens the WinDivert handle of a Sender of fam.
func openSender(fam netutil.Family, opts Options) (Sender, error) {
	return openSenderWith(openDivert, fam, opts)
}

func openSenderWith(
	open divertOpener,
	fam netutil.Family,
	opts Options,
) (Sender, error) {
	if fam != netutil.FamilyV4 && fam != netutil.FamilyV6 {
		return nil, fmt.Errorf("open sender: unknown family %v", fam)
	}
	if opts.Control != nil {
		return nil, errors.New("open sender: pinning sockets is not supported on Windows")
	}
	h, err := open(
		sendFilter,
		windivert.LayerNetwork,
		injectPriority,
		windivert.FlagSendOnly,
	)
	if err != nil {
		if errors.Is(err, windivert.ErrNeedsAdmin) {
			return nil, fmt.Errorf("%w: %w", ErrNeedsRoot, err)
		}
		return nil, fmt.Errorf("open WinDivert send handle: %w", err)
	}
	logOpen(opts.Logger, h)
	return &windowsSender{handle: h, fam: fam, ifIdx: uint32(opts.IfIndex)}, nil
}

// logOpen logs what the open found out about WinDivert, to tell the
// setups of bug reports apart.
func logOpen(logger zerolog.Logger, h divertHandle) {
	e := logger.Debug()
	if !e.Enabled() {
		return
	}
	dll, _ := windivert.DLLPath()
	major, majorErr := h.Param(windivert.ParamVersionMajor)
	minor, minorErr := h.Param(windivert.ParamVersionMinor)
	driver := ""
	if majorErr == nil && minorErr == nil {
		driver = fmt.Sprintf("%d.%d", major, minor)
	}
	e.Str("dll", dll).
		Str("driver", driver).
		Str("filter", sendFilter).
		Int("priority", injectPriority).
		Msg("opened WinDivert send handle")
}

// windowsSender sends the packets of one family through a WinDivert handle.
type windowsSender struct {
	fam   netutil.Family
	ifIdx uint32

	// mu serializes Send and Close, so that Send never uses a closed
	// handle.
	mu     sync.Mutex
	handle divertHandle
	closed bool
}

func (s *windowsSender) Send(p Packet) error {
	if err := checkPacket(p, s.fam); err != nil {
		return NewSendError(p.Dst, err)
	}
	// Random and non-zero, as the Unix kernel fills it.
	id := uint16(rand.IntN(0xFFFF) + 1)
	pkt, err := marshalIP(p, id)
	if errors.Is(err, errTooBig) {
		return &SendError{Dst: p.Dst, Kind: KindTooBig, Err: err}
	}
	if err != nil {
		return NewSendError(p.Dst, err)
	}
	addr := s.address(p.Dst)

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return NewSendError(p.Dst, net.ErrClosed)
	}
	if _, err := s.handle.Send(pkt, addr); err != nil {
		return &SendError{Dst: p.Dst, Kind: windowsKindOf(err), Err: err}
	}
	return nil
}

// address returns the WinDivert address of a packet to dst.
func (s *windowsSender) address(dst netip.Addr) *windivert.Address {
	addr := &windivert.Address{}
	addr.SetOutbound(true)
	addr.SetLoopback(dst.IsLoopback())
	addr.SetIPv6(s.fam == netutil.FamilyV6)
	addr.SetIPChecksum(true)
	addr.SetTCPChecksum(true)
	addr.SetUDPChecksum(true)
	addr.SetIfIdx(s.ifIdx)
	return addr
}

func (s *windowsSender) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	return s.handle.Close()
}

// windowsKindOf returns the Kind of the Windows error that err wraps.
func windowsKindOf(err error) Kind {
	var errno windows.Errno
	if !errors.As(err, &errno) {
		return KindOther
	}
	switch errno {
	case windows.ERROR_ACCESS_DENIED:
		return KindBlocked
	case windows.ERROR_NETWORK_UNREACHABLE, windows.ERROR_HOST_UNREACHABLE:
		return KindUnreachable
	case windows.ERROR_NOT_ENOUGH_MEMORY, windows.ERROR_NO_SYSTEM_RESOURCES:
		return KindNoBuffer
	default:
		return KindOther
	}
}
