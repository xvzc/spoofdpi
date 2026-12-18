package capture

import (
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/xvzc/spoofdpi/internal/packetio/windivert"
)

var _ Handle = (*handle)(nil)

// capturePriority is the WinDivert priority of capture handles, the
// lowest one: they see packets after every other WinDivert handle has
// processed them, the fake packets that spoofdpi injects one priority
// above included.
const capturePriority = -30000

// readerQueueLen is how many captured packets a reader holds for
// ReadPacketData.
const readerQueueLen = 64

// errReadTimeout is the error of a ReadPacketData that times out.
var errReadTimeout = errors.New("capture: read timeout")

// divertHandle is what a capture handle uses of a WinDivert handle.
type divertHandle interface {
	Recv(packet []byte, addr *windivert.Address) (int, error)
	Shutdown(how windivert.ShutdownHow) error
	Close() error
}

// openDivertFunc opens a WinDivert sniff handle for filter.
type openDivertFunc func(filter string) (divertHandle, error)

// openDivert is the openDivertFunc of the handles that newHandle and
// newHandleWithReadTimeout open. Tests replace it.
var openDivert openDivertFunc = openSniffHandle

// openSniffHandle opens a WinDivert handle that copies the packets that
// match filter at the network layer, and only receives.
func openSniffHandle(filter string) (divertHandle, error) {
	h, err := windivert.Open(
		filter,
		windivert.LayerNetwork,
		capturePriority,
		windivert.FlagSniff|windivert.FlagRecvOnly,
	)
	if err != nil {
		return nil, err // untyped nil, so the interface is nil
	}
	return h, nil
}

// handle captures the packets of one interface with WinDivert. A reader
// goroutine receives from the current WinDivert handle; SetFilter replaces
// the WinDivert handle and its reader.
//
// mu guards reader and its errReported, and orders the stop of a reader
// with its removal from reader. Close holds it while it closes the
// WinDivert handles, so that a second Close waits for the first; SetFilter
// holds it only to swap readers, and ReadPacketData only to fetch the
// current one, so Close is safe while a read is blocked.
type handle struct {
	open        openDivertFunc
	ifIdx       uint32
	loopback    bool
	readTimeout time.Duration

	mu sync.Mutex
	// reader is nil once the handle is closed.
	reader *divertReader
	// replaced counts the readers that SetFilter has replaced and not yet
	// closed the WinDivert handle of; Close waits for them.
	replaced sync.WaitGroup
}

// capturedPacket is a packet that a reader received.
type capturedPacket struct {
	data []byte
	ci   gopacket.CaptureInfo
}

// divertReader receives the packets of one WinDivert handle in its own
// goroutine, as Recv blocks, and owns that handle.
type divertReader struct {
	divert  divertHandle
	packets chan capturedPacket
	// stop is closed when the handle no longer reads from this reader.
	stop chan struct{}
	// done is closed when the goroutine has returned; err is then the
	// error that ended it.
	done chan struct{}
	err  error
	// errReported is set once ReadPacketData has returned err.
	errReported bool
}

// newHandle opens a capture handle on iface whose reads block until a
// packet arrives.
func newHandle(iface *net.Interface) (Handle, error) {
	h, err := openHandle(iface, 0, openDivert)
	if err != nil {
		// Return an untyped nil: a nil *handle stored in a Handle is not
		// equal to nil.
		return nil, err
	}
	return h, nil
}

// newHandleWithReadTimeout is like newHandle, but ReadPacketData times out
// after d, which must be positive.
func newHandleWithReadTimeout(iface *net.Interface, d time.Duration) (Handle, error) {
	if d <= 0 {
		return nil, fmt.Errorf("read timeout must be positive, got %v", d)
	}
	h, err := openHandle(iface, d, openDivert)
	if err != nil {
		return nil, err // untyped nil, as in newHandle
	}
	return h, nil
}

// openHandle opens a capture handle on iface with open; readTimeout 0
// means reads block until a packet arrives. Its first WinDivert handle
// matches no packet: opening it reports the errors of loading WinDivert,
// of its driver and of missing Administrator rights now rather than at
// SetFilter.
func openHandle(
	iface *net.Interface,
	readTimeout time.Duration,
	open openDivertFunc,
) (*handle, error) {
	if iface == nil {
		return nil, errors.New("open capture handle: no interface")
	}
	if iface.Index <= 0 {
		return nil, fmt.Errorf(
			"open capture handle on %s: invalid interface index %d",
			iface.Name, iface.Index,
		)
	}
	divert, err := open("false")
	if err != nil {
		return nil, fmt.Errorf("open capture handle on %s: %w", iface.Name, err)
	}
	return &handle{
		open:        open,
		ifIdx:       uint32(iface.Index),
		loopback:    iface.Flags&net.FlagLoopback != 0,
		readTimeout: readTimeout,
		reader:      startReader(divert),
	}, nil
}

// startReader starts a reader of divert.
func startReader(divert divertHandle) *divertReader {
	r := &divertReader{
		divert:  divert,
		packets: make(chan capturedPacket, readerQueueLen),
		stop:    make(chan struct{}),
		done:    make(chan struct{}),
	}
	go r.run()
	return r
}

// run receives packets until Recv fails, which it does after a shutdown,
// or until the reader is stopped.
func (r *divertReader) run() {
	defer close(r.done)
	buf := make([]byte, windivert.MTUMax)
	var addr windivert.Address
	for {
		n, err := r.divert.Recv(buf, &addr)
		if err != nil {
			r.err = err
			return
		}
		// A stopped reader drops the packet and returns: while the queue
		// has room, the send below could win and Recv run again.
		select {
		case <-r.stop:
			return
		default:
		}
		p := capturedPacket{
			data: slices.Clone(buf[:n]),
			ci: gopacket.CaptureInfo{
				Timestamp:      time.Now(),
				CaptureLength:  n,
				Length:         n,
				InterfaceIndex: int(addr.IfIdx()),
			},
		}
		select {
		case r.packets <- p:
		case <-r.stop:
			return
		}
	}
}

// closeDivert closes the WinDivert handle of r, whose stop is closed,
// which must not be closed while Recv may still run on it: the shutdown
// ends a blocked Recv, and the handle is closed only after the goroutine
// has returned. When the shutdown fails, a Recv may block until the next
// packet, so the handle is closed in the background once the goroutine
// returns, rather than waited for.
func (r *divertReader) closeDivert() {
	if err := r.divert.Shutdown(windivert.ShutdownBoth); err != nil {
		go func() {
			<-r.done
			_ = r.divert.Close()
		}()
		return
	}
	<-r.done
	_ = r.divert.Close()
}

// ReadPacketData returns the next packet captured. A read that times out
// fails with an error for which IsReadTimeout is true; a handle that is
// closed returns io.EOF. When WinDivert fails to receive, one read returns
// that error and later ones io.EOF, as on a closed handle, until SetFilter
// opens a new WinDivert handle. When SetFilter replaces the filter during
// a read, the read goes on with the new filter, within the same timeout.
func (h *handle) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	var timeout <-chan time.Time
	if h.readTimeout > 0 {
		t := time.NewTimer(h.readTimeout)
		defer t.Stop()
		timeout = t.C
	}
	for {
		h.mu.Lock()
		r := h.reader
		h.mu.Unlock()
		if r == nil {
			return nil, gopacket.CaptureInfo{}, io.EOF
		}
		select {
		case p := <-r.packets:
			return p.data, p.ci, nil
		case <-r.stop:
			// The reader was replaced or the handle closed.
			continue
		case <-r.done:
			select {
			case <-r.stop:
				continue
			case p := <-r.packets:
				return p.data, p.ci, nil
			default:
			}
			return nil, gopacket.CaptureInfo{}, h.readerError(r)
		case <-timeout:
			return nil, gopacket.CaptureInfo{}, errReadTimeout
		}
	}
}

// readerError returns the error that ended r, the first time it is asked
// for r, and io.EOF after that, so that a gopacket.PacketSource stops
// rather than retries.
func (h *handle) readerError(r *divertReader) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if r.errReported {
		return io.EOF
	}
	r.errReported = true
	return fmt.Errorf("capture: %w", r.err)
}

// SetFilter opens a WinDivert handle for f on the interface of h, and
// replaces the current one with it. A filter that does not build or open
// leaves the previous one. The packets that the previous handle captured
// and ReadPacketData has not returned are dropped.
func (h *handle) SetFilter(f Filter) error {
	filter, err := f.WinDivert()
	if err != nil {
		return err
	}
	// The open runs without mu, which a read needs when a reader stops.
	divert, err := h.open(winDivertOnInterface(filter, h.ifIdx, h.loopback))
	if err != nil {
		return fmt.Errorf("set capture filter: %w", err)
	}
	h.mu.Lock()
	old := h.reader
	if old == nil {
		h.mu.Unlock()
		// No Recv has run on the new handle.
		_ = divert.Close()
		return errors.New("set capture filter: handle is closed")
	}
	h.reader = startReader(divert)
	// The stop is closed with the swap, so that a read of old goes on with
	// the new reader rather than report the error that ended old.
	close(old.stop)
	h.replaced.Add(1)
	h.mu.Unlock()
	old.closeDivert()
	h.replaced.Done()
	return nil
}

// LinkType returns layers.LinkTypeRaw: WinDivert captures IP packets
// without a link-layer header.
func (h *handle) LinkType() layers.LinkType {
	return layers.LinkTypeRaw
}

// Close stops the reader and closes the WinDivert handle, and waits for
// a concurrent SetFilter to close the handle it replaced. A WinDivert
// handle whose shutdown failed is closed later, once its Recv returns. A
// blocked ReadPacketData returns io.EOF. Close does nothing on a handle
// already closed.
func (h *handle) Close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.reader == nil {
		return
	}
	r := h.reader
	h.reader = nil
	close(r.stop)
	r.closeDivert()
	h.replaced.Wait()
}

// isReadTimeout reports whether err is a read timeout.
func isReadTimeout(err error) bool {
	return errors.Is(err, errReadTimeout)
}
