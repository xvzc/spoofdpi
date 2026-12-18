//go:build windows && amd64

package windivert

import (
	"fmt"
	"net"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Layer is a WINDIVERT_LAYER: the layer a handle captures and sends at.
type Layer uint32

// LayerNetwork is the network layer: IP packets to and from the host.
const LayerNetwork Layer = 0

// Flag is a WINDIVERT_FLAG_* value that Open takes; flags are or-ed.
type Flag uint64

const (
	// FlagSniff copies packets to the handle instead of diverting them.
	FlagSniff Flag = 0x1
	// FlagDrop drops the matching packets without passing them to the
	// handle.
	FlagDrop Flag = 0x2
	// FlagRecvOnly opens a handle that only receives.
	FlagRecvOnly Flag = 0x4
	// FlagSendOnly opens a handle that only sends.
	FlagSendOnly Flag = 0x8
	// FlagNoInstall fails the open when the driver is not installed yet,
	// instead of installing it.
	FlagNoInstall Flag = 0x10
	// FlagFragments passes IP fragments to the handle instead of
	// reassembling them.
	FlagFragments Flag = 0x20
)

// Param is a WINDIVERT_PARAM: a parameter of a handle.
type Param uint32

const (
	// ParamQueueLength is the most packets the handle queues.
	ParamQueueLength Param = 0
	// ParamQueueTime is how long, in milliseconds, a packet stays queued.
	ParamQueueTime Param = 1
	// ParamQueueSize is the most bytes the handle queues.
	ParamQueueSize Param = 2
	// ParamVersionMajor is the major version of the driver.
	ParamVersionMajor Param = 3
	// ParamVersionMinor is the minor version of the driver.
	ParamVersionMinor Param = 4
)

// ShutdownHow is a WINDIVERT_SHUTDOWN: what Handle.Shutdown stops.
type ShutdownHow uint32

const (
	// ShutdownRecv stops queueing new packets; Recv returns the queued ones
	// and then fails with windows.ERROR_NO_DATA.
	ShutdownRecv ShutdownHow = 0x1
	// ShutdownSend stops sending.
	ShutdownSend ShutdownHow = 0x2
	// ShutdownBoth is ShutdownRecv and ShutdownSend.
	ShutdownBoth ShutdownHow = 0x3
)

// MTUMax is the largest packet WinDivert passes: an IPv6 header and the
// largest payload. A buffer of this size holds any packet Recv returns.
const MTUMax = 40 + 0xFFFF

// Handle is an open WinDivert handle. Shutdown may run while a Recv
// blocks, but Close must not: close a handle only after its last call has
// returned.
type Handle struct {
	dll    *dll
	handle windows.Handle
}

// Open loads WinDivert.dll, if it is not loaded yet, and opens a handle for
// filter at layer with priority and flags. A failure to load or open fails
// with an *OpenError, which wraps ErrUnavailable or ErrNeedsAdmin unless the
// arguments are invalid, also when the driver is not WinDivert 2.2 or a
// later 2.x.
//
// WinDivert.dll is loaded from the directory that SPOOFDPI_WINDIVERT_DIR
// names, which must be an absolute path, or else from the directory of the
// executable. The driver, WinDivert64.sys, must be next to it. The first
// load, and its failure, last for the life of the process: after installing
// the DLL, restart the process.
func Open(filter string, layer Layer, priority int16, flags Flag) (*Handle, error) {
	d, err := defaultDLL()
	if err != nil {
		return nil, err
	}
	cfilter, err := windows.BytePtrFromString(filter)
	if err != nil {
		return nil, fmt.Errorf("windivert: open: %w", err)
	}
	r, _, err := d.open.Call(
		uintptr(unsafe.Pointer(cfilter)),
		uintptr(layer),
		uintptr(priority),
		uintptr(flags),
	)
	if windows.Handle(r) == windows.InvalidHandle {
		return nil, newOpenError(d.path, err)
	}
	h := &Handle{dll: d, handle: windows.Handle(r)}
	if err := h.checkDriverVersion(); err != nil {
		_ = h.Close()
		return nil, newUnavailableError(opOpen, d.path, err, "")
	}
	return h, nil
}

// checkDriverVersion fails unless the driver behind h is WinDivert 2.2 or
// a later 2.x.
func (h *Handle) checkDriverVersion() error {
	major, err := h.param(ParamVersionMajor)
	if err != nil {
		return err
	}
	minor, err := h.param(ParamVersionMinor)
	if err != nil {
		return err
	}
	return checkVersion(major, minor)
}

// Recv blocks until a packet arrives, copies it into packet and its address
// into addr, unless addr is nil, and returns the length of the packet.
// After Shutdown, it returns the queued packets and then fails with
// windows.ERROR_NO_DATA; a packet longer than packet fails with
// windows.ERROR_INSUFFICIENT_BUFFER.
func (h *Handle) Recv(packet []byte, addr *Address) (int, error) {
	var n uint32
	r, _, err := h.dll.recv.Call(
		uintptr(h.handle),
		uintptr(unsafe.Pointer(unsafe.SliceData(packet))),
		uintptr(len(packet)),
		uintptr(unsafe.Pointer(&n)),
		uintptr(unsafe.Pointer(addr)),
	)
	if r == 0 {
		return 0, fmt.Errorf("windivert: recv: %w", err)
	}
	return int(n), nil
}

// Send injects packet, a whole IP packet, as addr describes it, and returns
// the number of bytes sent. It fails with the windows.Errno of WinDivertSend,
// such as windows.ERROR_HOST_UNREACHABLE.
func (h *Handle) Send(packet []byte, addr *Address) (int, error) {
	var n uint32
	r, _, err := h.dll.send.Call(
		uintptr(h.handle),
		uintptr(unsafe.Pointer(unsafe.SliceData(packet))),
		uintptr(len(packet)),
		uintptr(unsafe.Pointer(&n)),
		uintptr(unsafe.Pointer(addr)),
	)
	if r == 0 {
		return 0, fmt.Errorf("windivert: send: %w", err)
	}
	return int(n), nil
}

// Shutdown stops what how names. A Recv blocked on the handle returns
// after ShutdownRecv, so shut a handle down before closing it.
func (h *Handle) Shutdown(how ShutdownHow) error {
	r, _, err := h.dll.shutdown.Call(uintptr(h.handle), uintptr(how))
	if r == 0 {
		return fmt.Errorf("windivert: shutdown: %w", err)
	}
	return nil
}

// Close closes the handle. Call it once, after every other call on the
// handle has returned; a later Close fails with net.ErrClosed. Close does
// not guard against concurrent calls.
func (h *Handle) Close() error {
	if h.handle == windows.InvalidHandle {
		return fmt.Errorf("windivert: close: %w", net.ErrClosed)
	}
	r, _, err := h.dll.close.Call(uintptr(h.handle))
	if r == 0 {
		return fmt.Errorf("windivert: close: %w", err)
	}
	h.handle = windows.InvalidHandle
	return nil
}

// Param returns the value of the parameter p of the handle.
func (h *Handle) Param(p Param) (uint64, error) {
	v, err := h.param(p)
	if err != nil {
		return 0, fmt.Errorf("windivert: %w", err)
	}
	return v, nil
}

// param is Param without the package prefix in its error, for errors that
// an *OpenError wraps.
func (h *Handle) param(p Param) (uint64, error) {
	var v uint64
	r, _, err := h.dll.getParam.Call(
		uintptr(h.handle),
		uintptr(p),
		uintptr(unsafe.Pointer(&v)),
	)
	if r == 0 {
		return 0, fmt.Errorf("get param %d: %w", p, err)
	}
	return v, nil
}

// FilterError is the error of compiling an invalid filter.
type FilterError struct {
	// Msg describes the error, as WinDivert words it.
	Msg string
	// Pos is the byte offset in the filter at which the error was found.
	Pos int
}

func (e *FilterError) Error() string {
	return fmt.Sprintf("windivert: invalid filter at position %d: %s", e.Pos, e.Msg)
}

// CompileFilter checks that filter is valid at layer. It fails with a
// *FilterError for an invalid filter, with the error of loading
// WinDivert.dll, as Open does, when it cannot be loaded, and with a
// windows.Errno when the check fails before it reads the filter. It needs
// neither the driver nor Administrator rights.
func CompileFilter(filter string, layer Layer) error {
	d, err := defaultDLL()
	if err != nil {
		return err
	}
	cfilter, err := windows.BytePtrFromString(filter)
	if err != nil {
		return fmt.Errorf("windivert: compile filter: %w", err)
	}
	var errStr *byte
	var errPos uint32
	// A nil object buffer only checks the filter.
	r, _, callErr := d.compileFilter.Call(
		uintptr(unsafe.Pointer(cfilter)),
		uintptr(layer),
		0,
		0,
		uintptr(unsafe.Pointer(&errStr)),
		uintptr(unsafe.Pointer(&errPos)),
	)
	if r == 0 {
		// Without an error string, the call failed before compiling, such
		// as when it could not allocate memory.
		if errStr == nil {
			return fmt.Errorf("windivert: compile filter: %w", callErr)
		}
		// errStr points to a static string of the DLL.
		return &FilterError{Msg: windows.BytePtrToString(errStr), Pos: int(errPos)}
	}
	return nil
}

// EvalFilter reports whether packet, a whole IP packet that addr
// describes, matches filter. It fails when filter is invalid, when packet
// cannot be parsed as the IP version that addr.IPv6 names, and when
// WinDivert.dll cannot be loaded. It needs neither the driver nor
// Administrator rights.
func EvalFilter(filter string, packet []byte, addr *Address) (bool, error) {
	d, err := defaultDLL()
	if err != nil {
		return false, err
	}
	cfilter, err := windows.BytePtrFromString(filter)
	if err != nil {
		return false, fmt.Errorf("windivert: eval filter: %w", err)
	}
	r, _, err := d.evalFilter.Call(
		uintptr(unsafe.Pointer(cfilter)),
		uintptr(unsafe.Pointer(unsafe.SliceData(packet))),
		uintptr(len(packet)),
		uintptr(unsafe.Pointer(addr)),
	)
	if r != 0 {
		return true, nil
	}
	// WinDivertHelperEvalFilter sets the last error to 0 when the packet
	// does not match, and to the cause when it fails.
	if errno, ok := err.(windows.Errno); ok && errno != 0 {
		return false, fmt.Errorf("windivert: eval filter: %w", errno)
	}
	return false, nil
}
