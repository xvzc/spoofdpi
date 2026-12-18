//go:build darwin || freebsd

package capture

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"runtime"
	"slices"
	"sync"
	"time"
	"unsafe"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"golang.org/x/sys/unix"
)

var _ Handle = (*handle)(nil)

// snapLen is the most bytes of a packet a handle captures.
const snapLen = 3200

// bpfBufferSize is the size of the kernel buffer a handle asks for at
// least, as libpcap does. A smaller one is used when the kernel cannot
// give it.
const bpfBufferSize = 524288

// handle captures packets with a BPF device (/dev/bpf).
//
// ReadPacketData holds mu while it waits in read(2), so Close waits for a
// read in progress to return: with a read timeout, at most the timeout;
// without one, until a packet arrives.
type handle struct {
	mu      sync.Mutex
	fd      int
	ifIndex int
	dlt     layers.LinkType
	// timeout is set when reads time out, so an empty read is a timeout.
	timeout bool
	// buf receives the records of a read; its length is the buffer
	// length of the device, which read(2) on a BPF device requires.
	buf []byte
	// pending is the part of buf not yet returned by ReadPacketData.
	pending []byte
}

// bpfIfreq is struct ifreq with only ifr_name, which BIOCSETIF reads.
type bpfIfreq struct {
	Name [unix.IFNAMSIZ]byte
	_    [16]byte
}

// newHandle opens a BPF device on iface whose reads block until a packet
// arrives.
func newHandle(iface *net.Interface) (Handle, error) {
	h, err := openHandle(iface, 0)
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
	h, err := openHandle(iface, d)
	if err != nil {
		return nil, err // untyped nil, as in newHandle
	}
	return h, nil
}

// openHandle opens a BPF device on iface; readTimeout 0 means reads block
// until a packet arrives.
func openHandle(iface *net.Interface, readTimeout time.Duration) (*handle, error) {
	if iface == nil {
		return nil, errors.New("open capture handle: no interface")
	}
	var ifr bpfIfreq
	if iface.Name == "" || len(iface.Name) >= unix.IFNAMSIZ {
		return nil, fmt.Errorf("open capture handle: invalid interface name %q", iface.Name)
	}
	copy(ifr.Name[:], iface.Name)

	fd, err := openBPFDevice()
	if err != nil {
		return nil, fmt.Errorf("open capture handle on %s: %w", iface.Name, err)
	}
	h, err := setUpBPFDevice(fd, &ifr, readTimeout)
	if err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("open capture handle on %s: %w", iface.Name, err)
	}
	h.ifIndex = iface.Index
	return h, nil
}

// openBPFDevice opens the cloning device /dev/bpf, or else the first of
// /dev/bpf0, /dev/bpf1, ... that is not busy.
func openBPFDevice() (int, error) {
	const cloning = "/dev/bpf"
	fd, err := openBPFPath(cloning)
	if err == nil {
		return fd, nil
	}
	if !errors.Is(err, unix.ENOENT) {
		return -1, bpfOpenError(cloning, err)
	}
	for n := 0; ; n++ {
		path := fmt.Sprintf("/dev/bpf%d", n)
		fd, err := openBPFPath(path)
		switch {
		case err == nil:
			return fd, nil
		case errors.Is(err, unix.EBUSY):
			continue
		case errors.Is(err, unix.ENOENT) && n == 0:
			return -1, fmt.Errorf("no BPF device: open %s: %w", path, err)
		case errors.Is(err, unix.ENOENT):
			return -1, fmt.Errorf(
				"all BPF devices are busy (/dev/bpf0 to /dev/bpf%d): open %s: %w",
				n-1, path, err,
			)
		default:
			return -1, bpfOpenError(path, err)
		}
	}
}

// openBPFPath opens the BPF device path for reading and writing, or for
// reading only when the user may not write it: a handle only reads.
func openBPFPath(path string) (int, error) {
	fd, err := unix.Open(path, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.EACCES) {
		fd, err = unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	}
	return fd, err
}

// bpfOpenError is the error of a failed open of the BPF device path.
func bpfOpenError(path string, err error) error {
	if errors.Is(err, unix.EACCES) {
		return fmt.Errorf("open %s: %w (capturing needs root)", path, err)
	}
	return fmt.Errorf("open %s: %w", path, err)
}

// setUpBPFDevice attaches the BPF device fd to the interface of ifr with
// a buffer of bpfBufferSize or the largest smaller one the kernel takes,
// in immediate mode, with readTimeout unless it is 0, and with a filter
// that passes the first snapLen bytes of every packet.
func setUpBPFDevice(
	fd int,
	ifr *bpfIfreq,
	readTimeout time.Duration,
) (*handle, error) {
	var bufLen uint32
	if err := bpfIoctl(fd, unix.BIOCGBLEN, unsafe.Pointer(&bufLen)); err != nil {
		return nil, fmt.Errorf("BIOCGBLEN: %w", err)
	}
	// The buffer length must be set before BIOCSETIF, which fails with
	// ENOBUFS when the kernel cannot allocate it.
	var failedLen uint32
	for bufLen = max(bufLen, bpfBufferSize); ; bufLen >>= 1 {
		// BIOCSBLEN clamps the length to the system's limits and writes it
		// back, so its error is not one to stop at.
		_ = bpfIoctl(fd, unix.BIOCSBLEN, unsafe.Pointer(&bufLen))
		// Once the kernel raises the length to its minimum, halving it
		// gets no smaller.
		if bufLen == 0 || (failedLen != 0 && bufLen >= failedLen) {
			return nil, fmt.Errorf("BIOCSETIF: no buffer size worked: %w", unix.ENOBUFS)
		}
		err := bpfIoctl(fd, unix.BIOCSETIF, unsafe.Pointer(ifr))
		if err == nil {
			break
		}
		if !errors.Is(err, unix.ENOBUFS) {
			return nil, fmt.Errorf("BIOCSETIF: %w", err)
		}
		failedLen = bufLen
	}

	// In immediate mode, a read returns as soon as a packet arrives,
	// rather than when the buffer fills or the read timeout expires.
	immediate := uint32(1)
	if err := bpfIoctl(fd, unix.BIOCIMMEDIATE, unsafe.Pointer(&immediate)); err != nil {
		return nil, fmt.Errorf("BIOCIMMEDIATE: %w", err)
	}
	if readTimeout > 0 {
		tv := unix.NsecToTimeval(readTimeout.Nanoseconds())
		if err := bpfIoctl(fd, unix.BIOCSRTIMEOUT, unsafe.Pointer(&tv)); err != nil {
			return nil, fmt.Errorf("BIOCSRTIMEOUT: %w", err)
		}
	}
	var dlt uint32
	if err := bpfIoctl(fd, unix.BIOCGDLT, unsafe.Pointer(&dlt)); err != nil {
		return nil, fmt.Errorf("BIOCGDLT: %w", err)
	}
	if err := bpfIoctl(fd, unix.BIOCGBLEN, unsafe.Pointer(&bufLen)); err != nil {
		return nil, fmt.Errorf("BIOCGBLEN: %w", err)
	}
	if err := setBPFProgram(fd, snapLenProgram()); err != nil {
		return nil, err
	}

	return &handle{
		fd: fd,
		// gopacket's link types are 8-bit: a larger DLT is truncated, as
		// the LinkType of a pcap handle truncated it.
		dlt:     layers.LinkType(dlt),
		timeout: readTimeout > 0,
		buf:     make([]byte, bufLen),
	}, nil
}

// snapLenProgram is the BPF program that passes the first snapLen bytes
// of every packet: ret #snapLen.
func snapLenProgram() []unix.BpfInsn {
	return []unix.BpfInsn{{Code: unix.BPF_RET | unix.BPF_K, K: snapLen}}
}

// setBPFProgram installs insns as the filter of the BPF device fd.
func setBPFProgram(fd int, insns []unix.BpfInsn) error {
	prog := unix.BpfProgram{Len: uint32(len(insns)), Insns: &insns[0]}
	err := bpfIoctl(fd, unix.BIOCSETF, unsafe.Pointer(&prog))
	// The kernel copies insns during the call, which reaches them only
	// through a pointer passed on as an integer.
	runtime.KeepAlive(insns)
	if err != nil {
		return fmt.Errorf("BIOCSETF: %w", err)
	}
	return nil
}

// bpfIoctl runs the ioctl req with arg on the BPF device fd. The u_int
// arguments go through it too: unix.IoctlGetInt reads an int, whose size
// the BPF ioctls do not encode.
func bpfIoctl(fd int, req uint, arg unsafe.Pointer) error {
	// x/sys/unix wants libSystem wrappers on darwin, but it exports none
	// that takes an arbitrary ioctl argument, so the call goes through
	// syscall(2) there.
	//nolint:staticcheck // SA1019: no exported libSystem ioctl for a struct
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(req), uintptr(arg))
	if errno != 0 {
		return errno
	}
	return nil
}

// ReadPacketData returns the next packet of the device's buffer, and
// reads the device when the buffer has none left. A read that times out
// fails with unix.EAGAIN; a handle that is closed returns io.EOF.
func (h *handle) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.fd < 0 {
		return nil, gopacket.CaptureInfo{}, io.EOF
	}
	for {
		if len(h.pending) > 0 {
			data, wireLen, rest, ok := parseBPFRecord(h.pending, nativeBPFLayout)
			if ok {
				h.pending = rest
				ci := gopacket.CaptureInfo{
					Timestamp:      time.Now(),
					CaptureLength:  len(data),
					Length:         wireLen,
					InterfaceIndex: h.ifIndex,
				}
				return slices.Clone(data), ci, nil
			}
			// The records after a malformed one cannot be found.
			h.pending = nil
		}

		n, err := unix.Read(h.fd, h.buf)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return nil, gopacket.CaptureInfo{}, err
		}
		if n == 0 {
			// The kernel ends a read that timed out with no packet as at
			// the end of a file.
			if h.timeout {
				return nil, gopacket.CaptureInfo{}, unix.EAGAIN
			}
			continue
		}
		h.pending = h.buf[:n]
	}
}

// bpfRecordLayout is where the fields of struct bpf_hdr are, and the
// alignment of the records in a read buffer, BPF_ALIGNMENT.
type bpfRecordLayout struct {
	caplenOff, datalenOff, hdrlenOff int
	align                            int
}

// nativeBPFLayout is the layout of the records of this system.
var nativeBPFLayout = bpfRecordLayout{
	caplenOff:  int(unsafe.Offsetof(unix.BpfHdr{}.Caplen)),
	datalenOff: int(unsafe.Offsetof(unix.BpfHdr{}.Datalen)),
	hdrlenOff:  int(unsafe.Offsetof(unix.BpfHdr{}.Hdrlen)),
	align:      unix.BPF_ALIGNMENT,
}

// parseBPFRecord parses the first record of b, the records of a read
// with layout l: the captured bytes of the packet, the length the packet
// had on the wire, and the records after it. ok is false when the record
// does not fit in b, or its header length does not cover its fields.
//
// Each record starts with a struct bpf_hdr of bh_hdrlen bytes, which may
// be more than the size of the struct so that the packet's network
// header is aligned; the next record starts at the alignment of l after
// the packet.
func parseBPFRecord(
	b []byte,
	l bpfRecordLayout,
) (data []byte, wireLen int, rest []byte, ok bool) {
	if len(b) < l.hdrlenOff+2 {
		return nil, 0, nil, false
	}
	// The lengths are checked as uint64, which holds their sums: an int
	// of a 32-bit system holds neither them nor a uint32.
	caplen := uint64(binary.NativeEndian.Uint32(b[l.caplenOff:]))
	datalen := uint64(binary.NativeEndian.Uint32(b[l.datalenOff:]))
	hdrlen := uint64(binary.NativeEndian.Uint16(b[l.hdrlenOff:]))
	if hdrlen < uint64(l.hdrlenOff+2) || hdrlen+caplen > uint64(len(b)) ||
		datalen > math.MaxInt {
		return nil, 0, nil, false
	}
	end := int(hdrlen + caplen)
	next := min(len(b), (end+l.align-1)&^(l.align-1))
	return b[hdrlen:end], int(datalen), b[next:], true
}

// LinkType returns the link type of the handle, with the numbers BIOCGDLT
// reports for Raw and PPP mapped to the ones the capture filters know.
func (h *handle) LinkType() layers.LinkType {
	return normalizeLinkType(h.dlt)
}

// SetBPFRawInstructionFilter installs inst as the filter of the device,
// and drops the packets read before that are still buffered.
func (h *handle) SetBPFRawInstructionFilter(inst []BPFInstruction) error {
	if len(inst) == 0 {
		return errors.New("set capture filter: empty BPF program")
	}
	insns := make([]unix.BpfInsn, len(inst))
	for i, in := range inst {
		insns[i] = unix.BpfInsn{Code: in.Op, Jt: in.Jt, Jf: in.Jf, K: in.K}
	}
	return h.setProgram(insns)
}

// SetFilter installs the BPF program of f, clearing the previous filter
// first.
func (h *handle) SetFilter(f Filter) error {
	return setBPFFilter(h, f)
}

// ClearBPF installs the filter that passes every packet, as a new handle
// has.
func (h *handle) ClearBPF() error {
	return h.setProgram(snapLenProgram())
}

// setProgram installs insns as the filter of the device. BIOCSETF also
// flushes the kernel's buffer, so the records still pending go too.
func (h *handle) setProgram(insns []unix.BpfInsn) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.fd < 0 {
		return errors.New("set capture filter: handle is closed")
	}
	if err := setBPFProgram(h.fd, insns); err != nil {
		return err
	}
	h.pending = nil
	return nil
}

// Close closes the device. It waits for a read in progress to return,
// and does nothing on a handle already closed.
func (h *handle) Close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.fd < 0 {
		return
	}
	_ = unix.Close(h.fd)
	h.fd = -1
	h.pending = nil
}
