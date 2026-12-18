//go:build darwin || freebsd

package capture

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"testing"
	"time"
	"unsafe"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/testutil"
	"golang.org/x/sys/unix"
)

// bpfRecord returns a record of layout l with a header of hdrlen bytes,
// the captured bytes data, and the wire length datalen, without padding.
func bpfRecord(l bpfRecordLayout, hdrlen, datalen int, data []byte) []byte {
	b := make([]byte, hdrlen, hdrlen+len(data))
	binary.NativeEndian.PutUint32(b[l.caplenOff:], uint32(len(data)))
	binary.NativeEndian.PutUint32(b[l.datalenOff:], uint32(datalen))
	binary.NativeEndian.PutUint16(b[l.hdrlenOff:], uint16(hdrlen))
	return append(b, data...)
}

// minHdrlen is the smallest header length of layout l: the end of the
// bh_hdrlen field.
func minHdrlen(l bpfRecordLayout) int {
	return l.hdrlenOff + 2
}

// padded returns rec padded to the alignment of l with bytes that do not
// parse as a header.
func padded(l bpfRecordLayout, rec []byte) []byte {
	for len(rec)%l.align != 0 {
		rec = append(rec, 0xee)
	}
	return rec
}

func TestParseBPFRecord(t *testing.T) {
	layouts := []struct {
		name string
		l    bpfRecordLayout
	}{
		{"darwin", bpfRecordLayout{caplenOff: 8, datalenOff: 12, hdrlenOff: 16, align: 4}},
		{
			"freebsd amd64",
			bpfRecordLayout{caplenOff: 16, datalenOff: 20, hdrlenOff: 24, align: 8},
		},
		{
			"freebsd 386",
			bpfRecordLayout{caplenOff: 8, datalenOff: 12, hdrlenOff: 16, align: 4},
		},
	}

	ether := []byte("0123456789abcd")
	null := []byte("NULLip-header-and-more")
	short := []byte("12345")
	odd := []byte("1234567")

	type record struct {
		data    []byte
		wireLen int
	}
	tcs := []struct {
		name  string
		input func(l bpfRecordLayout) []byte
		// want is the records the input parses as, in order; nil means the
		// first one is malformed.
		want []record
	}{
		{
			name: "minimal header length",
			input: func(l bpfRecordLayout) []byte {
				return bpfRecord(l, minHdrlen(l), len(ether), ether)
			},
			want: []record{{ether, len(ether)}},
		},
		{
			// The kernel pads the header so that the IP header after the
			// 4-byte DLT_NULL header is aligned.
			name: "DLT_NULL header length",
			input: func(l bpfRecordLayout) []byte {
				hdrlen := (minHdrlen(l)+4+l.align-1)&^(l.align-1) - 4
				return bpfRecord(l, hdrlen, len(null), null)
			},
			want: []record{{null, len(null)}},
		},
		{
			name: "two records with padding",
			input: func(l bpfRecordLayout) []byte {
				first := padded(l, bpfRecord(l, minHdrlen(l), len(short), short))
				return append(first, padded(l, bpfRecord(l, minHdrlen(l), len(odd), odd))...)
			},
			want: []record{{short, len(short)}, {odd, len(odd)}},
		},
		{
			name: "final record without padding",
			input: func(l bpfRecordLayout) []byte {
				first := padded(l, bpfRecord(l, minHdrlen(l), len(short), short))
				return append(first, bpfRecord(l, minHdrlen(l), len(odd), odd)...)
			},
			want: []record{{short, len(short)}, {odd, len(odd)}},
		},
		{
			name: "caplen less than datalen",
			input: func(l bpfRecordLayout) []byte {
				return bpfRecord(l, minHdrlen(l), 1500, ether)
			},
			want: []record{{ether, 1500}},
		},
		{
			name: "truncated header",
			input: func(l bpfRecordLayout) []byte {
				return bpfRecord(l, minHdrlen(l), len(ether), ether)[:l.hdrlenOff+1]
			},
		},
		{
			name: "header and captured bytes past the buffer",
			input: func(l bpfRecordLayout) []byte {
				rec := bpfRecord(l, minHdrlen(l), len(ether), ether)
				binary.NativeEndian.PutUint32(rec[l.caplenOff:], uint32(len(ether)+1))
				return rec
			},
		},
		{
			// On a 32-bit system, the largest caplen is -1 as an int.
			name: "largest caplen",
			input: func(l bpfRecordLayout) []byte {
				rec := bpfRecord(l, minHdrlen(l), len(ether), ether)
				binary.NativeEndian.PutUint32(rec[l.caplenOff:], 0xffffffff)
				return rec
			},
		},
		{
			name: "largest header length",
			input: func(l bpfRecordLayout) []byte {
				rec := bpfRecord(l, minHdrlen(l), len(ether), ether)
				binary.NativeEndian.PutUint16(rec[l.hdrlenOff:], 0xffff)
				return rec
			},
		},
		{
			name: "header length past the buffer",
			input: func(l bpfRecordLayout) []byte {
				rec := bpfRecord(l, minHdrlen(l), 0, nil)
				binary.NativeEndian.PutUint16(rec[l.hdrlenOff:], 0xfffe)
				return rec
			},
		},
		{
			name: "header length too small",
			input: func(l bpfRecordLayout) []byte {
				rec := bpfRecord(l, minHdrlen(l), len(ether), ether)
				binary.NativeEndian.PutUint16(rec[l.hdrlenOff:], uint16(l.hdrlenOff+1))
				return rec
			},
		},
	}

	for _, layout := range layouts {
		for _, tc := range tcs {
			t.Run(layout.name+"/"+tc.name, func(t *testing.T) {
				b := tc.input(layout.l)
				if tc.want == nil {
					_, _, _, ok := parseBPFRecord(b, layout.l)
					assert.False(t, ok)
					return
				}
				for _, w := range tc.want {
					data, wireLen, rest, ok := parseBPFRecord(b, layout.l)
					require.True(t, ok)
					assert.Equal(t, w.data, data)
					assert.Equal(t, w.wireLen, wireLen)
					b = rest
				}
				assert.Empty(t, b)
			})
		}
	}
}

// ioctlArgSize returns the argument size that the ioctl request req
// encodes, IOCPARM_LEN of <sys/ioccom.h>.
func ioctlArgSize(req uint) uintptr {
	return uintptr(req>>16) & 0x1fff
}

// The same checks as constant expressions make a wrong size fail to
// compile, so cross-compiling the tests with go vet checks every GOARCH.
var (
	_ [unsafe.Sizeof(uint32(0))]byte         = [unix.BIOCGBLEN >> 16 & 0x1fff]byte{}
	_ [unsafe.Sizeof(uint32(0))]byte         = [unix.BIOCSBLEN >> 16 & 0x1fff]byte{}
	_ [unsafe.Sizeof(uint32(0))]byte         = [unix.BIOCIMMEDIATE >> 16 & 0x1fff]byte{}
	_ [unsafe.Sizeof(uint32(0))]byte         = [unix.BIOCGDLT >> 16 & 0x1fff]byte{}
	_ [unsafe.Sizeof(bpfIfreq{})]byte        = [unix.BIOCSETIF >> 16 & 0x1fff]byte{}
	_ [unsafe.Sizeof(unix.Timeval{})]byte    = [unix.BIOCSRTIMEOUT >> 16 & 0x1fff]byte{}
	_ [unsafe.Sizeof(unix.BpfProgram{})]byte = [unix.BIOCSETF >> 16 & 0x1fff]byte{}
)

// The arguments bpfIoctl passes have the size each request encodes.
func TestBPFIoctlArgs(t *testing.T) {
	var uInt uint32
	tcs := []struct {
		name string
		req  uint
		size uintptr
	}{
		{"BIOCGBLEN", unix.BIOCGBLEN, unsafe.Sizeof(uInt)},
		{"BIOCSBLEN", unix.BIOCSBLEN, unsafe.Sizeof(uInt)},
		{"BIOCIMMEDIATE", unix.BIOCIMMEDIATE, unsafe.Sizeof(uInt)},
		{"BIOCGDLT", unix.BIOCGDLT, unsafe.Sizeof(uInt)},
		{"BIOCSETIF", unix.BIOCSETIF, unsafe.Sizeof(bpfIfreq{})},
		{"BIOCSRTIMEOUT", unix.BIOCSRTIMEOUT, unsafe.Sizeof(unix.Timeval{})},
		{"BIOCSETF", unix.BIOCSETF, unsafe.Sizeof(unix.BpfProgram{})},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.size, ioctlArgSize(tc.req))
		})
	}
}

func TestHandle_LinkType(t *testing.T) {
	tcs := []struct {
		name string
		dlt  layers.LinkType
		want layers.LinkType
	}{
		{"BSD raw IP", 12, layers.LinkTypeRaw},
		{"PPP in HDLC framing", 50, layers.LinkTypePPP},
		{"Ethernet", 1, layers.LinkTypeEthernet},
		{"Null", 0, layers.LinkTypeNull},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			h := &handle{fd: -1, dlt: tc.dlt}
			assert.Equal(t, tc.want, h.LinkType())
		})
	}
}

// pipeHandle returns a handle with a read timeout that reads the read end
// of a pipe, and the write end. The handle is closed when the test ends.
func pipeHandle(t *testing.T) (*handle, int) {
	t.Helper()
	p := make([]int, 2)
	require.NoError(t, unix.Pipe(p))
	h := &handle{fd: p[0], ifIndex: 7, timeout: true, buf: make([]byte, 4096)}
	t.Cleanup(h.Close)
	t.Cleanup(func() { _ = unix.Close(p[1]) })
	return h, p[1]
}

func TestHandle_ReadPacketData(t *testing.T) {
	l := nativeBPFLayout
	first, second := []byte("first packet"), []byte("second")

	t.Run("records of one read, then a timeout", func(t *testing.T) {
		h, w := pipeHandle(t)
		buf := padded(l, bpfRecord(l, minHdrlen(l), 1500, first))
		buf = append(buf, bpfRecord(l, minHdrlen(l), len(second), second)...)
		_, err := unix.Write(w, buf)
		require.NoError(t, err)
		require.NoError(t, unix.Close(w))

		data, ci, err := h.ReadPacketData()
		require.NoError(t, err)
		assert.Equal(t, first, data)
		assert.Equal(t, len(first), ci.CaptureLength)
		assert.Equal(t, 1500, ci.Length)
		assert.Equal(t, 7, ci.InterfaceIndex)
		assert.False(t, ci.Timestamp.IsZero())

		data, ci, err = h.ReadPacketData()
		require.NoError(t, err)
		assert.Equal(t, second, data)
		assert.Equal(t, len(second), ci.Length)

		// The closed pipe reads as empty, as a BPF read that timed out.
		_, _, err = h.ReadPacketData()
		assert.True(t, IsReadTimeout(err), "got %v", err)
	})

	t.Run("malformed record", func(t *testing.T) {
		h, w := pipeHandle(t)
		// A caplen that runs past the end of the read.
		rec := padded(l, bpfRecord(l, minHdrlen(l), len(first), first))
		binary.NativeEndian.PutUint32(rec[l.caplenOff:], 1<<20)
		_, err := unix.Write(w, append(rec, bpfRecord(l, minHdrlen(l), 1, []byte("x"))...))
		require.NoError(t, err)
		require.NoError(t, unix.Close(w))

		// The rest of the read goes with the malformed record.
		_, _, err = h.ReadPacketData()
		assert.True(t, IsReadTimeout(err), "got %v", err)
	})
}

func TestHandle_SetBPFRawInstructionFilter(t *testing.T) {
	h, _ := pipeHandle(t)
	require.Error(t, h.SetBPFRawInstructionFilter(nil))

	h.Close()
	accept := []BPFInstruction{{Op: 0x6, K: snapLen}}
	require.Error(t, h.SetBPFRawInstructionFilter(accept))
}

func TestHandle_Close(t *testing.T) {
	h, w := pipeHandle(t)
	h.pending = []byte("pending")

	h.Close()
	assert.Equal(t, -1, h.fd)
	assert.Nil(t, h.pending)
	// The read end is closed, so a write to the pipe fails.
	_, err := unix.Write(w, []byte("x"))
	assert.ErrorIs(t, err, unix.EPIPE)

	assert.NotPanics(t, h.Close, "a second Close")
	_, _, err = h.ReadPacketData()
	assert.ErrorIs(t, err, io.EOF)
}

func TestNewHandle_ErrorReturnsNilHandle(t *testing.T) {
	// assert.Nil accepts a nil pointer inside an interface, so compare
	// with == to tell it from a nil Handle.
	t.Run("NewHandle", func(t *testing.T) {
		h, err := NewHandle(nil)
		require.Error(t, err)
		assert.True(t, h == nil, "returned %#v", h)
	})
	t.Run("NewHandleWithReadTimeout", func(t *testing.T) {
		h, err := NewHandleWithReadTimeout(nil, time.Second)
		require.Error(t, err)
		assert.True(t, h == nil, "returned %#v", h)
	})
}

// TestHandle_ReadPacketData_RequireRoot captures UDP datagrams sent on
// lo0 with a real BPF device, so it needs root. The datagrams are sent
// before the first read, so one read can return several records.
func TestHandle_ReadPacketData_RequireRoot(t *testing.T) {
	testutil.RequireRoot(t)

	lo, err := net.InterfaceByName("lo0")
	require.NoError(t, err)
	h, err := NewHandleWithReadTimeout(lo, 100*time.Millisecond)
	require.NoError(t, err)
	t.Cleanup(h.Close)
	require.Equal(t, layers.LinkTypeNull, h.LinkType())
	require.NoError(t, h.SetFilter(UDP(netutil.NewFamilySet(netutil.FamilyV4))))

	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { _ = server.Close() })
	client, err := net.DialUDP("udp4", nil, server.LocalAddr().(*net.UDPAddr))
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	clientPort := uint16(client.LocalAddr().(*net.UDPAddr).Port)

	const sent = 20
	for i := range sent {
		_, err := fmt.Fprintf(client, "datagram %d", i)
		require.NoError(t, err)
	}
	seen := 0
	for deadline := time.Now().Add(3 * time.Second); seen < sent &&
		time.Now().Before(deadline); {
		data, ci, err := h.ReadPacketData()
		if IsReadTimeout(err) {
			continue
		}
		require.NoError(t, err)
		assert.Equal(t, len(data), ci.CaptureLength)
		assert.Equal(t, lo.Index, ci.InterfaceIndex)
		if loopbackUDPSrcPort(data) == clientPort {
			seen++
		}
	}
	assert.Equal(t, sent, seen, "datagrams captured")
}

// loopbackUDPSrcPort returns the source port of data, a DLT_NULL frame,
// or 0 if it is no UDP datagram. It does not use ParseUDP, which drops a
// packet from an address to itself, as every datagram on 127.0.0.1 is.
func loopbackUDPSrcPort(data []byte) uint16 {
	p := gopacket.NewPacket(data, layers.LinkTypeNull, gopacket.Default)
	udp, ok := p.Layer(layers.LayerTypeUDP).(*layers.UDP)
	if !ok {
		return 0
	}
	return uint16(udp.SrcPort)
}
