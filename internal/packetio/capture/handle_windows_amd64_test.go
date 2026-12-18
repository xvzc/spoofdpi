package capture

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/packetio/windivert"
	"github.com/xvzc/spoofdpi/internal/sysnet/route"
	"github.com/xvzc/spoofdpi/internal/testutil"
	"golang.org/x/sys/windows"
)

// Events that a fakeDivert records, in the order they happen.
const (
	eventShutdown = "shutdown"
	eventRecvEnd  = "recv end"
	eventClose    = "close"
)

// fakeRecv is what one Recv of a fakeDivert returns.
type fakeRecv struct {
	data  []byte
	ifIdx uint32
	err   error
}

// fakeDivert is a WinDivert handle whose Recv returns what is sent on
// recvs, and fails with ERROR_NO_DATA after Shutdown, as WinDivert does.
type fakeDivert struct {
	filter      string
	recvs       chan fakeRecv
	shutdown    chan struct{}
	shutdownErr error

	mu     sync.Mutex
	events []string
	inRecv bool
	// closedInRecv is set when Close ran while a Recv was in progress.
	closedInRecv bool
}

func newFakeDivert(filter string) *fakeDivert {
	return &fakeDivert{
		filter:   filter,
		recvs:    make(chan fakeRecv),
		shutdown: make(chan struct{}),
	}
}

func (d *fakeDivert) Recv(packet []byte, addr *windivert.Address) (int, error) {
	d.setInRecv(true)
	defer d.setInRecv(false)
	var r fakeRecv
	select {
	case r = <-d.recvs:
	case <-d.shutdown:
		r.err = windows.ERROR_NO_DATA
	}
	if r.err != nil {
		d.record(eventRecvEnd)
		return 0, r.err
	}
	addr.SetIfIdx(r.ifIdx)
	return copy(packet, r.data), nil
}

func (d *fakeDivert) Shutdown(how windivert.ShutdownHow) error {
	if d.shutdownErr != nil {
		return d.shutdownErr
	}
	if how != windivert.ShutdownBoth {
		return errors.New("fake: unexpected shutdown mode")
	}
	d.record(eventShutdown)
	close(d.shutdown)
	return nil
}

func (d *fakeDivert) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.closedInRecv = d.closedInRecv || d.inRecv
	d.events = append(d.events, eventClose)
	return nil
}

func (d *fakeDivert) record(event string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.events = append(d.events, event)
}

func (d *fakeDivert) setInRecv(v bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.inRecv = v
}

func (d *fakeDivert) recordedEvents() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.events...)
}

// fakeOpener opens fakeDiverts, or fails with err.
type fakeOpener struct {
	mu     sync.Mutex
	err    error
	opened []*fakeDivert
}

func (o *fakeOpener) open(filter string) (divertHandle, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.err != nil {
		return nil, o.err
	}
	d := newFakeDivert(filter)
	o.opened = append(o.opened, d)
	return d, nil
}

func (o *fakeOpener) setErr(err error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.err = err
}

// all returns every fakeDivert opened.
func (o *fakeOpener) all() []*fakeDivert {
	o.mu.Lock()
	defer o.mu.Unlock()
	return slices.Clone(o.opened)
}

// assertClosedOnce checks that each of ds was closed once, and never while
// a Recv ran on it.
func assertClosedOnce(t *testing.T, ds []*fakeDivert) {
	t.Helper()
	for i, d := range ds {
		events := d.recordedEvents()
		assert.Equal(
			t,
			1,
			countEvents(events, eventClose),
			"closes of divert %d: %v",
			i,
			events,
		)
		d.mu.Lock()
		assert.False(t, d.closedInRecv, "divert %d closed while Recv ran", i)
		d.mu.Unlock()
	}
}

func countEvents(events []string, event string) int {
	n := 0
	for _, e := range events {
		if e == event {
			n++
		}
	}
	return n
}

// divert returns the i-th fakeDivert opened.
func (o *fakeOpener) divert(t *testing.T, i int) *fakeDivert {
	t.Helper()
	o.mu.Lock()
	defer o.mu.Unlock()
	require.Greater(t, len(o.opened), i, "WinDivert handles opened")
	return o.opened[i]
}

// testIface is the interface the fake handles capture on.
var testIface = &net.Interface{Index: 7, Name: "Ethernet"}

// openFakeHandle opens a handle on iface whose WinDivert handles are
// fakes, and closes it when t ends.
func openFakeHandle(
	t *testing.T,
	iface *net.Interface,
	readTimeout time.Duration,
) (*handle, *fakeOpener) {
	t.Helper()
	o := &fakeOpener{}
	h, err := openHandle(iface, readTimeout, o.open)
	require.NoError(t, err)
	t.Cleanup(h.Close)
	return h, o
}

// readResult is what one ReadPacketData returned.
type readResult struct {
	data []byte
	ci   gopacket.CaptureInfo
	err  error
}

// readAsync runs ReadPacketData on h in a goroutine.
func readAsync(h *handle) <-chan readResult {
	ch := make(chan readResult, 1)
	go func() {
		data, ci, err := h.ReadPacketData()
		ch <- readResult{data, ci, err}
	}()
	return ch
}

// awaitRead returns the result of a readAsync, or fails t after 2s.
func awaitRead(t *testing.T, ch <-chan readResult) readResult {
	t.Helper()
	select {
	case r := <-ch:
		return r
	case <-time.After(2 * time.Second):
		t.Fatal("ReadPacketData still blocks after 2s")
		return readResult{}
	}
}

// deliver makes the next Recv of d return data from interface ifIdx, or
// fails t after 2s.
func deliver(t *testing.T, d *fakeDivert, data []byte, ifIdx uint32) {
	t.Helper()
	select {
	case d.recvs <- fakeRecv{data: data, ifIdx: ifIdx}:
	case <-time.After(2 * time.Second):
		t.Fatal("no Recv took the packet within 2s")
	}
}

func TestNewHandle_ErrorReturnsNilHandle(t *testing.T) {
	errOpen := errors.New("fake open failure")
	orig := openDivert
	openDivert = func(string) (divertHandle, error) { return nil, errOpen }
	t.Cleanup(func() { openDivert = orig })

	// assert.Nil accepts a nil pointer inside an interface, so compare
	// with == to tell it from a nil Handle.
	t.Run("NewHandle", func(t *testing.T) {
		h, err := NewHandle(testIface)
		require.ErrorIs(t, err, errOpen)
		assert.True(t, h == nil, "returned %#v", h)
	})
	t.Run("NewHandleWithReadTimeout", func(t *testing.T) {
		h, err := NewHandleWithReadTimeout(testIface, time.Second)
		require.ErrorIs(t, err, errOpen)
		assert.True(t, h == nil, "returned %#v", h)
	})
	t.Run("no interface", func(t *testing.T) {
		h, err := NewHandle(nil)
		require.Error(t, err)
		assert.True(t, h == nil, "returned %#v", h)
	})
	t.Run("non-positive read timeout", func(t *testing.T) {
		h, err := NewHandleWithReadTimeout(testIface, 0)
		require.Error(t, err)
		assert.True(t, h == nil, "returned %#v", h)
	})
}

func TestOpenHandle(t *testing.T) {
	h, o := openFakeHandle(t, testIface, 0)

	assert.Equal(t, "false", o.divert(t, 0).filter)
	assert.Equal(t, layers.LinkTypeRaw, h.LinkType())
}

func TestHandle_ReadPacketData(t *testing.T) {
	h, o := openFakeHandle(t, testIface, 0)
	pkt := []byte{0x45, 0x00, 0x00, 0x14}

	ch := readAsync(h)
	deliver(t, o.divert(t, 0), pkt, 7)
	r := awaitRead(t, ch)

	require.NoError(t, r.err)
	assert.Equal(t, pkt, r.data)
	assert.Equal(t, len(pkt), r.ci.CaptureLength)
	assert.Equal(t, len(pkt), r.ci.Length)
	assert.Equal(t, 7, r.ci.InterfaceIndex)
	assert.False(t, r.ci.Timestamp.IsZero())
}

func TestHandle_ReadPacketData_Timeout(t *testing.T) {
	const timeout = 50 * time.Millisecond
	h, _ := openFakeHandle(t, testIface, timeout)

	start := time.Now()
	_, _, err := h.ReadPacketData()

	require.Error(t, err)
	assert.True(t, IsReadTimeout(err), "got %v", err)
	assert.GreaterOrEqual(t, time.Since(start), timeout)
	assert.Less(t, time.Since(start), 2*time.Second)
	assert.False(t, IsReadTimeout(io.EOF))
}

func TestHandle_ReadPacketData_RecvError(t *testing.T) {
	h, o := openFakeHandle(t, testIface, 0)
	errRecv := errors.New("fake recv failure")

	ch := readAsync(h)
	o.divert(t, 0).recvs <- fakeRecv{err: errRecv}
	r := awaitRead(t, ch)

	require.ErrorIs(t, r.err, errRecv)
	assert.False(t, IsReadTimeout(r.err))

	// gopacket.PacketSource stops on io.EOF, and retries other errors.
	_, _, err := h.ReadPacketData()
	assert.Equal(t, io.EOF, err, "a read after the failure")

	require.NoError(t, h.SetFilter(TCPHosts(nil)))
	ch = readAsync(h)
	deliver(t, o.divert(t, 1), []byte{1}, 7)
	assert.NoError(t, awaitRead(t, ch).err, "a read after SetFilter")
}

func TestHandle_Close(t *testing.T) {
	t.Run("stops the reader before closing", func(t *testing.T) {
		h, o := openFakeHandle(t, testIface, 0)
		d := o.divert(t, 0)

		h.Close()

		assert.Equal(
			t,
			[]string{eventShutdown, eventRecvEnd, eventClose},
			d.recordedEvents(),
		)
		assert.False(t, d.closedInRecv, "closed while Recv ran")
	})

	t.Run("read after close", func(t *testing.T) {
		h, o := openFakeHandle(t, testIface, 0)

		h.Close()
		_, _, err := h.ReadPacketData()
		assert.ErrorIs(t, err, io.EOF)

		assert.NotPanics(t, h.Close, "a second Close")
		assert.Equal(t, []string{eventShutdown, eventRecvEnd, eventClose},
			o.divert(t, 0).recordedEvents(), "a second Close closes nothing")
	})

	t.Run("during a blocked read", func(t *testing.T) {
		h, _ := openFakeHandle(t, testIface, 0)

		ch := readAsync(h)
		// Give the read time to block; one that starts after Close returns
		// io.EOF too.
		time.Sleep(50 * time.Millisecond)
		h.Close()

		assert.ErrorIs(t, awaitRead(t, ch).err, io.EOF)
	})

	t.Run("shutdown failure closes after the next packet", func(t *testing.T) {
		h, o := openFakeHandle(t, testIface, 0)
		d := o.divert(t, 0)
		d.shutdownErr = errors.New("fake shutdown failure")

		h.Close()

		_, _, err := h.ReadPacketData()
		assert.ErrorIs(t, err, io.EOF)
		assert.Empty(t, d.recordedEvents(), "closed under a blocked Recv")

		deliver(t, d, []byte{1}, 7)
		assert.Eventually(t, func() bool {
			return slices.Equal([]string{eventClose}, d.recordedEvents())
		}, 2*time.Second, 10*time.Millisecond)
		assert.False(t, d.closedInRecv, "closed while Recv ran")
	})
}

func TestHandle_SetFilter(t *testing.T) {
	filter := TCPHosts([]netip.Addr{netip.MustParseAddr("192.0.2.1")})
	want, err := filter.WinDivert()
	require.NoError(t, err)

	t.Run("swaps the WinDivert handle", func(t *testing.T) {
		h, o := openFakeHandle(t, testIface, 0)
		old := o.divert(t, 0)

		require.NoError(t, h.SetFilter(filter))

		assert.Equal(t, winDivertOnInterface(want, 7, false), o.divert(t, 1).filter)
		assert.Equal(
			t,
			[]string{eventShutdown, eventRecvEnd, eventClose},
			old.recordedEvents(),
		)
		assert.False(t, old.closedInRecv, "closed while Recv ran")

		ch := readAsync(h)
		deliver(t, o.divert(t, 1), []byte{1, 2, 3}, 7)
		r := awaitRead(t, ch)
		require.NoError(t, r.err)
		assert.Equal(t, []byte{1, 2, 3}, r.data)
	})

	t.Run("loopback interface", func(t *testing.T) {
		lo := &net.Interface{Index: 1, Name: "Loopback", Flags: net.FlagLoopback}
		h, o := openFakeHandle(t, lo, 0)

		require.NoError(t, h.SetFilter(filter))

		assert.Equal(t, winDivertOnInterface(want, 1, true), o.divert(t, 1).filter)
	})

	t.Run("a blocked read goes on with the new filter", func(t *testing.T) {
		h, o := openFakeHandle(t, testIface, 0)

		ch := readAsync(h)
		time.Sleep(50 * time.Millisecond)
		require.NoError(t, h.SetFilter(filter))
		deliver(t, o.divert(t, 1), []byte{4, 5, 6}, 7)

		r := awaitRead(t, ch)
		require.NoError(t, r.err)
		assert.Equal(t, []byte{4, 5, 6}, r.data)
	})

	t.Run("open failure keeps the old filter", func(t *testing.T) {
		h, o := openFakeHandle(t, testIface, 0)
		errOpen := errors.New("fake open failure")
		o.setErr(errOpen)

		require.ErrorIs(t, h.SetFilter(filter), errOpen)

		old := o.divert(t, 0)
		assert.Empty(t, old.recordedEvents(), "the old handle is left alone")
		ch := readAsync(h)
		deliver(t, old, []byte{7, 8, 9}, 7)
		r := awaitRead(t, ch)
		require.NoError(t, r.err)
		assert.Equal(t, []byte{7, 8, 9}, r.data)
	})

	t.Run("invalid filter", func(t *testing.T) {
		h, o := openFakeHandle(t, testIface, 0)

		err := h.SetFilter(SynAcks(netutil.NewFamilySet()))

		require.ErrorIs(t, err, ErrNoFamily)
		assert.Len(t, o.opened, 1, "no WinDivert handle opened")
		assert.Empty(t, o.divert(t, 0).recordedEvents())
	})

	t.Run("closed handle", func(t *testing.T) {
		h, o := openFakeHandle(t, testIface, 0)
		h.Close()

		require.Error(t, h.SetFilter(filter))
		assert.Equal(t, []string{eventClose}, o.divert(t, 1).recordedEvents(),
			"the new WinDivert handle is closed")
	})

	t.Run("concurrent calls", func(t *testing.T) {
		h, o := openFakeHandle(t, testIface, 0)

		var wg sync.WaitGroup
		for range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				assert.NoError(t, h.SetFilter(filter))
			}()
		}
		wg.Wait()

		ds := o.all()
		require.Len(t, ds, 5)
		h.mu.Lock()
		current := h.reader.divert
		h.mu.Unlock()
		var replaced []*fakeDivert
		for _, d := range ds {
			if d == current {
				assert.Empty(t, d.recordedEvents(), "the current divert")
			} else {
				replaced = append(replaced, d)
			}
		}
		assert.Len(t, replaced, 4)
		assertClosedOnce(t, replaced)

		h.Close()
		assertClosedOnce(t, ds)
	})

	t.Run("concurrent with Close", func(t *testing.T) {
		h, o := openFakeHandle(t, testIface, 0)

		var wg sync.WaitGroup
		for range 3 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				// A SetFilter that runs after Close fails.
				_ = h.SetFilter(filter)
			}()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			h.Close()
		}()
		wg.Wait()

		_, _, err := h.ReadPacketData()
		assert.ErrorIs(t, err, io.EOF)
		assertClosedOnce(t, o.all())
	})

	t.Run("drops the packets of the old filter", func(t *testing.T) {
		h, o := openFakeHandle(t, testIface, 50*time.Millisecond)
		// The reader queues the packet, as no read takes it.
		deliver(t, o.divert(t, 0), []byte{1, 2, 3}, 7)

		require.NoError(t, h.SetFilter(filter))
		_, _, err := h.ReadPacketData()

		assert.True(t, IsReadTimeout(err), "got %v", err)
	})
}

// TestHandle_ReadPacketData_RequireRoot captures the SYN of a TCP connect
// to 192.0.2.1 (TEST-NET-1) on the interface of the IPv4 route to it, with
// a real WinDivert handle, so it needs Administrator rights and WinDivert.
func TestHandle_ReadPacketData_RequireRoot(t *testing.T) {
	testutil.RequireRoot(t)
	if os.Getenv("SPOOFDPI_WINDIVERT_DIR") == "" {
		t.Skip("needs WinDivert: set SPOOFDPI_WINDIVERT_DIR to the absolute path " +
			"of the directory that holds WinDivert.dll and WinDivert64.sys")
	}

	dst := netip.MustParseAddr("192.0.2.1")
	path, err := route.Lookup(dst)
	if errors.Is(err, route.ErrNoIPv4) {
		t.Skip("no IPv4 route to 192.0.2.1")
	}
	require.NoError(t, err)

	h, err := NewHandleWithReadTimeout(&path.Iface, 100*time.Millisecond)
	require.NoError(t, err)
	t.Cleanup(h.Close)
	require.Equal(t, layers.LinkTypeRaw, h.LinkType())
	require.NoError(t, h.SetFilter(TCPHosts([]netip.Addr{dst})))

	// Nothing answers at 192.0.2.1, so the connect only sends SYNs until
	// the test ends.
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() {
		var d net.Dialer
		conn, err := d.DialContext(ctx, "tcp4", "192.0.2.1:443")
		if err == nil {
			_ = conn.Close()
		}
	}()

	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		data, ci, err := h.ReadPacketData()
		if IsReadTimeout(err) {
			continue
		}
		require.NoError(t, err)
		assert.Equal(t, len(data), ci.CaptureLength)
		p := gopacket.NewPacket(data, layers.LinkTypeRaw, gopacket.Default)
		ip, _ := p.Layer(layers.LayerTypeIPv4).(*layers.IPv4)
		tcp, _ := p.Layer(layers.LayerTypeTCP).(*layers.TCP)
		if ip == nil || tcp == nil || !ip.DstIP.Equal(net.IPv4(192, 0, 2, 1)) ||
			!tcp.SYN || tcp.ACK {
			continue
		}
		assert.Equal(t, path.Iface.Index, ci.InterfaceIndex)
		assert.Equal(t, layers.TCPPort(443), tcp.DstPort)
		return
	}
	t.Fatal("no SYN to 192.0.2.1:443 captured within 5s")
}
