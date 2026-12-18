//go:build windows && amd64

package inject

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/packetio/windivert"
	"github.com/xvzc/spoofdpi/internal/testutil"
	"golang.org/x/sys/windows"
)

// divertSend is one call of fakeHandle.Send.
type divertSend struct {
	packet []byte
	addr   windivert.Address
}

// fakeHandle is a divertHandle that records what it is given.
type fakeHandle struct {
	mu      sync.Mutex
	sent    []divertSend
	sendErr error
	closed  int
}

func (h *fakeHandle) Send(packet []byte, addr *windivert.Address) (int, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.sent = append(h.sent, divertSend{packet: packet, addr: *addr})
	return len(packet), h.sendErr
}

func (h *fakeHandle) Param(_ windivert.Param) (uint64, error) {
	return 2, nil
}

func (h *fakeHandle) Close() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.closed++
	return nil
}

// openArgs are the arguments of one call of a divertOpener.
type openArgs struct {
	filter   string
	layer    windivert.Layer
	priority int16
	flags    windivert.Flag
}

// fakeOpener returns an opener that gives h, or fails with err, and
// records its arguments in got.
func fakeOpener(h divertHandle, err error, got *openArgs) divertOpener {
	return func(
		filter string, layer windivert.Layer, priority int16, flags windivert.Flag,
	) (divertHandle, error) {
		*got = openArgs{filter, layer, priority, flags}
		if err != nil {
			return nil, err
		}
		return h, nil
	}
}

func testPacket(src, dst string) Packet {
	return Packet{
		Src:      netip.MustParseAddr(src),
		Dst:      netip.MustParseAddr(dst),
		Proto:    protoTCP,
		HopLimit: 1,
		L4:       make([]byte, 20),
	}
}

func TestOpenSender_HandleParameters(t *testing.T) {
	var got openArgs
	h := &fakeHandle{}
	s, err := openSenderWith(fakeOpener(h, nil, &got), netutil.FamilyV4, Options{})
	require.NoError(t, err)
	assert.NoError(t, s.Close())
	assert.Equal(t, openArgs{
		filter:   "false",
		layer:    windivert.LayerNetwork,
		priority: -29999,
		flags:    windivert.FlagSendOnly,
	}, got)
	assert.Equal(t, 1, h.closed)
}

func TestOpenSender_Errors(t *testing.T) {
	tcs := []struct {
		name     string
		opts     Options
		fam      netutil.Family
		openErr  error
		wantRoot bool
		wantIs   error
	}{
		{
			name:     "not elevated",
			fam:      netutil.FamilyV4,
			openErr:  fmt.Errorf("open: %w", windivert.ErrNeedsAdmin),
			wantRoot: true,
			wantIs:   windivert.ErrNeedsAdmin,
		},
		{
			name:    "unavailable",
			fam:     netutil.FamilyV6,
			openErr: fmt.Errorf("open: %w", windivert.ErrUnavailable),
			wantIs:  windivert.ErrUnavailable,
		},
		{
			name: "control refused",
			fam:  netutil.FamilyV4,
			opts: Options{
				Control: func(string, string, syscall.RawConn) error { return nil },
			},
		},
		{name: "unknown family", fam: 0},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var got openArgs
			s, err := openSenderWith(
				fakeOpener(&fakeHandle{}, tc.openErr, &got), tc.fam, tc.opts,
			)
			require.Error(t, err)
			assert.True(t, s == nil, "a nil interface, not a typed nil: %#v", s)
			assert.Equal(t, tc.wantRoot, errors.Is(err, ErrNeedsRoot))
			if tc.wantIs != nil {
				assert.ErrorIs(t, err, tc.wantIs)
			}
		})
	}
}

func TestWindowsSender_Send_Address(t *testing.T) {
	tcs := []struct {
		name         string
		fam          netutil.Family
		src, dst     string
		wantLoopback bool
		wantIPv6     bool
	}{
		{name: "ipv4", fam: netutil.FamilyV4, src: "192.0.2.1", dst: "203.0.113.9"},
		{
			name: "ipv4 loopback", fam: netutil.FamilyV4,
			src: "127.0.0.1", dst: "127.0.0.1", wantLoopback: true,
		},
		{
			name: "ipv6", fam: netutil.FamilyV6,
			src: "2001:db8::1", dst: "2001:db8::2", wantIPv6: true,
		},
		{
			name: "ipv6 loopback", fam: netutil.FamilyV6,
			src: "::1", dst: "::1", wantLoopback: true, wantIPv6: true,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			h := &fakeHandle{}
			var got openArgs
			s, err := openSenderWith(
				fakeOpener(h, nil, &got), tc.fam, Options{IfIndex: 7},
			)
			require.NoError(t, err)

			require.NoError(t, s.Send(testPacket(tc.src, tc.dst)))
			require.Len(t, h.sent, 1)
			addr := h.sent[0].addr
			assert.True(t, addr.Outbound())
			assert.Equal(t, tc.wantLoopback, addr.Loopback())
			assert.Equal(t, tc.wantIPv6, addr.IPv6())
			assert.False(t, addr.Impostor())
			assert.True(t, addr.IPChecksum())
			assert.True(t, addr.TCPChecksum())
			assert.True(t, addr.UDPChecksum())
			assert.EqualValues(t, 7, addr.IfIdx())
			assert.EqualValues(t, 0, addr.SubIfIdx())
		})
	}
}

func TestWindowsSender_Send_Packet(t *testing.T) {
	h := &fakeHandle{}
	var got openArgs
	s, err := openSenderWith(fakeOpener(h, nil, &got), netutil.FamilyV4, Options{})
	require.NoError(t, err)

	p := testPacket("192.0.2.1", "203.0.113.9")
	require.NoError(t, s.Send(p))
	require.Len(t, h.sent, 1)
	pkt := gopacket.NewPacket(h.sent[0].packet, layers.LayerTypeIPv4, gopacket.Default)
	ip, ok := pkt.NetworkLayer().(*layers.IPv4)
	require.True(t, ok)
	assert.NotZero(t, ip.Id)
	assert.EqualValues(t, 1, ip.TTL)
	assert.EqualValues(t, 0, ip.Flags)
}

func TestWindowsSender_Send_RefusesBadPacket(t *testing.T) {
	h := &fakeHandle{}
	var got openArgs
	s, err := openSenderWith(fakeOpener(h, nil, &got), netutil.FamilyV4, Options{})
	require.NoError(t, err)

	err = s.Send(testPacket("2001:db8::1", "2001:db8::2"))
	var se *SendError
	require.ErrorAs(t, err, &se)
	assert.Equal(t, KindOther, se.Kind)
	assert.Empty(t, h.sent)
}

func TestWindowsSender_Send_TooBig(t *testing.T) {
	h := &fakeHandle{}
	var got openArgs
	s, err := openSenderWith(fakeOpener(h, nil, &got), netutil.FamilyV4, Options{})
	require.NoError(t, err)

	p := testPacket("192.0.2.1", "203.0.113.9")
	p.L4 = make([]byte, 0xFFFF)
	var se *SendError
	require.ErrorAs(t, s.Send(p), &se)
	assert.Equal(t, KindTooBig, se.Kind)
	assert.Empty(t, h.sent)
}

func TestOpenSender_LogsOpen(t *testing.T) {
	var out bytes.Buffer
	opts := Options{Logger: zerolog.New(&out)}
	var got openArgs
	_, err := openSenderWith(fakeOpener(&fakeHandle{}, nil, &got), netutil.FamilyV4, opts)
	require.NoError(t, err)

	line := out.String()
	assert.Equal(t, 1, strings.Count(line, "\n"))
	assert.Contains(t, line, `"level":"debug"`)
	assert.Contains(t, line, `"driver":"2.2"`)
	assert.Contains(t, line, `"filter":"false"`)
	assert.Contains(t, line, `"priority":-29999`)
}

func TestWindowsSender_Send_AfterClose(t *testing.T) {
	h := &fakeHandle{}
	var got openArgs
	s, err := openSenderWith(fakeOpener(h, nil, &got), netutil.FamilyV4, Options{})
	require.NoError(t, err)
	require.NoError(t, s.Close())
	assert.NoError(t, s.Close())
	assert.Equal(t, 1, h.closed)

	err = s.Send(testPacket("192.0.2.1", "203.0.113.9"))
	assert.ErrorIs(t, err, net.ErrClosed)
	assert.Empty(t, h.sent)
}

func TestWindowsSender_Send_ErrorKind(t *testing.T) {
	tcs := []struct {
		name string
		err  error
		want Kind
	}{
		{"network unreachable", windows.ERROR_NETWORK_UNREACHABLE, KindUnreachable},
		{"host unreachable", windows.ERROR_HOST_UNREACHABLE, KindUnreachable},
		{"not enough memory", windows.ERROR_NOT_ENOUGH_MEMORY, KindNoBuffer},
		{"no system resources", windows.ERROR_NO_SYSTEM_RESOURCES, KindNoBuffer},
		{"access denied", windows.ERROR_ACCESS_DENIED, KindBlocked},
		{"other errno", windows.ERROR_INVALID_PARAMETER, KindOther},
		{"not an errno", errors.New("boom"), KindOther},
		{
			name: "wrapped like windivert wraps it",
			err:  fmt.Errorf("windivert: send: %w", windows.ERROR_HOST_UNREACHABLE),
			want: KindUnreachable,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			h := &fakeHandle{sendErr: tc.err}
			var got openArgs
			s, err := openSenderWith(fakeOpener(h, nil, &got), netutil.FamilyV4, Options{})
			require.NoError(t, err)

			p := testPacket("192.0.2.1", "203.0.113.9")
			err = s.Send(p)
			var se *SendError
			require.ErrorAs(t, err, &se)
			assert.Equal(t, tc.want, se.Kind)
			assert.Equal(t, p.Dst, se.Dst)
			assert.ErrorIs(t, err, tc.err)
		})
	}
}

// TestSenderLive_RoutedInterface_RequireRoot sends one fake TCP segment
// with TTL 1 to a documentation address, where the first router drops it,
// and sniffs it at the priority of the capture handles. It checks the
// header the sender built, and that the L4 bytes, with a deliberately
// wrong checksum, reach the wire as built.
func TestSenderLive_RoutedInterface_RequireRoot(t *testing.T) {
	testutil.RequireRoot(t)
	if os.Getenv("SPOOFDPI_WINDIVERT_DIR") == "" {
		t.Skip("SPOOFDPI_WINDIVERT_DIR is not set")
	}

	t.Run("ipv4", func(t *testing.T) {
		pkt := liveSend(t, netutil.FamilyV4, "udp4", "192.0.2.1:443")
		ip, ok := pkt.NetworkLayer().(*layers.IPv4)
		require.True(t, ok)
		assert.EqualValues(t, 1, ip.TTL)
		assert.NotZero(t, ip.Id)
		assert.EqualValues(t, 0, ip.Flags, "no DF")
		// The header checksum is not checked here: with IPv4 checksum
		// offload, the stack zeroes it below WinDivert for the NIC to
		// fill, so the captured copy has 0. TestMarshalIP_IPv4 checks the
		// checksum spoofdpi builds.
	})
	t.Run("ipv6", func(t *testing.T) {
		pkt := liveSend(t, netutil.FamilyV6, "udp6", "[2001:db8::1]:443")
		ip, ok := pkt.NetworkLayer().(*layers.IPv6)
		require.True(t, ok)
		assert.EqualValues(t, 1, ip.HopLimit)
		assert.EqualValues(t, 0, ip.FlowLabel)
	})
}

// liveSend sends a fake TCP segment of fam to dst, which a UDP dial of
// network finds the source address for, and returns the packet that a
// sniff handle captures. It checks the L4 bytes of the packet against the
// ones sent. It skips the test when there is no route to dst.
func liveSend(t *testing.T, fam netutil.Family, network, dst string) gopacket.Packet {
	t.Helper()
	dstAP := netip.MustParseAddrPort(dst)
	c, err := net.Dial(network, dst)
	if err != nil {
		t.Skipf("no route to %v: %v", dstAP, err)
	}
	local := c.LocalAddr().(*net.UDPAddr).AddrPort()
	require.NoError(t, c.Close())
	src := netip.AddrPortFrom(local.Addr().Unmap(), 50123)

	// At the priority of the capture handles, which see what the sender
	// injects at -29999.
	version := "ip"
	if fam == netutil.FamilyV6 {
		version = "ipv6"
	}
	sniff, err := windivert.Open(
		fmt.Sprintf("%[1]s and tcp and %[1]s.DstAddr == %[2]s", version, dstAP.Addr()),
		windivert.LayerNetwork, -30000,
		windivert.FlagSniff|windivert.FlagRecvOnly,
	)
	require.NoError(t, err)
	type captured struct {
		pkt gopacket.Packet
		err error
	}
	found := make(chan captured, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, windivert.MTUMax)
		for {
			n, err := sniff.Recv(buf, nil)
			if err != nil {
				found <- captured{err: err}
				return
			}
			first := layers.LayerTypeIPv4
			if fam == netutil.FamilyV6 {
				first = layers.LayerTypeIPv6
			}
			pkt := gopacket.NewPacket(
				append([]byte(nil), buf[:n]...),
				first,
				gopacket.Default,
			)
			if tcp, ok := pkt.TransportLayer().(*layers.TCP); ok &&
				uint16(tcp.SrcPort) == src.Port() {
				found <- captured{pkt: pkt}
				return
			}
		}
	}()
	t.Cleanup(func() {
		_ = sniff.Shutdown(windivert.ShutdownRecv)
		<-done
		_ = sniff.Close()
	})

	s, err := Open(fam, Options{})
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	p, err := TCPPacket(TCPSegment{
		Src: src, Dst: dstAP, Seq: 1, Ack: 1, HopLimit: 1, Payload: []byte("fake"),
	})
	require.NoError(t, err)
	// Flip the checksum: it must reach the wire as built.
	p.L4[16] ^= 0xff
	p.L4[17] ^= 0xff
	require.NoError(t, s.Send(p))

	select {
	case got := <-found:
		require.NoError(t, got.err)
		assert.Equal(t, p.L4, got.pkt.NetworkLayer().LayerPayload())
		return got.pkt
	case <-time.After(5 * time.Second):
		t.Fatal("the sniff handle did not see the injected packet")
		return nil
	}
}
