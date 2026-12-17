//go:build linux

package inject

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/testutil"
	"golang.org/x/sys/unix"
)

func TestIPv4Header_NetworkByteOrder(t *testing.T) {
	p := Packet{
		Src:      netip.MustParseAddr("192.0.2.1"),
		Dst:      netip.MustParseAddr("203.0.113.9"),
		Proto:    protoTCP,
		HopLimit: 3,
		L4:       make([]byte, 0x0123),
	}
	b, err := ipv4Header(p).Marshal()
	require.NoError(t, err)
	require.Len(t, b, 20)
	assert.Equal(t, uint16(20+0x0123), binary.BigEndian.Uint16(b[2:4]), "ip_len")
	assert.Zero(t, binary.BigEndian.Uint16(b[4:6]), "an ID for the kernel to fill")
	assert.Zero(t, binary.BigEndian.Uint16(b[6:8]), "ip_off, without DF")
	assert.Zero(t, binary.BigEndian.Uint16(b[10:12]), "a checksum for the kernel to fill")
}

func TestIPv4Control_PacketInfo(t *testing.T) {
	p := Packet{
		Src:      netip.MustParseAddr("192.0.2.1"),
		Dst:      netip.MustParseAddr("203.0.113.9"),
		Proto:    protoTCP,
		HopLimit: 3,
	}
	msgs, err := unix.ParseSocketControlMessage(ipv4Control(p).Marshal())
	require.NoError(t, err)
	require.Len(t, msgs, 1)
	assert.Equal(t, int32(unix.IPPROTO_IP), msgs[0].Header.Level)
	assert.Equal(t, int32(unix.IP_PKTINFO), msgs[0].Header.Type)

	// struct in_pktinfo: ipi_ifindex, ipi_spec_dst, ipi_addr.
	data := msgs[0].Data
	require.Len(t, data, unix.SizeofInet4Pktinfo)
	assert.Zero(t, binary.NativeEndian.Uint32(data[0:4]),
		"no interface, so the socket's bound one stays")
	assert.Equal(
		t,
		[]byte{192, 0, 2, 1},
		data[4:8],
		"ipi_spec_dst, the source to route with",
	)
}

// TestSenderLive_BoundToDevice_RequireRoot sends one IPv4 fake into a real
// loopback connection from a socket bound to lo with SO_BINDTODEVICE, as
// TUN mode binds it to the physical interface, and checks that the fake
// leaves on lo with its source, routed with IP_PKTINFO.
func TestSenderLive_BoundToDevice_RequireRoot(t *testing.T) {
	testutil.RequireRoot(t)
	client, _ := loopbackConn(t, "tcp4", "127.0.0.1:0")
	src := unmapped(client.LocalAddr())
	dst := unmapped(client.RemoteAddr())

	lo := loopbackInterface(t)
	h, linkType := openLiveCapture(t, lo)
	bindToLo := func(_, _ string, c syscall.RawConn) error {
		var sockErr error
		err := c.Control(func(fd uintptr) {
			sockErr = syscall.SetsockoptString(
				int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, lo.Name,
			)
		})
		if err != nil {
			return err
		}
		if sockErr != nil {
			return fmt.Errorf("set SO_BINDTODEVICE: %w", sockErr)
		}
		return nil
	}
	s, err := Open(netutil.FamilyV4, Options{Control: bindToLo})
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	require.NoError(t, s.Send(fakePacket(t, src, dst)))
	assertFake(t, captureFake(t, h, linkType), src, dst)
}
