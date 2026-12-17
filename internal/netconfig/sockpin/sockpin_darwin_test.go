//go:build darwin

package sockpin

import (
	"context"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/packetio/capture"
	"github.com/xvzc/spoofdpi/internal/packetio/inject"
	"github.com/xvzc/spoofdpi/internal/sysnet/egress"
	"github.com/xvzc/spoofdpi/internal/testutil"
	"golang.org/x/sys/unix"
)

// internetRoute returns the IPv4 route of the interface the kernel routes
// the internet through, as TUN mode pins its sockets to, or skips the test
// when there is none.
func internetRoute(t *testing.T) *egress.Egress {
	t.Helper()
	iface, localIP, err := egress.InternetInterface()
	if err != nil {
		t.Skipf("no IPv4 default route: %v", err)
	}
	return &egress.Egress{Family: netutil.FamilyV4, Iface: *iface, LocalIP: localIP}
}

// loopbackRoute returns a route of fam through the loopback interface.
func loopbackRoute(t *testing.T, fam netutil.Family) *egress.Egress {
	t.Helper()
	lo, err := net.InterfaceByName("lo0")
	require.NoError(t, err)
	return &egress.Egress{Family: fam, Iface: *lo}
}

// boundIf returns the IP_BOUND_IF of c's socket.
func boundIf(t *testing.T, c syscall.Conn) int {
	t.Helper()
	return getsockoptInt(t, c, unix.IPPROTO_IP, unix.IP_BOUND_IF)
}

// boundIf6 returns the IPV6_BOUND_IF of c's socket.
func boundIf6(t *testing.T, c syscall.Conn) int {
	t.Helper()
	return getsockoptInt(t, c, unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF)
}

// getsockoptInt returns the socket option opt at level of c's socket.
func getsockoptInt(t *testing.T, c syscall.Conn, level, opt int) int {
	t.Helper()
	raw, err := c.SyscallConn()
	require.NoError(t, err)
	var value int
	var sockErr error
	require.NoError(t, raw.Control(func(fd uintptr) {
		value, sockErr = unix.GetsockoptInt(int(fd), level, opt)
	}))
	require.NoError(t, sockErr)
	return value
}

// listenUDP opens a UDP socket on address with control.
func listenUDP(
	t *testing.T,
	network, address string,
	control func(network, address string, c syscall.RawConn) error,
) *net.UDPConn {
	t.Helper()
	lc := net.ListenConfig{Control: control}
	pc, err := lc.ListenPacket(context.Background(), network, address)
	require.NoError(t, err)
	t.Cleanup(func() { _ = pc.Close() })
	return pc.(*net.UDPConn)
}

// listenUDP6Loopback opens a UDP socket on [::1] with control, or skips
// the test when loopback IPv6 is unavailable.
func listenUDP6Loopback(
	t *testing.T,
	control func(network, address string, c syscall.RawConn) error,
) *net.UDPConn {
	t.Helper()
	probe, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 on lo0: %v", err)
	}
	_ = probe.Close()
	return listenUDP(t, "udp6", "[::1]:0", control)
}

func TestControl_Darwin(t *testing.T) {
	assert.Nil(t, Control(nil, 0))
	assert.Nil(t, Control(&egress.Egress{}, 0))

	t.Run("ipv4", func(t *testing.T) {
		rt := loopbackRoute(t, netutil.FamilyV4)
		control := Control(rt, 0)
		require.NotNil(t, control)

		pc := listenUDP(t, "udp4", "127.0.0.1:0", control)
		assert.Equal(t, rt.Iface.Index, boundIf(t, pc))
	})

	t.Run("ipv6", func(t *testing.T) {
		rt := loopbackRoute(t, netutil.FamilyV6)
		control := Control(rt, 0)
		require.NotNil(t, control)

		pc := listenUDP6Loopback(t, control)
		assert.Equal(t, rt.Iface.Index, boundIf6(t, pc))
	})

	// The socket's network decides the option, whatever rt's family.
	for _, fam := range []netutil.Family{0, netutil.FamilyV4} {
		t.Run("ipv6 socket, route family "+fam.String(), func(t *testing.T) {
			rt := loopbackRoute(t, fam)
			pc := listenUDP6Loopback(t, Control(rt, 0))
			assert.Equal(t, rt.Iface.Index, boundIf6(t, pc))
		})
	}
}

func TestSocketFamily(t *testing.T) {
	tcs := []struct {
		network  string
		fallback netutil.Family
		want     netutil.Family
	}{
		{"tcp4", netutil.FamilyV6, netutil.FamilyV4},
		{"udp4", netutil.FamilyV6, netutil.FamilyV4},
		{"ip4", netutil.FamilyV6, netutil.FamilyV4},
		{"ip4:255", netutil.FamilyV6, netutil.FamilyV4},
		{"tcp6", netutil.FamilyV4, netutil.FamilyV6},
		{"udp6", netutil.FamilyV4, netutil.FamilyV6},
		{"ip6:tcp", netutil.FamilyV4, netutil.FamilyV6},
		{"tcp", netutil.FamilyV6, netutil.FamilyV6},
		{"", netutil.FamilyV4, netutil.FamilyV4},
		{"ip:6", 0, 0},
	}
	for _, tc := range tcs {
		t.Run(tc.network, func(t *testing.T) {
			assert.Equal(t, tc.want, socketFamily(tc.network, tc.fallback))
		})
	}
}

// TestBindDialer_UsesControl checks that dialed connections are
// pinned exactly as Control pins the raw sockets of fake packets. A
// UDP connect sends nothing.
func TestBindDialer_UsesControl(t *testing.T) {
	rt := internetRoute(t)
	n := &Binder{egress4: rt}

	var d net.Dialer
	require.NoError(t, n.BindDialer(&d, "udp4", net.IPv4(192, 0, 2, 1)))
	require.NotNil(t, d.Control)
	require.IsType(t, &net.UDPAddr{}, d.LocalAddr, "IPv4 pins the source address")

	c, err := d.Dial("udp4", "192.0.2.1:9")
	require.NoError(t, err)
	defer func() { _ = c.Close() }()
	assert.Equal(t, rt.Iface.Index, boundIf(t, c.(*net.UDPConn)))
}

// TestBindDialer_IPv6 checks that an IPv6 dial is pinned to the IPv6
// egress with IPV6_BOUND_IF and leaves the source address to the kernel.
// The control is checked on a socket of its own: this host may have no
// IPv6 route to dial through.
func TestBindDialer_IPv6(t *testing.T) {
	egress4 := &egress.Egress{
		Family: netutil.FamilyV4,
		Iface:  net.Interface{Index: 999, Name: "en999"},
	}
	egress6 := loopbackRoute(t, netutil.FamilyV6)
	n := &Binder{egress4: egress4, egress6: egress6}

	for _, network := range []string{"tcp", "tcp6", "udp6"} {
		t.Run(network, func(t *testing.T) {
			var d net.Dialer
			require.NoError(t, n.BindDialer(&d, network, net.ParseIP("2001:db8::1")))
			assert.Nil(t, d.LocalAddr, "the kernel picks the source address")
			require.NotNil(t, d.Control)

			pc := listenUDP6Loopback(t, d.Control)
			assert.Equal(t, egress6.Iface.Index, boundIf6(t, pc))
		})
	}
}

func TestBindDialer_NoEgressForFamily(t *testing.T) {
	n := &Binder{egress4: loopbackRoute(t, netutil.FamilyV4)}
	var d net.Dialer
	err := n.BindDialer(&d, "tcp", net.ParseIP("2001:db8::1"))
	require.EqualError(t, err, "no ipv6 egress for target 2001:db8::1")
	assert.Nil(t, d.Control)
	assert.Nil(t, d.LocalAddr)
}

// testNet1 is a TEST-NET-1 address (RFC 5737) that no host answers.
var testNet1 = netip.MustParseAddr("192.0.2.1")

// TestControlLive_RawSocket_RequireRoot pins the raw IPv4 socket of fake packets
// with Control, as TUN mode does, and checks that the pin holds:
//   - the socket's IP_BOUND_IF, read back, is the pinned interface;
//   - pinned to the interface of the default route, a TTL 1 packet to
//     TEST-NET-1 leaves on that interface.
//
// Run it while spoofdpi's TUN mode is up to check that pinned fakes escape
// the TUN's 0/1 and 128/1 routes.
//
// It does not pin to lo0 to see a send fail: darwin ignores IP_BOUND_IF
// set to the loopback interface, and the packet leaves by the default
// route.
func TestControlLive_RawSocket_RequireRoot(t *testing.T) {
	testutil.RequireRoot(t)
	rt := internetRoute(t)
	src, ok := netip.AddrFromSlice(rt.LocalIP)
	require.True(t, ok)
	src = src.Unmap()

	t.Run("default interface", func(t *testing.T) {
		h, err := capture.NewHandleWithReadTimeout(&rt.Iface, 100*time.Millisecond)
		require.NoError(t, err)
		t.Cleanup(h.Close)
		require.NoError(t, h.SetFilter(capture.TCPHosts([]netip.Addr{testNet1})))

		s := openPinned(t, rt)
		require.NoError(t, s.Send(tcpPacket(t, src, testNet1, 47002)))

		seen := false
		for deadline := time.Now().Add(3 * time.Second); !seen && time.Now().Before(deadline); {
			data, _, err := h.ReadPacketData()
			if capture.IsReadTimeout(err) {
				continue
			}
			require.NoError(t, err)
			pkt := gopacket.NewPacket(data, h.LinkType(), gopacket.Default)
			ip4, ok := pkt.NetworkLayer().(*layers.IPv4)
			seen = ok && ip4.TTL == 1
		}
		assert.True(t, seen, "the pinned fake leaves on %s", rt.Iface.Name)
	})
}

// openPinned opens the IPv4 sender of fake packets pinned to rt's
// interface, and checks that the raw socket's IP_BOUND_IF is that
// interface.
func openPinned(t *testing.T, rt *egress.Egress) inject.Sender {
	t.Helper()
	control := Control(rt, 0)
	require.NotNil(t, control)

	boundIndex := -1
	readBack := func(network, address string, c syscall.RawConn) error {
		if err := control(network, address, c); err != nil {
			return err
		}
		var sockErr error
		err := c.Control(func(fd uintptr) {
			boundIndex, sockErr = syscall.GetsockoptInt(
				int(fd), syscall.IPPROTO_IP, syscall.IP_BOUND_IF,
			)
		})
		if err != nil {
			return err
		}
		return sockErr
	}

	s, err := inject.Open(netutil.FamilyV4, inject.Options{Control: readBack})
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })
	assert.Equal(t, rt.Iface.Index, boundIndex, "IP_BOUND_IF of the raw socket")
	return s
}

// tcpPacket returns a TTL 1 ACK segment from src:srcPort to dst:9.
func tcpPacket(t *testing.T, src, dst netip.Addr, srcPort uint16) inject.Packet {
	t.Helper()
	tcp := &layers.TCP{
		SrcPort: layers.TCPPort(srcPort),
		DstPort: 9,
		Seq:     0x5eed0001,
		Ack:     0x5eed0002,
		ACK:     true,
		Window:  12345,
	}
	require.NoError(t, tcp.SetNetworkLayerForChecksum(&layers.IPv4{
		SrcIP:    src.AsSlice(),
		DstIP:    dst.AsSlice(),
		Protocol: layers.IPProtocolTCP,
	}))
	buf := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buf,
		gopacket.SerializeOptions{ComputeChecksums: true, FixLengths: true}, tcp))
	return inject.Packet{Src: src, Dst: dst, Proto: 6, HopLimit: 1, L4: buf.Bytes()}
}
