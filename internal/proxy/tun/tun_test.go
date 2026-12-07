package tun

import (
	"context"
	"encoding/json"
	"errors"
	"io"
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
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/desync"
	"github.com/xvzc/spoofdpi/internal/logging"
	"github.com/xvzc/spoofdpi/internal/proxy"
	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
)

// blockingDevice is a tun.Device whose Read blocks until Close.
type blockingDevice struct {
	closeOnce sync.Once
	closed    chan struct{}
}

func newBlockingDevice() *blockingDevice {
	return &blockingDevice{closed: make(chan struct{})}
}

func (d *blockingDevice) File() *os.File { return nil }

func (d *blockingDevice) Read([][]byte, []int, int) (int, error) {
	<-d.closed
	return 0, os.ErrClosed
}

func (d *blockingDevice) Write(
	bufs [][]byte,
	_ int,
) (int, error) {
	return len(bufs), nil
}
func (d *blockingDevice) MTU() (int, error) { return 1500, nil }

func (d *blockingDevice) Name() (string, error)    { return "test0", nil }
func (d *blockingDevice) Events() <-chan tun.Event { return nil }
func (d *blockingDevice) BatchSize() int           { return 1 }

func (d *blockingDevice) Close() error {
	d.closeOnce.Do(func() { close(d.closed) })
	return nil
}

// newDeviceProxy returns a Proxy whose Start opens device.
func newDeviceProxy(device tun.Device) *Proxy {
	s := NewProxy(zerolog.Nop(), "test0", nil, nil, nil)
	s.openDevice = func() (tun.Device, error) { return device, nil }
	return s
}

func TestProxy_StopsAndReleasesStack(t *testing.T) {
	device := newBlockingDevice()
	s := newDeviceProxy(device)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	require.NoError(t, s.Start(ctx))
	require.Len(t, s.netStack.NICInfo(), 1)

	served := make(chan error, 1)
	go func() { served <- s.Wait() }()

	select {
	case err := <-served:
		t.Fatalf("Wait returned %v before ctx was cancelled", err)
	case <-time.After(20 * time.Millisecond):
	}

	start := time.Now()
	cancel()

	select {
	case err := <-served:
		assert.NoError(t, err)
		assert.Less(t, time.Since(start), 2*time.Second)
	case <-time.After(5 * time.Second):
		t.Fatal("Wait did not return after ctx was cancelled")
	}

	select {
	case <-device.closed:
	default:
		t.Fatal("the server did not close the tun device")
	}
	assert.Empty(t, s.netStack.NICInfo(), "the server must destroy the network stack")
}

func TestProxy_StartWithoutDevice(t *testing.T) {
	s := newDeviceProxy(nil)

	assert.Error(t, s.Start(context.Background()))
	assert.NoError(t, s.Wait(), "Wait returns at once after a failed Start")
}

func TestProxy_StartDeviceError(t *testing.T) {
	errOpen := errors.New("open failed")
	s := NewProxy(zerolog.Nop(), "test0", nil, nil, nil)
	s.openDevice = func() (tun.Device, error) { return nil, errOpen }

	assert.ErrorIs(t, s.Start(context.Background()), errOpen)
	assert.NoError(t, s.Wait(), "Wait returns at once after a failed Start")
}

func TestProxy_WaitWithoutStart(t *testing.T) {
	s := NewProxy(zerolog.Nop(), "test0", nil, nil, nil)

	assert.NoError(t, s.Wait())
}

func TestProxy_DeviceName(t *testing.T) {
	s := newDeviceProxy(newBlockingDevice())

	_, err := s.DeviceName()
	require.Error(t, err, "there is no device before Start")

	ctx, cancel := context.WithCancel(context.Background())
	require.NoError(t, s.Start(ctx))
	defer func() {
		cancel()
		assert.NoError(t, s.Wait())
	}()

	name, err := s.DeviceName()
	require.NoError(t, err)
	assert.Equal(t, "test0", name)
	assert.Equal(t, "test0", s.Addr())
}

// packetDevice is a tun.Device whose Read returns one queued packet per
// call and reports the device as closed once the queue is empty.
type packetDevice struct {
	*blockingDevice
	packets [][]byte
}

func (d *packetDevice) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	if len(d.packets) == 0 {
		return 0, os.ErrClosed
	}
	sizes[0] = copy(bufs[0][offset:], d.packets[0])
	d.packets = d.packets[1:]
	return 1, nil
}

// stackOnlyProxy builds a Proxy's network stack, with its connection
// context set as Start would set it but without the packet pump, so the
// test reads and writes the stack's endpoint itself. It stops the stack
// when the test ends.
func stackOnlyProxy(
	t *testing.T,
	tcpHandler *TCPHandler,
	udpHandler *UDPHandler,
	nat64 []netip.Prefix,
) *Proxy {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	s := NewProxy(zerolog.Nop(), "test0", tcpHandler, udpHandler, nat64)
	stk, ep, err := s.newNetStack(zerolog.Nop())
	require.NoError(t, err)
	s.netStack, s.ep, s.serveCtx = stk, ep, ctx
	t.Cleanup(func() {
		cancel()
		s.conns.Wait(2 * time.Second)
		s.netStack.Destroy()
	})
	return s
}

// injectPackets feeds packets to the server's stack through the TUN read
// path.
func injectPackets(t *testing.T, s *Proxy, packets ...[]byte) {
	t.Helper()
	dev := &packetDevice{blockingDevice: newBlockingDevice(), packets: packets}
	s.tunToStack(context.Background(), zerolog.Nop(), s.ep, dev)
}

// readPacket returns the next packet the stack writes towards the TUN, or
// nil if none arrives within timeout.
func readPacket(t *testing.T, s *Proxy, timeout time.Duration) gopacket.Packet {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	pkt := s.ep.ReadContext(ctx)
	if pkt == nil {
		return nil
	}
	defer pkt.DecRef()
	raw := pkt.ToView().AsSlice()
	first := layers.LayerTypeIPv4
	if raw[0]>>4 == 6 {
		first = layers.LayerTypeIPv6
	}
	return gopacket.NewPacket(raw, first, gopacket.Default)
}

// serializeIP builds an IP packet from an IPv4 or IPv6 header, a TCP or
// UDP header, and a payload, with valid lengths and checksums.
func serializeIP(
	t *testing.T,
	ip gopacket.NetworkLayer,
	transport gopacket.SerializableLayer,
	payload []byte,
) []byte {
	t.Helper()
	switch l := transport.(type) {
	case *layers.TCP:
		require.NoError(t, l.SetNetworkLayerForChecksum(ip))
	case *layers.UDP:
		require.NoError(t, l.SetNetworkLayerForChecksum(ip))
	}
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	require.NoError(t, gopacket.SerializeLayers(
		buf,
		opts,
		ip.(gopacket.SerializableLayer),
		transport,
		gopacket.Payload(payload),
	))
	return buf.Bytes()
}

var (
	testClient6 = net.ParseIP("2001:db8::1")
	testServer6 = net.ParseIP("2001:db8::2")
	testClient4 = net.ParseIP("10.0.0.1").To4()
	testServer4 = net.ParseIP("203.0.113.1").To4()
)

func ipv6Header(next layers.IPProtocol) *layers.IPv6 {
	return &layers.IPv6{
		Version:    6,
		NextHeader: next,
		HopLimit:   64,
		SrcIP:      testClient6,
		DstIP:      testServer6,
	}
}

func ipv4Header(proto layers.IPProtocol) *layers.IPv4 {
	return &layers.IPv4{
		Version:  4,
		IHL:      5,
		TTL:      64,
		Protocol: proto,
		SrcIP:    testClient4,
		DstIP:    testServer4,
	}
}

func TestProxy_IPv6TCPGetsReset(t *testing.T) {
	s := stackOnlyProxy(t, nil, nil, nil)

	syn := &layers.TCP{SrcPort: 40000, DstPort: 443, Seq: 1000, SYN: true, Window: 65535}
	injectPackets(t, s, serializeIP(t, ipv6Header(layers.IPProtocolTCP), syn, nil))

	pkt := readPacket(t, s, 2*time.Second)
	require.NotNil(t, pkt, "the stack must answer the SYN")

	ip6, ok := pkt.Layer(layers.LayerTypeIPv6).(*layers.IPv6)
	require.True(t, ok, "the answer must be IPv6: %v", pkt)
	assert.True(t, ip6.SrcIP.Equal(testServer6), "RST must come from the destination")
	assert.True(t, ip6.DstIP.Equal(testClient6))

	tcpLayer, ok := pkt.Layer(layers.LayerTypeTCP).(*layers.TCP)
	require.True(t, ok, "the answer must be TCP: %v", pkt)
	assert.True(t, tcpLayer.RST, "the answer must be a RST")
	assert.False(t, tcpLayer.SYN, "the connection must not be accepted")
	assert.Equal(t, layers.TCPPort(443), tcpLayer.SrcPort)
	assert.Equal(t, layers.TCPPort(40000), tcpLayer.DstPort)
	assert.Equal(t, uint32(1001), tcpLayer.Ack)
}

func TestProxy_IPv6UDPGetsPortUnreachable(t *testing.T) {
	s := stackOnlyProxy(t, nil, nil, nil)

	udpLayer := &layers.UDP{SrcPort: 40000, DstPort: 443}
	injectPackets(
		t,
		s,
		serializeIP(t, ipv6Header(layers.IPProtocolUDP), udpLayer, []byte("quic")),
	)

	pkt := readPacket(t, s, 2*time.Second)
	require.NotNil(t, pkt, "the stack must answer the datagram")

	ip6, ok := pkt.Layer(layers.LayerTypeIPv6).(*layers.IPv6)
	require.True(t, ok, "the answer must be IPv6: %v", pkt)
	assert.True(t, ip6.SrcIP.Equal(testServer6), "ICMPv6 must come from the destination")
	assert.True(t, ip6.DstIP.Equal(testClient6))

	icmp, ok := pkt.Layer(layers.LayerTypeICMPv6).(*layers.ICMPv6)
	require.True(t, ok, "the answer must be ICMPv6: %v", pkt)
	assert.Equal(
		t,
		layers.CreateICMPv6TypeCode(
			layers.ICMPv6TypeDestinationUnreachable,
			layers.ICMPv6CodePortUnreachable,
		),
		icmp.TypeCode,
	)
}

// Once SetIPv6Forwarding turns forwarding off again, IPv6 is refused as
// before it was turned on.
func TestProxy_IPv6RefusedAfterForwardingOff(t *testing.T) {
	s := stackOnlyProxy(t, nil, nil, nil)
	s.SetIPv6Forwarding(true)
	s.SetIPv6Forwarding(false)

	udpLayer := &layers.UDP{SrcPort: 40000, DstPort: 443}
	injectPackets(
		t,
		s,
		serializeIP(t, ipv6Header(layers.IPProtocolUDP), udpLayer, []byte("quic")),
	)

	pkt := readPacket(t, s, 2*time.Second)
	require.NotNil(t, pkt, "the stack must answer the datagram")
	icmp, ok := pkt.Layer(layers.LayerTypeICMPv6).(*layers.ICMPv6)
	require.True(t, ok, "the answer must be ICMPv6: %v", pkt)
	assert.Equal(
		t,
		layers.CreateICMPv6TypeCode(
			layers.ICMPv6TypeDestinationUnreachable,
			layers.ICMPv6CodePortUnreachable,
		),
		icmp.TypeCode,
	)
}

// gVisor answers an echo request to any address itself, so a ping to a
// refused IPv6 destination still gets a reply.
func TestProxy_IPv6EchoIsAnsweredByStack(t *testing.T) {
	s := stackOnlyProxy(t, nil, nil, nil)

	echo := &layers.ICMPv6{
		TypeCode: layers.CreateICMPv6TypeCode(layers.ICMPv6TypeEchoRequest, 0),
	}
	ip := ipv6Header(layers.IPProtocolICMPv6)
	require.NoError(t, echo.SetNetworkLayerForChecksum(ip))
	buf := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(
		buf,
		gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true},
		ip,
		echo,
		&layers.ICMPv6Echo{Identifier: 1, SeqNumber: 1},
	))
	injectPackets(t, s, buf.Bytes())

	pkt := readPacket(t, s, 2*time.Second)
	require.NotNil(t, pkt, "the stack must answer the echo request")

	ip6, ok := pkt.Layer(layers.LayerTypeIPv6).(*layers.IPv6)
	require.True(t, ok, "the answer must be IPv6: %v", pkt)
	assert.True(
		t,
		ip6.SrcIP.Equal(testServer6),
		"the reply must come from the destination",
	)

	icmp, ok := pkt.Layer(layers.LayerTypeICMPv6).(*layers.ICMPv6)
	require.True(t, ok, "the answer must be ICMPv6: %v", pkt)
	assert.Equal(t, uint8(layers.ICMPv6TypeEchoReply), icmp.TypeCode.Type())
}

func TestProxy_IPv4UDPIsHandled(t *testing.T) {
	dialer := &dialCounter{}
	udpHandler := NewUDPHandler(
		zerolog.Nop(),
		desync.NewUDPDesyncer(zerolog.Nop(), nil, nil, nil),
		newPolicy(t, &config.RuntimeConfig{}, config.RuleSets{}),
		dialer.BindDialer,
	)
	s := stackOnlyProxy(t, nil, udpHandler, nil)

	udpLayer := &layers.UDP{SrcPort: 40000, DstPort: 443}
	injectPackets(
		t,
		s,
		serializeIP(t, ipv4Header(layers.IPProtocolUDP), udpLayer, []byte("quic")),
	)

	assert.Eventually(t, func() bool { return dialer.dials.Load() == 1 },
		2*time.Second, 10*time.Millisecond, "the udp handler must dial the destination")
	assert.Nil(
		t,
		readPacket(t, s, 100*time.Millisecond),
		"the datagram must not be refused",
	)
}

func TestNetworkProtocol(t *testing.T) {
	tcs := []struct {
		name   string
		packet []byte
		want   tcpip.NetworkProtocolNumber
		wantOK bool
	}{
		{"ipv4", []byte{0x45}, ipv4.ProtocolNumber, true},
		{"ipv6", []byte{0x60}, ipv6.ProtocolNumber, true},
		{"unknown version", []byte{0x00}, 0, false},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := networkProtocol(tc.packet)
			assert.Equal(t, tc.wantOK, ok)
			assert.Equal(t, tc.want, got)
		})
	}
}

// dialRecorder records the network and address of each dial, which it
// then fails, so a flow that gets as far as dialing ends without touching
// the network.
type dialRecorder struct {
	mu     sync.Mutex
	dialed []string
}

func (s *dialRecorder) BindDialer(d *net.Dialer, _ string, _ net.IP) error {
	d.Control = func(network, address string, _ syscall.RawConn) error {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.dialed = append(s.dialed, network+" "+address)
		return errors.New("dial disabled in test")
	}
	return nil
}

func (s *dialRecorder) dials() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.dialed...)
}

// testDst6 is a global unicast IPv6 destination.
var testDst6 = net.ParseIP("2001:db8::1")

// ipv6HeaderTo is an IPv6 header from testClient6 to dst.
func ipv6HeaderTo(next layers.IPProtocol, dst net.IP) *layers.IPv6 {
	ip := ipv6Header(next)
	ip.DstIP = dst
	return ip
}

func TestProxy_IPv6ForwardingUDPReachesHandler(t *testing.T) {
	dialer := &dialRecorder{}
	udpHandler := NewUDPHandler(
		zerolog.Nop(),
		desync.NewUDPDesyncer(zerolog.Nop(), nil, nil, nil),
		newPolicy(t, &config.RuntimeConfig{}, config.RuleSets{}),
		dialer.BindDialer,
	)
	s := stackOnlyProxy(t, nil, udpHandler, nil)
	s.SetIPv6Forwarding(true)

	udpLayer := &layers.UDP{SrcPort: 40000, DstPort: 443}
	injectPackets(t, s, serializeIP(
		t, ipv6HeaderTo(layers.IPProtocolUDP, testDst6), udpLayer, []byte("quic"),
	))

	assert.Eventually(t, func() bool { return len(dialer.dials()) > 0 },
		2*time.Second, 10*time.Millisecond, "the udp handler must dial the destination")
	assert.Equal(t, []string{"udp6 [2001:db8::1]:443"}, dialer.dials())
	assert.Nil(
		t,
		readPacket(t, s, 100*time.Millisecond),
		"the datagram must not be refused",
	)
}

// A datagram to an address of the captured NAT64 prefix is forwarded to
// that address as it is, and dropped when the prefix is not captured.
func TestProxy_NAT64UDPReachesHandler(t *testing.T) {
	nat64Dst := net.ParseIP("64:ff9b::c000:221")
	tcs := []struct {
		name  string
		nat64 []netip.Prefix
		want  []string
	}{
		{
			name:  "captured prefix",
			nat64: []netip.Prefix{netip.MustParsePrefix("64:ff9b::/96")},
			want:  []string{"udp6 [64:ff9b::c000:221]:443"},
		},
		{name: "no prefix", nat64: nil, want: nil},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			dialer := &dialRecorder{}
			udpHandler := NewUDPHandler(
				zerolog.Nop(),
				desync.NewUDPDesyncer(zerolog.Nop(), nil, nil, nil),
				newPolicy(t, &config.RuntimeConfig{}, config.RuleSets{}),
				dialer.BindDialer,
			)
			s := stackOnlyProxy(t, nil, udpHandler, tc.nat64)
			s.SetIPv6Forwarding(true)

			udpLayer := &layers.UDP{SrcPort: 40000, DstPort: 443}
			injectPackets(t, s, serializeIP(
				t, ipv6HeaderTo(layers.IPProtocolUDP, nat64Dst), udpLayer, []byte("quic"),
			))

			// The read path drops a packet before it returns, while a
			// forwarded one reaches the handler later.
			if tc.want != nil {
				assert.Eventually(t, func() bool { return len(dialer.dials()) > 0 },
					2*time.Second, 10*time.Millisecond,
					"the udp handler must dial the destination")
			}
			assert.Nil(t, readPacket(t, s, 100*time.Millisecond), "the stack must not answer")
			assert.Equal(t, tc.want, dialer.dials())
		})
	}
}

// icmpv6Packet builds an ICMPv6 packet of type typ from src to dst with
// body after the ICMPv6 header.
func icmpv6Packet(t *testing.T, src, dst net.IP, typ uint8, body []byte) []byte {
	t.Helper()
	ip := &layers.IPv6{
		Version:    6,
		NextHeader: layers.IPProtocolICMPv6,
		HopLimit:   255,
		SrcIP:      src,
		DstIP:      dst,
	}
	icmp := &layers.ICMPv6{TypeCode: layers.CreateICMPv6TypeCode(typ, 0)}
	require.NoError(t, icmp.SetNetworkLayerForChecksum(ip))
	buf := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(
		buf,
		gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true},
		ip,
		icmp,
		gopacket.Payload(body),
	))
	return buf.Bytes()
}

// Packets the host sends on its own on the TUN link, and any IPv6 packet
// not to a global unicast address, never reach the stack, so the stack
// answers none of them even while it forwards IPv6.
func TestProxy_DropsNonGlobalIPv6(t *testing.T) {
	linkLocal := net.ParseIP("fe80::1")
	syn := func() *layers.TCP {
		return &layers.TCP{
			SrcPort: 40000,
			DstPort: 443,
			Seq:     1000,
			SYN:     true,
			Window:  65535,
		}
	}
	echo := func(dst net.IP) []byte {
		return icmpv6Packet(
			t,
			testClient6,
			dst,
			layers.ICMPv6TypeEchoRequest,
			[]byte{0, 1, 0, 1},
		)
	}

	tcs := []struct {
		name   string
		packet []byte
	}{
		{
			"mld report to ff02::16",
			icmpv6Packet(
				t,
				linkLocal,
				net.ParseIP("ff02::16"),
				layers.ICMPv6TypeMLDv2MulticastListenerReportMessageV2,
				make([]byte, 4),
			),
		},
		{
			"router solicitation to ff02::2",
			icmpv6Packet(
				t,
				linkLocal,
				net.ParseIP("ff02::2"),
				layers.ICMPv6TypeRouterSolicitation,
				make([]byte, 4),
			),
		},
		{"echo to a link-local address", echo(net.ParseIP("fe80::2"))},
		{"echo to a unique local address", echo(net.ParseIP("fd53:7064::2"))},
		{
			"tcp syn to a link-local address",
			serializeIP(
				t,
				ipv6HeaderTo(layers.IPProtocolTCP, net.ParseIP("fe80::2")),
				syn(),
				nil,
			),
		},
		{
			"tcp syn to a unique local address",
			serializeIP(
				t,
				ipv6HeaderTo(layers.IPProtocolTCP, net.ParseIP("fd00::2")),
				syn(),
				nil,
			),
		},
		{
			"udp to a link-local address",
			serializeIP(
				t,
				ipv6HeaderTo(layers.IPProtocolUDP, net.ParseIP("fe80::2")),
				&layers.UDP{SrcPort: 40000, DstPort: 5353},
				[]byte("mdns"),
			),
		},
		{"truncated ipv6 header", []byte{0x60, 0, 0, 0, 0, 0, 58, 255}},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			dialer := &dialRecorder{}
			udpHandler := NewUDPHandler(
				zerolog.Nop(),
				desync.NewUDPDesyncer(zerolog.Nop(), nil, nil, nil),
				newPolicy(t, &config.RuntimeConfig{}, config.RuleSets{}),
				dialer.BindDialer,
			)
			tcpHandler := NewTCPHandler(
				zerolog.Nop(),
				desync.NewTLSDesyncer(zerolog.Nop(), nil, nil, nil, nil),
				proxy.NewTLSAlertWatcher(),
				newPolicy(t, &config.RuntimeConfig{}, config.RuleSets{}),
				noBind,
			)
			tcpDialer := newFakeDialer(t)
			tcpHandler.dial = tcpDialer.dial
			s := stackOnlyProxy(t, tcpHandler, udpHandler, nil)
			s.SetIPv6Forwarding(true)

			injectPackets(t, s, tc.packet)

			assert.Nil(t, readPacket(t, s, 200*time.Millisecond), "the stack must not answer")
			assert.Empty(t, tcpDialer.dials(), "the tcp handler must not get the packet")
			assert.Empty(t, dialer.dials(), "no handler may get the packet")
		})
	}
}

// An idle stack with IPv6 enabled writes nothing towards the TUN: it sends
// no MLD report, router solicitation or DAD probe of its own.
func TestProxy_IdleStackWritesNothing(t *testing.T) {
	s := stackOnlyProxy(t, nil, nil, nil)
	s.SetIPv6Forwarding(true)

	// Router solicitations wait up to a second before the first one, and
	// MLD reports go out within a second of the NIC coming up.
	assert.Nil(t, readPacket(t, s, 2*time.Second), "an idle stack must write nothing")
}

func TestDropsIPv6(t *testing.T) {
	packetTo := func(dst string) []byte {
		p := make([]byte, header.IPv6MinimumSize)
		p[0] = 0x60
		a := netip.MustParseAddr(dst).As16()
		copy(p[24:], a[:])
		return p
	}

	nat64 := []netip.Prefix{
		netip.MustParsePrefix("64:ff9b::/96"),
		netip.MustParsePrefix("fd00:64::/64"),
	}
	tcs := []struct {
		name   string
		packet []byte
		nat64  []netip.Prefix
		want   bool
	}{
		{"global unicast", packetTo("2001:db8::1"), nil, false},
		{"global unicast with nat64", packetTo("2001:db8::1"), nat64, false},
		{"well-known nat64 without nat64", packetTo("64:ff9b::c000:221"), nil, true},
		{"well-known nat64", packetTo("64:ff9b::c000:221"), nat64, false},
		{"network-specific nat64", packetTo("fd00:64::c0:2:2100:0"), nat64, false},
		{"next to the nat64 prefix", packetTo("64:ff9b:1::c000:221"), nat64, true},
		{"link-local with nat64", packetTo("fe80::1"), nat64, true},
		{"unique local with nat64", packetTo("fd53:7064::1"), nat64, true},
		{"top of global unicast", packetTo("3fff:ffff::1"), nil, false},
		{"below global unicast", packetTo("1fff:ffff::1"), nil, true},
		{"above global unicast", packetTo("4000::1"), nil, true},
		{"link-local", packetTo("fe80::1"), nil, true},
		{"unique local", packetTo("fd53:7064::1"), nil, true},
		{"multicast", packetTo("ff02::16"), nil, true},
		{"unspecified", packetTo("::"), nil, true},
		{
			"shorter than a header",
			packetTo("2001:db8::1")[:header.IPv6MinimumSize-1],
			nil,
			true,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, dropsIPv6(tc.packet, tc.nat64))
		})
	}
}

// tcpFamily is an IP family a forwarder test runs over.
type tcpFamily struct {
	name string
	// header returns the IP header of a packet from the client to the
	// destination.
	header func() gopacket.NetworkLayer
	// dial is the dial the forwarder makes for the destination, port 443.
	dial string
}

var tcpFamilies = []tcpFamily{
	{
		name:   "ipv4",
		header: func() gopacket.NetworkLayer { return ipv4Header(layers.IPProtocolTCP) },
		dial:   "tcp 203.0.113.1:443",
	},
	{
		name: "ipv6",
		header: func() gopacket.NetworkLayer {
			return ipv6HeaderTo(layers.IPProtocolTCP, testDst6)
		},
		dial: "tcp [2001:db8::1]:443",
	},
}

// listenTCPForwarder starts a Proxy that forwards IPv6, with a TCP
// handler without rules that dials with the returned fakeDialer.
func listenTCPForwarder(t *testing.T) (*Proxy, *fakeDialer) {
	t.Helper()
	h := NewTCPHandler(
		zerolog.Nop(),
		desync.NewTLSDesyncer(zerolog.Nop(), nil, nil, nil, nil),
		proxy.NewTLSAlertWatcher(),
		newPolicy(t, &config.RuntimeConfig{}, config.RuleSets{}),
		noBind,
	)
	dialer := newFakeDialer(t)
	h.dial = dialer.dial
	s := stackOnlyProxy(t, h, nil, nil)
	s.SetIPv6Forwarding(true)
	return s, dialer
}

// injectTCP feeds a TCP segment from the client of family f to the stack.
func injectTCP(t *testing.T, s *Proxy, f tcpFamily, seg *layers.TCP) {
	t.Helper()
	injectPackets(t, s, serializeIP(t, f.header(), seg, nil))
}

func clientSYN() *layers.TCP {
	return &layers.TCP{SrcPort: 40000, DstPort: 443, Seq: 1000, SYN: true, Window: 65535}
}

// readTCP returns the next TCP segment the stack writes towards the TUN,
// or nil if none arrives within timeout.
func readTCP(t *testing.T, s *Proxy, timeout time.Duration) *layers.TCP {
	t.Helper()
	pkt := readPacket(t, s, timeout)
	if pkt == nil {
		return nil
	}
	seg, ok := pkt.Layer(layers.LayerTypeTCP).(*layers.TCP)
	require.True(t, ok, "the answer must be TCP: %v", pkt)
	return seg
}

// The forwarder accepts a connection only once its dial succeeds: the
// client gets no SYN/ACK while the dial is pending, a SYN it retransmits
// then makes no second dial, and the handshake completes once, after the
// dial, handing the connection to the handler.
func TestProxy_TCPDialsBeforeHandshake(t *testing.T) {
	for _, f := range tcpFamilies {
		t.Run(f.name, func(t *testing.T) {
			s, dialer := listenTCPForwarder(t)
			dialer.hold = make(chan struct{})

			injectTCP(t, s, f, clientSYN())
			require.Eventually(t, func() bool { return len(dialer.dials()) == 1 },
				2*time.Second, 10*time.Millisecond, "the forwarder must dial")
			assert.Nil(t, readTCP(t, s, 200*time.Millisecond),
				"no SYN/ACK while the dial is pending")

			injectTCP(t, s, f, clientSYN())
			assert.Nil(t, readTCP(t, s, 200*time.Millisecond),
				"a retransmitted SYN is not answered while the dial is pending")
			assert.Equal(
				t,
				[]string{f.dial},
				dialer.dials(),
				"a retransmitted SYN dials once",
			)

			close(dialer.hold)
			synAck := readTCP(t, s, 2*time.Second)
			require.NotNil(t, synAck, "the stack must answer once the dial succeeds")
			assert.True(t, synAck.SYN && synAck.ACK, "the answer must be a SYN-ACK")
			assert.False(t, synAck.RST)
			assert.Equal(t, uint32(1001), synAck.Ack)
			assert.Nil(
				t,
				readTCP(t, s, 200*time.Millisecond),
				"the handshake is answered once",
			)

			injectTCP(t, s, f, &layers.TCP{
				SrcPort: 40000,
				DstPort: 443,
				Seq:     1001,
				Ack:     synAck.Seq + 1,
				ACK:     true,
				Window:  65535,
			})
			assert.Eventually(t, func() bool { return s.conns.Active() == 1 },
				2*time.Second, 10*time.Millisecond, "the tcp handler must get the connection")
			assert.Equal(t, []string{f.dial}, dialer.dials())
		})
	}
}

// A destination that cannot be dialed gets a RST and never a SYN/ACK, so
// the client sees a refused connection.
func TestProxy_TCPRefusedWithoutHandshake(t *testing.T) {
	for _, f := range tcpFamilies {
		t.Run(f.name, func(t *testing.T) {
			s, dialer := listenTCPForwarder(t)
			dialer.err = errors.New("connection refused")

			injectTCP(t, s, f, clientSYN())

			rst := readTCP(t, s, 2*time.Second)
			require.NotNil(t, rst, "the stack must answer the SYN")
			assert.True(t, rst.RST, "the answer must be a RST")
			assert.False(t, rst.SYN, "the connection must not be accepted")
			assert.Equal(t, uint32(1001), rst.Ack)
			assert.Nil(t, readTCP(t, s, 200*time.Millisecond), "nothing follows the RST")
			assert.Zero(t, s.conns.Active())
			assert.Equal(t, []string{f.dial}, dialer.dials())
		})
	}
}

// Shutting down while a dial is pending ends the dial and refuses the
// connection.
func TestProxy_TCPShutdownDuringDial(t *testing.T) {
	s, dialer := listenTCPForwarder(t)
	dialer.hold = make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.serveCtx = ctx

	f := tcpFamilies[0]
	injectTCP(t, s, f, clientSYN())
	require.Eventually(t, func() bool { return dialer.active.Load() == 1 },
		2*time.Second, 10*time.Millisecond, "the forwarder must dial")

	cancel()

	rst := readTCP(t, s, 2*time.Second)
	require.NotNil(t, rst, "the stack must answer the SYN")
	assert.True(t, rst.RST, "the answer must be a RST")
	assert.False(t, rst.SYN, "the connection must not be accepted")
	assert.Eventually(t, func() bool { return dialer.active.Load() == 0 },
		2*time.Second, 10*time.Millisecond, "the dial must end")
	assert.Zero(t, s.conns.Active())
}

// traceRecorder records the message and the trace ID of each log event.
type traceRecorder struct {
	mu     sync.Mutex
	traces map[string]string
}

func (r *traceRecorder) Run(e *zerolog.Event, _ zerolog.Level, msg string) {
	ctx := e.GetCtx()
	if ctx == nil {
		return
	}
	id, _ := logging.TraceIDFromContext(ctx)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.traces[msg] = id
}

func (r *traceRecorder) trace(msg string) (string, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	id, ok := r.traces[msg]
	return id, ok
}

// The logs of the dial and of the handler of a connection carry the same
// trace ID.
func TestProxy_TCPDialSharesTraceID(t *testing.T) {
	rules := config.RuleSets{Conn: []config.Rule[config.ConnSettings]{
		kindRule("addr", cidrMatch(testDstCIDR), config.ConnSettings{}),
	}}
	recorder := &traceRecorder{traces: map[string]string{}}
	h := NewTCPHandler(
		zerolog.New(io.Discard).Level(zerolog.TraceLevel).Hook(recorder),
		desync.NewTLSDesyncer(zerolog.Nop(), nil, nil, nil, nil),
		proxy.NewTLSAlertWatcher(),
		newPolicy(t, &config.RuntimeConfig{}, rules),
		noBind,
	)
	dialer := newFakeDialer(t)
	h.dial = dialer.dial
	s := stackOnlyProxy(t, h, nil, nil)
	s.SetIPv6Forwarding(true)

	f := tcpFamilies[0]
	injectTCP(t, s, f, clientSYN())
	synAck := readTCP(t, s, 2*time.Second)
	require.NotNil(t, synAck)
	require.True(t, synAck.SYN && synAck.ACK)
	injectTCP(t, s, f, &layers.TCP{
		SrcPort: 40000,
		DstPort: 443,
		Seq:     1001,
		Ack:     synAck.Seq + 1,
		ACK:     true,
		Window:  65535,
	})

	require.Eventually(t, func() bool {
		_, ok := recorder.trace("new remote conn")
		return ok
	}, 2*time.Second, 10*time.Millisecond, "the handler must log the connection")
	dialID, ok := recorder.trace("match")
	require.True(t, ok, "Dial must log the rule it matched")
	handleID, _ := recorder.trace("new remote conn")
	assert.Equal(t, dialID, handleID)
	assert.NotEqual(t, "0000000000000000", dialID)
}

// Shutting down while the handshake waits for the client closes the
// connection to the server at once.
func TestProxy_TCPShutdownDuringHandshake(t *testing.T) {
	s, dialer := listenTCPForwarder(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.serveCtx = ctx

	injectTCP(t, s, tcpFamilies[0], clientSYN())
	synAck := readTCP(t, s, 2*time.Second)
	require.NotNil(t, synAck)
	require.True(t, synAck.SYN && synAck.ACK)

	cancel()

	upstream := dialer.upstream(t, 0)
	// net.Pipe refuses a deadline once the other end is closed, which is the
	// outcome the test waits for, so only the read decides.
	_ = upstream.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err := upstream.Read(make([]byte, 1))
	assert.ErrorIs(t, err, io.EOF, "the connection to the server must be closed")
}

// matchedRules returns the kinds and names of the rules in the trace
// "match" summaries of logs, as "kind/name,name" with the names in the
// order the rules apply, in the order they were logged.
func matchedRules(t *testing.T, logs string) []string {
	t.Helper()

	var rules []string
	for _, line := range strings.Split(strings.TrimSpace(logs), "\n") {
		if line == "" {
			continue
		}
		var entry struct {
			Message string `json:"message"`
			Summary struct {
				Kind  string `json:"kind"`
				Rules []struct {
					Name string `json:"name"`
				} `json:"rules"`
			} `json:"summary"`
		}
		require.NoError(t, json.Unmarshal([]byte(line), &entry))
		if entry.Message == "match" {
			var names []string
			for _, r := range entry.Summary.Rules {
				names = append(names, r.Name)
			}
			rules = append(rules, entry.Summary.Kind+"/"+strings.Join(names, ","))
		}
	}
	return rules
}

// newPolicy returns the Policy of rules over base, without NAT64.
func newPolicy(
	t *testing.T,
	base *config.RuntimeConfig,
	rules config.RuleSets,
) *proxy.Policy {
	t.Helper()
	p, err := proxy.NewPolicy(base, rules, nil)
	require.NoError(t, err)
	return p
}

// kindRule returns a rule of settings s that matches match and sets every
// option of its kind, so that it applies s whole.
func kindRule[S any](
	name string,
	match config.RuleMatch,
	s S,
) config.Rule[S] {
	return config.Rule[S]{Name: name, Match: match, Settings: s, Keys: allRuleKeys[S]()}
}

// allRuleKeys returns the key of every option of the rules of settings S.
func allRuleKeys[S any]() map[string]bool {
	var options [][]string
	switch any(*new(S)).(type) {
	case config.DNSOptions:
		options = append(options, optionKeys(config.DNSRuleOptions.Options))
	case config.ConnSettings:
		options = append(options, optionKeys(config.ConnRuleOptions.Options))
	case config.DesyncOptions:
		options = append(options,
			optionKeys(config.TLSRuleOptions.Options),
			optionKeys(config.QUICRuleOptions.Options),
			optionKeys(config.UDPRuleOptions.Options),
		)
	}
	set := map[string]bool{}
	for _, keys := range options {
		for _, key := range keys {
			set[key] = true
		}
	}
	return set
}

func optionKeys[S any](options []config.RuleOption[S]) []string {
	keys := make([]string, len(options))
	for i, opt := range options {
		keys[i] = opt.Key
	}
	return keys
}

// domainMatch returns a match of domains.
func domainMatch(domains ...string) config.RuleMatch {
	return config.RuleMatch{Domains: domains}
}

// cidrMatch returns a match of cidrs.
func cidrMatch(cidrs ...string) config.RuleMatch {
	var m config.RuleMatch
	for _, c := range cidrs {
		m.CIDRs = append(m.CIDRs, netip.MustParsePrefix(c))
	}
	return m
}

// testDstCIDR is a range of the destinations the tests dial.
const testDstCIDR = "203.0.113.0/24"
