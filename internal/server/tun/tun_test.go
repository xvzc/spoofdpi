package tun

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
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
	"github.com/xvzc/spoofdpi/internal/rule"
	"github.com/xvzc/spoofdpi/internal/server"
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

type deviceSysNet struct {
	NetworkConfigurator
	// builtFor is the TUN name of the last BuildJobs.
	builtFor string
}

func (s *deviceSysNet) BuildJobs(tunName string) ([]server.NetworkJob, error) {
	s.builtFor = tunName
	return nil, nil
}

// IPv6Forwarding is that of the embedded system network, and false without
// one.
func (s *deviceSysNet) IPv6Forwarding() bool {
	return s.NetworkConfigurator != nil && s.NetworkConfigurator.IPv6Forwarding()
}

// NAT64Prefixes are those of the embedded system network, and none without
// one.
func (s *deviceSysNet) NAT64Prefixes() []netip.Prefix {
	if s.NetworkConfigurator == nil {
		return nil
	}
	return s.NetworkConfigurator.NAT64Prefixes()
}

// newDeviceTUNServer returns a TUNServer whose Start opens device.
func newDeviceTUNServer(netConfig NetworkConfigurator, device tun.Device) *TUNServer {
	s := NewTUNServer(zerolog.Nop(), nil, nil, netConfig)
	s.openDevice = func() (tun.Device, error) { return device, nil }
	return s
}

func TestTUNServer_StopsAndReleasesStack(t *testing.T) {
	device := newBlockingDevice()
	s := newDeviceTUNServer(&deviceSysNet{}, device)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	require.NoError(t, s.Start(ctx))
	require.Len(t, s.netStack.NICInfo(), 1)

	served := make(chan error, 1)
	go func() { served <- s.Wait() }()

	select {
	case <-served:
		t.Fatal("Wait returned before ctx was cancelled")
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

func TestTUNServer_StartWithoutDevice(t *testing.T) {
	s := newDeviceTUNServer(&deviceSysNet{}, nil)

	assert.Error(t, s.Start(context.Background()))
	assert.NoError(t, s.Wait(), "Wait returns at once after a failed Start")
}

func TestTUNServer_StartDeviceError(t *testing.T) {
	errOpen := errors.New("open failed")
	s := NewTUNServer(zerolog.Nop(), nil, nil, &deviceSysNet{})
	s.openDevice = func() (tun.Device, error) { return nil, errOpen }

	assert.ErrorIs(t, s.Start(context.Background()), errOpen)
	assert.NoError(t, s.Wait(), "Wait returns at once after a failed Start")
}

func TestTUNServer_WaitWithoutStart(t *testing.T) {
	s := NewTUNServer(zerolog.Nop(), nil, nil, &deviceSysNet{})

	assert.NoError(t, s.Wait())
}

func TestTUNServer_SetupNetworkJobsUsesDevice(t *testing.T) {
	netConfig := &deviceSysNet{}
	s := newDeviceTUNServer(netConfig, newBlockingDevice())

	_, err := s.SetupNetworkJobs(context.Background())
	require.Error(t, err, "there is no device before Start")

	ctx, cancel := context.WithCancel(context.Background())
	require.NoError(t, s.Start(ctx))
	defer func() {
		cancel()
		assert.NoError(t, s.Wait())
	}()

	_, err = s.SetupNetworkJobs(ctx)
	require.NoError(t, err)
	assert.Equal(t, "test0", netConfig.builtFor)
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

// stackOnlyTUNServer builds a TUNServer's network stack, with its connection
// context set as Start would set it but without the packet pump, so the
// test reads and writes the stack's endpoint itself. It stops the stack
// when the test ends.
func stackOnlyTUNServer(
	t *testing.T,
	tcpHandler *TCPHandler,
	udpHandler *UDPHandler,
	netConfig NetworkConfigurator,
) *TUNServer {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	s := NewTUNServer(zerolog.Nop(), tcpHandler, udpHandler, &deviceSysNet{
		NetworkConfigurator: netConfig,
	})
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
func injectPackets(t *testing.T, s *TUNServer, packets ...[]byte) {
	t.Helper()
	dev := &packetDevice{blockingDevice: newBlockingDevice(), packets: packets}
	s.tunToStack(context.Background(), zerolog.Nop(), s.ep, dev)
}

// readPacket returns the next packet the stack writes towards the TUN, or
// nil if none arrives within timeout.
func readPacket(t *testing.T, s *TUNServer, timeout time.Duration) gopacket.Packet {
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

func TestTUNServer_IPv6TCPGetsReset(t *testing.T) {
	s := stackOnlyTUNServer(t, nil, nil, nil)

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

func TestTUNServer_IPv6UDPGetsPortUnreachable(t *testing.T) {
	s := stackOnlyTUNServer(t, nil, nil, nil)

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

// gVisor answers an echo request to any address itself, so a ping to a
// refused IPv6 destination still gets a reply.
func TestTUNServer_IPv6EchoIsAnsweredByStack(t *testing.T) {
	s := stackOnlyTUNServer(t, nil, nil, nil)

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

func TestTUNServer_IPv4UDPIsHandled(t *testing.T) {
	netConfig := &dialCountingSysNet{}
	udpHandler := NewUDPHandler(
		zerolog.Nop(),
		desync.NewUDPDesyncer(zerolog.Nop(), nil, nil, nil),
		rule.NewRuleSet(),
		&config.RuntimeConfig{},
	)
	s := stackOnlyTUNServer(t, nil, udpHandler, netConfig)

	udpLayer := &layers.UDP{SrcPort: 40000, DstPort: 443}
	injectPackets(
		t,
		s,
		serializeIP(t, ipv4Header(layers.IPProtocolUDP), udpLayer, []byte("quic")),
	)

	assert.Eventually(t, func() bool { return netConfig.dials.Load() == 1 },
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

// ipv6ForwardingSysNet forwards IPv6, captures the NAT64 prefixes nat64,
// and records the network and address
// of each dial, which it then fails, so a flow that gets as far as dialing
// ends without touching the network.
type ipv6ForwardingSysNet struct {
	NetworkConfigurator
	nat64  []netip.Prefix
	mu     sync.Mutex
	dialed []string
}

func (s *ipv6ForwardingSysNet) IPv6Forwarding() bool { return true }

func (s *ipv6ForwardingSysNet) NAT64Prefixes() []netip.Prefix { return s.nat64 }

func (s *ipv6ForwardingSysNet) BindDialer(d *net.Dialer, _ string, _ net.IP) error {
	d.Control = func(network, address string, _ syscall.RawConn) error {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.dialed = append(s.dialed, network+" "+address)
		return errors.New("dial disabled in test")
	}
	return nil
}

func (s *ipv6ForwardingSysNet) dials() []string {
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

func TestTUNServer_IPv6ForwardingUDPReachesHandler(t *testing.T) {
	udpHandler := NewUDPHandler(
		zerolog.Nop(),
		desync.NewUDPDesyncer(zerolog.Nop(), nil, nil, nil),
		rule.NewRuleSet(),
		&config.RuntimeConfig{},
	)
	netConfig := &ipv6ForwardingSysNet{}
	s := stackOnlyTUNServer(t, nil, udpHandler, netConfig)

	udpLayer := &layers.UDP{SrcPort: 40000, DstPort: 443}
	injectPackets(t, s, serializeIP(
		t, ipv6HeaderTo(layers.IPProtocolUDP, testDst6), udpLayer, []byte("quic"),
	))

	assert.Eventually(t, func() bool { return len(netConfig.dials()) > 0 },
		2*time.Second, 10*time.Millisecond, "the udp handler must dial the destination")
	assert.Equal(t, []string{"udp6 [2001:db8::1]:443"}, netConfig.dials())
	assert.Nil(
		t,
		readPacket(t, s, 100*time.Millisecond),
		"the datagram must not be refused",
	)
}

// A datagram to an address of the captured NAT64 prefix is forwarded to
// that address as it is, and dropped when the prefix is not captured.
func TestTUNServer_NAT64UDPReachesHandler(t *testing.T) {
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
			udpHandler := NewUDPHandler(
				zerolog.Nop(),
				desync.NewUDPDesyncer(zerolog.Nop(), nil, nil, nil),
				rule.NewRuleSet(),
				&config.RuntimeConfig{},
			)
			netConfig := &ipv6ForwardingSysNet{nat64: tc.nat64}
			s := stackOnlyTUNServer(t, nil, udpHandler, netConfig)

			udpLayer := &layers.UDP{SrcPort: 40000, DstPort: 443}
			injectPackets(t, s, serializeIP(
				t, ipv6HeaderTo(layers.IPProtocolUDP, nat64Dst), udpLayer, []byte("quic"),
			))

			// The read path drops a packet before it returns, while a
			// forwarded one reaches the handler later.
			if tc.want != nil {
				assert.Eventually(t, func() bool { return len(netConfig.dials()) > 0 },
					2*time.Second, 10*time.Millisecond,
					"the udp handler must dial the destination")
			}
			assert.Nil(t, readPacket(t, s, 100*time.Millisecond), "the stack must not answer")
			assert.Equal(t, tc.want, netConfig.dials())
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
func TestTUNServer_DropsNonGlobalIPv6(t *testing.T) {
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
			netConfig := &ipv6ForwardingSysNet{}
			udpHandler := NewUDPHandler(
				zerolog.Nop(),
				desync.NewUDPDesyncer(zerolog.Nop(), nil, nil, nil),
				rule.NewRuleSet(),
				&config.RuntimeConfig{},
			)
			tcpHandler := NewTCPHandler(
				zerolog.Nop(),
				desync.NewTLSDesyncer(zerolog.Nop(), nil, nil, nil, nil),
				server.NewTLSAlertWatcher(),
				rule.NewRuleSet(),
				&config.RuntimeConfig{},
			)
			tcpDialer := newFakeDialer(t)
			tcpHandler.dial = tcpDialer.dial
			s := stackOnlyTUNServer(t, tcpHandler, udpHandler, netConfig)

			injectPackets(t, s, tc.packet)

			assert.Nil(t, readPacket(t, s, 200*time.Millisecond), "the stack must not answer")
			assert.Empty(t, tcpDialer.dials(), "the tcp handler must not get the packet")
			assert.Empty(t, netConfig.dials(), "no handler may get the packet")
		})
	}
}

// An idle stack with IPv6 enabled writes nothing towards the TUN: it sends
// no MLD report, router solicitation or DAD probe of its own.
func TestTUNServer_IdleStackWritesNothing(t *testing.T) {
	s := stackOnlyTUNServer(t, nil, nil, &ipv6ForwardingSysNet{})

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
