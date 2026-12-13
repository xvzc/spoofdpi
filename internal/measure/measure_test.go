package measure

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/packetio/capture"
)

var testServer = netip.MustParseAddrPort("203.0.113.10:443")

// testConfig is the Config of a test: a 1s timeout and a maximum TTL of 16,
// with the system's dialers.
func testConfig() Config {
	return Config{
		Timeout: time.Second,
		MaxTTL:  16,
		Recheck: 10 * time.Millisecond,
		Limit:   50 * time.Millisecond,
	}
}

// fakeConn is a connection that only has a local address.
type fakeConn struct {
	net.Conn
	local *net.TCPAddr
}

func (c *fakeConn) LocalAddr() net.Addr { return c.local }
func (c *fakeConn) Close() error        { return nil }

// localPorts hands out the local ports of fake connections.
var localPorts atomic.Int32

func newFakeConn() *fakeConn {
	port := 40000 + int(localPorts.Add(1))
	return &fakeConn{local: &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: port}}
}

// fakeTCP returns a dialer whose connections complete at the default TTL
// unless baselineErr is set, and at TTL minTTL and above. Lower TTLs fail
// with EHOSTUNREACH, as on Linux.
func fakeTCP(minTTL int, baselineErr error) dialFunc {
	return func(ctx context.Context, ttl int, addr netip.AddrPort) (net.Conn, error) {
		if ttl == 0 && baselineErr != nil {
			return nil, baselineErr
		}
		if ttl != 0 && ttl < minTTL {
			return nil, &net.OpError{
				Op:  "dial",
				Net: "tcp4",
				Err: os.NewSyscallError("connect", syscall.EHOSTUNREACH),
			}
		}
		return newFakeConn(), nil
	}
}

// socketTTL returns the IPv4 TTL set on conn's socket.
func socketTTL(t *testing.T, conn syscall.Conn) int {
	t.Helper()
	raw, err := conn.SyscallConn()
	require.NoError(t, err)
	var ttl int
	var sockErr error
	require.NoError(t, raw.Control(func(fd uintptr) {
		ttl, sockErr = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TTL)
	}))
	require.NoError(t, sockErr)
	return ttl
}

// loopbackPair returns the two ends of a TCP connection on 127.0.0.1.
func loopbackPair(t *testing.T) (client *net.TCPConn, server net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()

	accepted := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		accepted <- c
	}()
	c, err := net.Dial("tcp4", ln.Addr().String())
	require.NoError(t, err)
	server = <-accepted
	require.NotNil(t, server)
	t.Cleanup(func() {
		_ = c.Close()
		_ = server.Close()
	})
	return c.(*net.TCPConn), server
}

// versionNegotiation builds a Version Negotiation packet with the given
// connection IDs and versions.
func versionNegotiation(dcid, scid []byte, versions ...uint32) []byte {
	b := []byte{0x80 | 0x40, 0, 0, 0, 0}
	b = append(b, byte(len(dcid)))
	b = append(b, dcid...)
	b = append(b, byte(len(scid)))
	b = append(b, scid...)
	for _, v := range versions {
		b = binary.BigEndian.AppendUint32(b, v)
	}
	return b
}

// errReadTimeout is the error a capture handle's read returns when its
// read timeout expires.
var errReadTimeout error = syscall.EAGAIN

// fakeSource is a capture handle fed through frames. A read with nothing
// to return fails with errReadTimeout after a short wait, as a capture
// handle with a read timeout does.
type fakeSource struct {
	frames chan []byte
	closed atomic.Bool
}

func newFakeSource() *fakeSource {
	return &fakeSource{frames: make(chan []byte, 64)}
}

func (s *fakeSource) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	select {
	case f := <-s.frames:
		return f, gopacket.CaptureInfo{}, nil
	case <-time.After(10 * time.Millisecond):
		return nil, gopacket.CaptureInfo{}, errReadTimeout
	}
}

func (s *fakeSource) LinkType() layers.LinkType { return layers.LinkTypeEthernet }
func (s *fakeSource) Close()                    { s.closed.Store(true) }

func (s *fakeSource) SetBPFRawInstructionFilter([]capture.BPFInstruction) error {
	return nil
}

func (s *fakeSource) ClearBPF() error { return nil }

// segment describes a TCP segment for segmentFrame.
type segment struct {
	src, dst netip.AddrPort
	ttl      uint8
	seq, ack uint32
	payload  int
	sack     [][2]uint32
}

// segmentFrame builds an Ethernet/IPv4/TCP frame of s, with the ACK flag.
func segmentFrame(t *testing.T, s segment) []byte {
	t.Helper()
	tcp := &layers.TCP{
		SrcPort: layers.TCPPort(s.src.Port()),
		DstPort: layers.TCPPort(s.dst.Port()),
		Seq:     s.seq,
		Ack:     s.ack,
		ACK:     true,
		Window:  65535,
	}
	if len(s.sack) > 0 {
		data := make([]byte, 0, 8*len(s.sack))
		for _, b := range s.sack {
			data = binary.BigEndian.AppendUint32(data, b[0])
			data = binary.BigEndian.AppendUint32(data, b[1])
		}
		tcp.Options = []layers.TCPOption{
			{OptionType: layers.TCPOptionKindNop, OptionLength: 1},
			{OptionType: layers.TCPOptionKindNop, OptionLength: 1},
			{
				OptionType:   layers.TCPOptionKindSACK,
				OptionLength: uint8(2 + len(data)),
				OptionData:   data,
			},
		}
	}
	ip := &layers.IPv4{
		Version: 4, TTL: s.ttl, Protocol: layers.IPProtocolTCP,
		SrcIP: s.src.Addr().AsSlice(), DstIP: s.dst.Addr().AsSlice(),
	}
	require.NoError(t, tcp.SetNetworkLayerForChecksum(ip))
	eth := &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{0, 1, 2, 3, 4, 5},
		DstMAC:       net.HardwareAddr{6, 7, 8, 9, 10, 11},
		EthernetType: layers.EthernetTypeIPv4,
	}
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{ComputeChecksums: true, FixLengths: true}
	require.NoError(t, gopacket.SerializeLayers(buf, opts,
		eth, ip, tcp, gopacket.Payload(make([]byte, s.payload))))
	return buf.Bytes()
}

// TestImportIsolation keeps measure free of spoofdpi's configuration and
// server: of the project's packages, it may import only the ones below.
func TestImportIsolation(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go command not found")
	}
	out, err := exec.Command(goBin, "list", "-deps", ".").Output()
	require.NoError(t, err)

	const module = "github.com/xvzc/spoofdpi/"
	allowed := []string{
		"internal/measure",
		"internal/proto",
		"internal/netutil",
		"internal/ipv6",
		"internal/packetio/capture",
	}
	deps := strings.Fields(string(out))
	for _, dep := range deps {
		if pkg, ok := strings.CutPrefix(dep, module); ok &&
			strings.HasPrefix(pkg, "internal/") {
			assert.True(t, slices.Contains(allowed, pkg), "measure imports %s", dep)
		}
	}
	assert.Contains(t, deps, module+"internal/measure")
}

func TestDialer_TCPSetsTTL(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()
	addr := netip.MustParseAddrPort(ln.Addr().String())

	// Loopback is 0 hops away, so a SYN with TTL 1 completes the
	// handshake.
	conn, err := dialer("tcp4")(context.Background(), 1, addr)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	assert.Equal(t, 1, socketTTL(t, conn.(*net.TCPConn)))

	def, err := dialer("tcp4")(context.Background(), 0, addr)
	require.NoError(t, err)
	defer func() { _ = def.Close() }()
	assert.NotEqual(t, 1, socketTTL(t, def.(*net.TCPConn)), "TTL 0 keeps the default")
}

func TestDialer_UDPSetsTTL(t *testing.T) {
	addr := netip.MustParseAddrPort("127.0.0.1:9")
	conn, err := dialer("udp4")(context.Background(), 7, addr)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	assert.Equal(t, 7, socketTTL(t, conn.(*net.UDPConn)))
}

func TestConfig_Dialers(t *testing.T) {
	var calls []string
	cfg := Config{
		DialTCP: func(context.Context, int, netip.AddrPort) (net.Conn, error) {
			calls = append(calls, "tcp")
			return nil, nil
		},
		DialUDP: func(context.Context, int, netip.AddrPort) (net.Conn, error) {
			calls = append(calls, "udp")
			return nil, nil
		},
	}
	_, _ = cfg.dialTCP()(context.Background(), 0, testServer)
	_, _ = cfg.dialUDP()(context.Background(), 0, testServer)
	assert.Equal(t, []string{"tcp", "udp"}, calls)

	var none Config
	assert.NotNil(t, none.dialTCP(), "the system's dialer")
	assert.NotNil(t, none.dialUDP(), "the system's dialer")
	none.step("connect")
	none.waiting(time.Now(), time.Second)
}

func TestCloseReset(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()

	conn, err := dialer("tcp4")(
		context.Background(),
		0,
		netip.MustParseAddrPort(ln.Addr().String()),
	)
	require.NoError(t, err)
	server, err := ln.Accept()
	require.NoError(t, err)
	defer func() { _ = server.Close() }()

	closeReset(conn)
	require.NoError(t, server.SetReadDeadline(time.Now().Add(5*time.Second)))
	_, err = server.Read(make([]byte, 1))
	assert.ErrorIs(t, err, syscall.ECONNRESET, "the server gets an RST, not a FIN")
}

func TestPositionWait(t *testing.T) {
	assert.Equal(t, minPositionWait, positionWait(time.Millisecond, 2*time.Second))
	assert.Equal(
		t,
		1200*time.Millisecond,
		positionWait(250*time.Millisecond, 2*time.Second),
	)
	assert.Equal(t, 2*time.Second, positionWait(time.Second, 2*time.Second))
	assert.Equal(
		t,
		300*time.Millisecond,
		positionWait(time.Millisecond, 300*time.Millisecond),
	)
}

func TestLocalErrorName(t *testing.T) {
	assert.Equal(t, "EMFILE", LocalErrorName(syscall.EMFILE.Error()))
	assert.Equal(t, "EADDRINUSE", LocalErrorName(syscall.EADDRINUSE.Error()))
	assert.Equal(t, "boom", LocalErrorName("boom"), "not a known one")
	for _, errno := range localErrnos {
		assert.NotEqual(
			t,
			errno.Error(),
			LocalErrorName(errno.Error()),
			"%v has a name",
			errno,
		)
	}
}
