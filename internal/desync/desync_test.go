package desync

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/google/gopacket/layers"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/packetio/capture"
	"github.com/xvzc/spoofdpi/internal/packetio/inject"
	"github.com/xvzc/spoofdpi/internal/packetio/inject/injecttest"
	"github.com/xvzc/spoofdpi/internal/proto"
)

// testCaps allows fakes to IPv4 servers only, as main wires it when IPv6
// fakes are off.
var testCaps = NewFakeCapability(
	nil,
	&FakesOffError{
		Family: netutil.FamilyV6,
		Kind:   FakesOffIPv6NoSender,
		Reason: "the IPv6 sender did not open",
	},
)

// resetCannotFakeWarning makes the next skipped fake warn again, as in a
// new process.
func resetCannotFakeWarning(t *testing.T) {
	t.Helper()
	cannotFakeWarned.Clear()
	t.Cleanup(cannotFakeWarned.Clear)
}

// familyAddrs are a local and a server address of each address family.
var familyAddrs = map[string][2]string{
	"ipv4": {"192.168.1.11", "203.0.113.1"},
	"ipv6": {"2001:db8::11", "2001:db8:1::1"},
}

// familySenders returns the sender that the packets to server go through,
// and the other one, which must stay unused.
func familySenders(
	server net.IP,
	v4, v6 *injecttest.Sender,
) (used, unused *injecttest.Sender) {
	if server.To4() != nil {
		return v4, v6
	}
	return v6, v4
}

// fakeTTLCases are fake TTLs for the connection options a connection was
// given: the base options, or those of the rule it matched.
var fakeTTLCases = []struct {
	name string
	hops stubHops
	conn *config.ConnOptions
	want uint8
}{
	{"base options, not learned", stubHops{}, baseConnOpts(), 7},
	{
		"base options, learned",
		stubHops{hopLearned: true, hops: 16},
		baseConnOpts(),
		15,
	},
	{
		"rule hop-count-default, not learned",
		stubHops{},
		&config.ConnOptions{HopCountDefault: 12, HopCountMax: 255, HopCountOffset: -1},
		11,
	},
	{
		"rule hop-count-default, learned",
		stubHops{hopLearned: true, hops: 16},
		&config.ConnOptions{HopCountDefault: 12, HopCountMax: 255, HopCountOffset: -1},
		15,
	},
	{
		"rule hop-count-offset, learned",
		stubHops{hopLearned: true, hops: 16},
		&config.ConnOptions{HopCountDefault: 8, HopCountMax: 255, HopCountOffset: -5},
		11,
	},
	{
		"rule hop-count-offset, not learned",
		stubHops{},
		&config.ConnOptions{HopCountDefault: 8, HopCountMax: 255, HopCountOffset: -5},
		3,
	},
	{
		"rule hop-count-max",
		stubHops{hopLearned: true, hops: 43},
		&config.ConnOptions{HopCountDefault: 8, HopCountMax: 20, HopCountOffset: -1},
		19,
	},
	{
		"rule hop-count-min",
		stubHops{hopLearned: true, hops: 5},
		&config.ConnOptions{
			HopCountDefault: 8,
			HopCountMin:     10,
			HopCountMax:     255,
			HopCountOffset:  -1,
		},
		9,
	},
}

// TestDesync_UnknownServerGetsDefaultTTL checks that a server missing from
// the hop estimator, never registered or evicted, gets the fake TTL of an
// unlearned one rather than one that reaches it.
func TestDesync_UnknownServerGetsDefaultTTL(t *testing.T) {
	const want = 7 // baseConnOpts' default hop count minus 1

	t.Run("tls", func(t *testing.T) {
		w := &recordingWriter{}
		d := NewTLSDesyncer(zerolog.Nop(), w, NewHopEstimator(), nil, FakeCapability{})
		opts := tlsOpts(1, 100)
		opts.SynAckTimeout = 0

		_, err := d.Desync(
			context.Background(),
			newStubConn("203.0.113.1"),
			fakeMsg(),
			opts,
			baseConnOpts(),
		)
		require.NoError(t, err)
		require.NotEmpty(t, w.packets)
		for _, p := range w.packets {
			assert.Equal(t, uint8(want), p.ttl)
		}
	})

	t.Run("udp", func(t *testing.T) {
		conn := udpConn{
			local:  &net.UDPAddr{IP: net.ParseIP("192.168.1.11"), Port: 50000},
			remote: &net.UDPAddr{IP: net.ParseIP("203.0.113.1"), Port: 443},
		}
		w := &udpWriter{}
		d := NewUDPDesyncer(zerolog.Nop(), w, NewHopEstimator(), FakeCapability{})

		_, err := d.Desync(
			context.Background(),
			conn,
			&config.UDPOptions{FakePreflight: 1, FakePacket: make([]byte, 8)},
			baseConnOpts(),
		)
		require.NoError(t, err)
		require.Equal(t, 1, w.n)
		assert.Equal(t, uint8(want), w.ttl)
	})
}

// TestDesync_LocalLinkIgnoresRuleHopCount checks that a server learned on
// the local link gets no fakes, even when the connection's options would
// raise its hop count.
func TestDesync_LocalLinkIgnoresRuleHopCount(t *testing.T) {
	hops := stubHops{hopLearned: true, hops: 0}
	connOpts := &config.ConnOptions{
		HopCountDefault: 8,
		HopCountMin:     10,
		HopCountMax:     255,
		HopCountOffset:  5,
	}

	t.Run("tls", func(t *testing.T) {
		w := &recordingWriter{}
		d := NewTLSDesyncer(zerolog.Nop(), w, hops, nil, FakeCapability{})
		opts := tlsOpts(1, 100)
		opts.SynAckTimeout = 0

		_, err := d.Desync(
			context.Background(),
			newStubConn("192.168.1.20"),
			fakeMsg(),
			opts,
			connOpts,
		)
		require.NoError(t, err)
		assert.Empty(t, w.packets)
	})

	t.Run("udp", func(t *testing.T) {
		conn := udpConn{
			local:  &net.UDPAddr{IP: net.ParseIP("192.168.1.11"), Port: 50000},
			remote: &net.UDPAddr{IP: net.ParseIP("192.168.1.20"), Port: 443},
		}
		w := &udpWriter{}
		d := NewUDPDesyncer(zerolog.Nop(), w, hops, FakeCapability{})

		_, err := d.Desync(
			context.Background(),
			conn,
			&config.UDPOptions{FakePreflight: 1, FakePacket: make([]byte, 8)},
			connOpts,
		)
		require.NoError(t, err)
		assert.Equal(t, 0, w.n)
	})
}

var (
	ipv4Only = netutil.NewFamilySet(netutil.FamilyV4)
	ipv6Only = netutil.NewFamilySet(netutil.FamilyV6)
	bothFams = netutil.NewFamilySet(netutil.FamilyV4, netutil.FamilyV6)
)

// ipv4Required is the family the stacks must capture on a network with an
// IPv4 egress.
const ipv4Required = netutil.FamilyV4

// linkHandle is a filterHandle on the link type lt.
type linkHandle struct {
	*filterHandle
	lt layers.LinkType
}

func (h *linkHandle) LinkType() layers.LinkType { return h.lt }

// useCaptureHandle makes the stacks open h, or fail with openErr, for the
// rest of the test.
func useCaptureHandle(t *testing.T, h capture.Handle, openErr error) {
	t.Helper()

	orig := newCaptureHandle
	t.Cleanup(func() { newCaptureHandle = orig })
	newCaptureHandle = func(*net.Interface) (capture.Handle, error) {
		return h, openErr
	}
}

// useCaptureHandles makes the stacks open the handle of handles named
// after the interface, or fail with the error of openErrs named after it,
// for the rest of the test. It returns the names of the interfaces
// opened, in order.
func useCaptureHandles(
	t *testing.T,
	handles map[string]capture.Handle,
	openErrs map[string]error,
) *[]string {
	t.Helper()

	orig := newCaptureHandle
	t.Cleanup(func() { newCaptureHandle = orig })
	var opened []string
	newCaptureHandle = func(iface *net.Interface) (capture.Handle, error) {
		opened = append(opened, iface.Name)
		if err := openErrs[iface.Name]; err != nil {
			return nil, err
		}
		h, ok := handles[iface.Name]
		require.True(t, ok, "unexpected interface %s", iface.Name)
		return h, nil
	}
	return &opened
}

// rejectFirstHandle is a filterHandle that rejects the first rejects
// filters installed on it with errRejected.
type rejectFirstHandle struct {
	*filterHandle
	rejects int
}

func (h *rejectFirstHandle) SetBPFRawInstructionFilter(
	f []capture.BPFInstruction,
) error {
	if h.rejects > 0 {
		h.rejects--
		return errRejected
	}
	return h.filterHandle.SetBPFRawInstructionFilter(f)
}

var errRejected = errors.New("program rejected")

// egress returns the egress interface name with the families fams.
func egress(name string, fams netutil.FamilySet) []EgressIface {
	return []EgressIface{{Iface: net.Interface{Name: name}, Fams: fams}}
}

// filterOf returns the program filter builds for lt and fams.
func filterOf(
	t *testing.T,
	filter func(layers.LinkType, netutil.FamilySet) ([]capture.BPFInstruction, error),
	lt layers.LinkType,
	fams netutil.FamilySet,
) []capture.BPFInstruction {
	t.Helper()

	prog, err := filter(lt, fams)
	require.NoError(t, err)
	return prog
}

// stackCase opens a TCP or UDP stack for TestOpenStacks_CaptureFailures.
type stackCase struct {
	name string
	// filter builds the capture filter of the stack.
	filter func(layers.LinkType, netutil.FamilySet) ([]capture.BPFInstruction, error)
	// setErr is the error the stack reports for a rejected filter.
	setErr string
	warn   captureWarnings
	// open opens the stack, which must capture required, and returns its
	// number of sniffers, and a func reporting whether it captures the
	// SYN/ACKs of an address, nil for a stack that learns no sequence
	// numbers.
	open func(
		logger zerolog.Logger,
		ifaces []EgressIface,
		required netutil.Family,
	) (int, func(net.IP) bool, error)
}

var stackCases = []stackCase{
	{
		name:   "tcp",
		filter: capture.SynAckFilter,
		setErr: "set SYN/ACK capture filter: program rejected",
		warn:   tcpCaptureWarnings,
		open: func(
			logger zerolog.Logger,
			ifaces []EgressIface,
			required netutil.Family,
		) (int, func(net.IP) bool, error) {
			s, err := OpenTCPStack("", logger, ifaces, required, Senders{}, NewHopEstimator())
			if err != nil {
				return 0, nil, err
			}
			return len(s.Sniffers), func(ip net.IP) bool { return captures(s, ip) }, nil
		},
	},
	{
		name:   "udp",
		filter: capture.UDPFilter,
		setErr: "set UDP capture filter: program rejected",
		warn:   udpCaptureWarnings,
		open: func(
			logger zerolog.Logger,
			ifaces []EgressIface,
			required netutil.Family,
		) (int, func(net.IP) bool, error) {
			s, err := OpenUDPStack("", logger, ifaces, required, Senders{}, NewHopEstimator())
			if err != nil {
				return 0, nil, err
			}
			return len(s.Sniffers), nil, nil
		},
	},
}

// TestOpenStacks_CaptureFailures checks that only the failures that cost
// IPv4 capture are fatal.
func TestOpenStacks_CaptureFailures(t *testing.T) {
	v4 := net.ParseIP("203.0.113.1")
	v6 := net.ParseIP("2001:db8::1")
	twoIfaces := append(egress("en0", ipv4Only), egress("gif0", ipv6Only)...)

	for _, sc := range stackCases {
		t.Run(sc.name+"/ipv6 interface that does not open", func(t *testing.T) {
			eth := &linkHandle{&filterHandle{}, layers.LinkTypeEthernet}
			useCaptureHandles(t,
				map[string]capture.Handle{"en0": eth},
				map[string]error{"gif0": errRejected})
			var logs bytes.Buffer

			n, captured, err := sc.open(zerolog.New(&logs), twoIfaces, ipv4Required)

			require.NoError(t, err)
			assert.Equal(t, 1, n)
			assert.False(t, eth.closed)
			assert.Contains(t, logs.String(), `"level":"warn"`)
			assert.Contains(t, logs.String(), `"interface":"gif0"`)
			assert.Contains(t, logs.String(), "program rejected")
			assert.Contains(t, logs.String(), sc.warn.none)
			if captured != nil {
				assert.True(t, captured(v4))
				assert.False(t, captured(v6))
			}
		})

		t.Run(sc.name+"/ipv6 interface whose filter is rejected", func(t *testing.T) {
			eth := &linkHandle{&filterHandle{}, layers.LinkTypeEthernet}
			gif := &linkHandle{&filterHandle{setErr: errRejected}, layers.LinkTypeRaw}
			useCaptureHandles(t, map[string]capture.Handle{"en0": eth, "gif0": gif}, nil)
			var logs bytes.Buffer

			n, captured, err := sc.open(zerolog.New(&logs), twoIfaces, ipv4Required)

			require.NoError(t, err)
			assert.Equal(t, 1, n)
			assert.False(t, eth.closed)
			assert.True(t, gif.closed, "the rejected handle is closed")
			assert.Zero(t, gif.reads.Load())
			assert.Contains(t, logs.String(), `"interface":"gif0"`)
			assert.Contains(t, logs.String(), sc.warn.none)
			if captured != nil {
				assert.True(t, captured(v4))
				assert.False(t, captured(v6))
			}
		})

		t.Run(sc.name+"/shared interface falls back to ipv4", func(t *testing.T) {
			eth := &rejectFirstHandle{&filterHandle{}, 1}
			useCaptureHandles(t, map[string]capture.Handle{"en0": eth}, nil)
			var logs bytes.Buffer

			n, captured, err := sc.open(
				zerolog.New(&logs),
				egress("en0", bothFams),
				ipv4Required,
			)

			require.NoError(t, err)
			assert.Equal(t, 1, n)
			assert.False(t, eth.closed)
			assert.Equal(t,
				filterOf(t, sc.filter, layers.LinkTypeEthernet, ipv4Only),
				eth.filter, "the ipv4 filter is installed")
			assert.Contains(t, logs.String(), `"level":"warn"`)
			assert.Contains(t, logs.String(), `"interface":"en0"`)
			assert.Contains(t, logs.String(), sc.warn.ipv6)
			assert.NotContains(t, logs.String(), sc.warn.none)
			if captured != nil {
				assert.True(t, captured(v4))
				assert.False(t, captured(v6))
			}
		})

		t.Run(sc.name+"/shared interface without ipv4 is fatal", func(t *testing.T) {
			eth := &rejectFirstHandle{&filterHandle{}, 2}
			useCaptureHandles(t, map[string]capture.Handle{"en0": eth}, nil)

			_, _, err := sc.open(zerolog.Nop(), egress("en0", bothFams), ipv4Required)

			require.ErrorIs(t, err, errRejected)
			assert.EqualError(t, err, "on en0: "+sc.setErr)
			assert.True(t, eth.closed, "the handle is closed")
		})

		t.Run(sc.name+"/second interface fails fatally", func(t *testing.T) {
			gif := &linkHandle{&filterHandle{}, layers.LinkTypeRaw}
			eth := &linkHandle{&filterHandle{setErr: errRejected}, layers.LinkTypeEthernet}
			opened := useCaptureHandles(t,
				map[string]capture.Handle{"gif0": gif, "en0": eth}, nil)

			_, _, err := sc.open(
				zerolog.Nop(),
				append(egress("gif0", ipv6Only), egress("en0", ipv4Only)...),
				ipv4Required,
			)

			require.ErrorIs(t, err, errRejected)
			assert.EqualError(t, err, "on en0: "+sc.setErr)
			assert.Equal(t, []string{"gif0", "en0"}, *opened)
			assert.True(t, eth.closed, "the failed handle is closed")
			assert.False(t, gif.closed, "the started sniffer keeps its handle")
		})
	}
}

// TestOpenStacks_IPv6Required checks that on an IPv6-only network, where
// IPv6 is the family that must be captured, the failures that cost IPv6
// capture are fatal, and the other failures stay warnings.
func TestOpenStacks_IPv6Required(t *testing.T) {
	v6 := net.ParseIP("2001:db8::1")

	for _, sc := range stackCases {
		t.Run(sc.name+"/ipv6 interface starts", func(t *testing.T) {
			eth := &linkHandle{&filterHandle{}, layers.LinkTypeEthernet}
			useCaptureHandles(t, map[string]capture.Handle{"en0": eth}, nil)
			var logs bytes.Buffer

			n, captured, err := sc.open(
				zerolog.New(&logs), egress("en0", ipv6Only), netutil.FamilyV6,
			)

			require.NoError(t, err)
			assert.Equal(t, 1, n)
			assert.Equal(t,
				filterOf(t, sc.filter, layers.LinkTypeEthernet, ipv6Only),
				eth.filter)
			assert.Empty(t, logs.String())
			if captured != nil {
				assert.True(t, captured(v6))
			}
		})

		t.Run(sc.name+"/ipv6 interface that does not open is fatal", func(t *testing.T) {
			useCaptureHandles(t, nil, map[string]error{"en0": errRejected})

			_, _, err := sc.open(zerolog.Nop(), egress("en0", ipv6Only), netutil.FamilyV6)

			require.ErrorIs(t, err, errRejected)
			assert.EqualError(t, err, "on en0: program rejected")
		})

		t.Run(sc.name+"/ipv6 filter rejected is fatal", func(t *testing.T) {
			eth := &linkHandle{&filterHandle{setErr: errRejected}, layers.LinkTypeEthernet}
			useCaptureHandles(t, map[string]capture.Handle{"en0": eth}, nil)

			_, _, err := sc.open(zerolog.Nop(), egress("en0", ipv6Only), netutil.FamilyV6)

			require.ErrorIs(t, err, errRejected)
			assert.EqualError(t, err, "on en0: "+sc.setErr)
			assert.True(t, eth.closed, "the handle is closed")
		})

		t.Run(sc.name+"/shared interface does not fall back to ipv4", func(t *testing.T) {
			eth := &rejectFirstHandle{&filterHandle{}, 1}
			useCaptureHandles(t, map[string]capture.Handle{"en0": eth}, nil)

			_, _, err := sc.open(zerolog.Nop(), egress("en0", bothFams), netutil.FamilyV6)

			require.ErrorIs(t, err, errRejected)
			assert.True(t, eth.closed, "the handle is closed")
		})

		t.Run(sc.name+"/ipv4 interface failure is a warning", func(t *testing.T) {
			eth := &linkHandle{&filterHandle{}, layers.LinkTypeEthernet}
			useCaptureHandles(t,
				map[string]capture.Handle{"en0": eth},
				map[string]error{"tun0": errRejected})
			var logs bytes.Buffer

			n, _, err := sc.open(
				zerolog.New(&logs),
				append(egress("tun0", ipv4Only), egress("en0", ipv6Only)...),
				netutil.FamilyV6,
			)

			require.NoError(t, err)
			assert.Equal(t, 1, n)
			assert.Contains(t, logs.String(), `"interface":"tun0"`)
			assert.Contains(t, logs.String(), sc.warn.none)
		})

		t.Run(sc.name+"/unsupported link type stays a warning", func(t *testing.T) {
			sll := &linkHandle{&filterHandle{}, layers.LinkTypeLinuxSLL}
			useCaptureHandles(t, map[string]capture.Handle{"en0": sll}, nil)
			var logs bytes.Buffer

			n, _, err := sc.open(
				zerolog.New(&logs), egress("en0", ipv6Only), netutil.FamilyV6,
			)

			require.NoError(t, err)
			assert.Zero(t, n)
			assert.True(t, sll.closed)
			assert.Contains(t, logs.String(), sc.warn.none)
		})
	}
}

type writtenPacket struct {
	ttl     uint8
	payload []byte
	seqAck  SeqAck
	md5     bool
}

type recordingWriter struct {
	packets []writtenPacket
}

func (w *recordingWriter) WriteTCP(seg inject.TCPSegment) error {
	w.packets = append(w.packets, writtenPacket{
		ttl:     seg.HopLimit,
		payload: seg.Payload,
		seqAck:  SeqAck{Seq: seg.Seq, Ack: seg.Ack},
		md5:     seg.MD5Sig != nil,
	})
	return nil
}

// stubHops is a hop registry that has every server registered, with hops
// learned if hopLearned is set.
type stubHops struct {
	hopLearned bool
	hops       uint8
}

func (stubHops) Register(Proto, []netip.Addr) {}

func (stubHops) MarkWarned(Proto, net.IP) bool { return true }

func (s stubHops) Lookup(Proto, net.IP) HopEstimate {
	if !s.hopLearned {
		return HopEstimate{Source: HopSourceDefault}
	}
	return HopEstimate{Hops: s.hops, Source: HopSourceLearned}
}

// baseConnOpts are the default hop-count options.
func baseConnOpts() *config.ConnOptions {
	return &config.ConnOptions{HopCountDefault: 8, HopCountMax: 255, HopCountOffset: -1}
}

// stubConn is a net.Conn with TCP addresses that accepts every write.
type stubConn struct {
	net.Conn
	local, remote *net.TCPAddr
}

func (c *stubConn) LocalAddr() net.Addr { return c.local }

func (c *stubConn) RemoteAddr() net.Addr { return c.remote }

func (c *stubConn) Write(b []byte) (int, error) { return len(b), nil }

func newStubConn(remoteIP string) *stubConn {
	return &stubConn{
		local:  &net.TCPAddr{IP: net.ParseIP("192.168.1.11"), Port: 50000},
		remote: &net.TCPAddr{IP: net.ParseIP(remoteIP), Port: 443},
	}
}

func tlsOpts(fakeCount, chunkSize uint8) *config.HTTPSOptions {
	return &config.HTTPSOptions{
		FakePreflight: fakeCount,
		FakePacket:    []byte(config.FakeClientHello),
		SplitMode:     config.HTTPSSplitModeChunk,
		ChunkSize:     chunkSize,
		SynAckTimeout: 100 * time.Millisecond,
	}
}

// fakeMsg returns the record config.FakeClientHello starts with, read as a
// real Client Hello. The bytes after that record are not part of it.
func fakeMsg() *proto.TLSMessage {
	return mustReadTLS([]byte(config.FakeClientHello))
}

// mustReadTLS returns the TLS record raw, which must be one whole record.
func mustReadTLS(raw []byte) *proto.TLSMessage {
	msg, err := proto.ReadTLSMessage(bytes.NewReader(raw))
	if err != nil {
		panic(err)
	}
	return msg
}

// seqAckSource returns a SeqAckSource that gives the sequence numbers put in
// seqAcks, for the connections of the families in fams.
func seqAckSource(seqAcks *TCPSeqAckStore, fams netutil.FamilySet) *TCPStack {
	return &TCPStack{SeqAcks: seqAcks, Sniffers: []*TCPSniffer{{fams: fams}}}
}

// captures reports whether a sniffer of s captures the SYN/ACKs of ip's
// address family.
func captures(s *TCPStack, ip net.IP) bool {
	return slices.ContainsFunc(s.Sniffers, func(sn *TCPSniffer) bool {
		return sn.Captures(ip)
	})
}

// udpWriter records crafted UDP packets.
type udpWriter struct {
	n        int
	src, dst netip.AddrPort
	ttl      uint8
}

func (w *udpWriter) WriteUDP(d inject.UDPDatagram) error {
	w.n++
	w.src, w.dst = d.Src, d.Dst
	w.ttl = d.HopLimit
	return nil
}

type udpConn struct {
	net.Conn
	local, remote *net.UDPAddr
}

func (c udpConn) LocalAddr() net.Addr { return c.local }

func (c udpConn) RemoteAddr() net.Addr { return c.remote }

// testSenders returns Senders with a recording sender for each family.
func testSenders() (Senders, *injecttest.Sender, *injecttest.Sender) {
	v4, v6 := &injecttest.Sender{}, &injecttest.Sender{}
	return Senders{V4: v4, V6: v6}, v4, v6
}

// sentPacket returns the one packet that v4 or v6 was given.
func sentPacket(t *testing.T, v4, v6 *injecttest.Sender) inject.Packet {
	t.Helper()
	sent := append(v4.Packets(), v6.Packets()...)
	require.Len(t, sent, 1)
	return sent[0]
}

// l4ChecksumValid reports whether the transport checksum of p is valid
// over its IPv4 or IPv6 pseudo-header.
func l4ChecksumValid(p inject.Packet) bool {
	var sum uint32
	add := func(b []byte) {
		for i := 0; i+1 < len(b); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(b[i:]))
		}
		if len(b)%2 == 1 {
			sum += uint32(b[len(b)-1]) << 8
		}
	}
	add(p.Src.AsSlice())
	add(p.Dst.AsSlice())
	sum += uint32(p.Proto) + uint32(len(p.L4))
	add(p.L4)
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return sum == 0xffff
}
