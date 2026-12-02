package desync

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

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

// fakeLive is a live capture that records the starts asked of it and
// fails each with the next of startErrs, if any is left and not nil.
type fakeLive struct {
	startErrs []error
	// starts are the families of each start, and kinds whether it was a
	// start of SYN/ACKs ("tcp") or of UDP ("udp").
	starts []netutil.FamilySet
	kinds  []string
	closed bool
	// synAck and udp are the callbacks of the capture that started.
	synAck func(capture.SynAck)
	udp    func(capture.UDPPacket)
}

func (l *fakeLive) start(kind string, fams netutil.FamilySet) error {
	l.starts = append(l.starts, fams)
	l.kinds = append(l.kinds, kind)
	if len(l.startErrs) == 0 {
		return nil
	}
	err := l.startErrs[0]
	l.startErrs = l.startErrs[1:]
	return err
}

func (l *fakeLive) StartSynAcks(
	fams netutil.FamilySet,
	fn func(capture.SynAck),
) error {
	if err := l.start("tcp", fams); err != nil {
		return err
	}
	l.synAck = fn
	return nil
}

func (l *fakeLive) StartUDP(fams netutil.FamilySet, fn func(capture.UDPPacket)) error {
	if err := l.start("udp", fams); err != nil {
		return err
	}
	l.udp = fn
	return nil
}

func (l *fakeLive) Close() { l.closed = true }

// started reports whether a capture started on l.
func (l *fakeLive) started() bool { return l.synAck != nil || l.udp != nil }

// errUnsupportedLink is the error of a start on a link type the capture
// filters do not support.
var errUnsupportedLink = fmt.Errorf(
	"build capture filter: %w: 113",
	capture.ErrUnsupportedLinkType,
)

// useLiveCapture makes the stacks open l, or fail with openErr, for the
// rest of the test.
func useLiveCapture(t *testing.T, l *fakeLive, openErr error) {
	t.Helper()

	orig := openLiveCapture
	t.Cleanup(func() { openLiveCapture = orig })
	openLiveCapture = func(*net.Interface) (liveCapture, error) {
		if openErr != nil {
			return nil, openErr
		}
		return l, nil
	}
}

// useLiveCaptures makes the stacks open the live capture of lives named
// after the interface, or fail with the error of openErrs named after it,
// for the rest of the test. It returns the names of the interfaces
// opened, in order.
func useLiveCaptures(
	t *testing.T,
	lives map[string]*fakeLive,
	openErrs map[string]error,
) *[]string {
	t.Helper()

	orig := openLiveCapture
	t.Cleanup(func() { openLiveCapture = orig })
	var opened []string
	openLiveCapture = func(iface *net.Interface) (liveCapture, error) {
		opened = append(opened, iface.Name)
		if err := openErrs[iface.Name]; err != nil {
			return nil, err
		}
		l, ok := lives[iface.Name]
		require.True(t, ok, "unexpected interface %s", iface.Name)
		return l, nil
	}
	return &opened
}

var errRejected = errors.New("program rejected")

// egress returns the egress interface name with the families fams.
func egress(name string, fams netutil.FamilySet) []EgressIface {
	return []EgressIface{{Iface: net.Interface{Name: name}, Fams: fams}}
}

// stackCase opens a TCP or UDP stack for TestOpenStacks_CaptureFailures.
type stackCase struct {
	name string
	// kind is the kind of capture fakeLive records for the stack.
	kind string
	warn captureWarnings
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
		name: "tcp",
		kind: "tcp",
		warn: tcpCaptureWarnings,
		open: func(
			logger zerolog.Logger,
			ifaces []EgressIface,
			required netutil.Family,
		) (int, func(net.IP) bool, error) {
			s, err := OpenTCPStack(
				"",
				logger,
				ifaces,
				required,
				inject.Senders{},
				NewHopEstimator(),
			)
			if err != nil {
				return 0, nil, err
			}
			return len(s.Sniffers), func(ip net.IP) bool { return captures(s, ip) }, nil
		},
	},
	{
		name: "udp",
		kind: "udp",
		warn: udpCaptureWarnings,
		open: func(
			logger zerolog.Logger,
			ifaces []EgressIface,
			required netutil.Family,
		) (int, func(net.IP) bool, error) {
			s, err := OpenUDPStack(
				"",
				logger,
				ifaces,
				required,
				inject.Senders{},
				NewHopEstimator(),
			)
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
			eth := &fakeLive{}
			useLiveCaptures(t,
				map[string]*fakeLive{"en0": eth},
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
			eth := &fakeLive{}
			gif := &fakeLive{startErrs: []error{errRejected}}
			useLiveCaptures(t, map[string]*fakeLive{"en0": eth, "gif0": gif}, nil)
			var logs bytes.Buffer

			n, captured, err := sc.open(zerolog.New(&logs), twoIfaces, ipv4Required)

			require.NoError(t, err)
			assert.Equal(t, 1, n)
			assert.False(t, eth.closed)
			assert.True(t, gif.closed, "the rejected capture is closed")
			assert.Equal(t, []netutil.FamilySet{ipv6Only}, gif.starts,
				"an interface without ipv4 is not retried")
			assert.False(t, gif.started())
			assert.Contains(t, logs.String(), `"interface":"gif0"`)
			assert.Contains(t, logs.String(), sc.warn.none)
			if captured != nil {
				assert.True(t, captured(v4))
				assert.False(t, captured(v6))
			}
		})

		t.Run(sc.name+"/shared interface falls back to ipv4", func(t *testing.T) {
			eth := &fakeLive{startErrs: []error{errRejected}}
			opened := useLiveCaptures(t, map[string]*fakeLive{"en0": eth}, nil)
			var logs bytes.Buffer

			n, captured, err := sc.open(
				zerolog.New(&logs),
				egress("en0", bothFams),
				ipv4Required,
			)

			require.NoError(t, err)
			assert.Equal(t, 1, n)
			assert.Equal(t, []string{"en0"}, *opened, "the retry reuses the capture")
			assert.False(t, eth.closed)
			assert.True(t, eth.started())
			assert.Equal(t, []netutil.FamilySet{bothFams, ipv4Only}, eth.starts,
				"both families first, then ipv4")
			assert.Equal(t, []string{sc.kind, sc.kind}, eth.kinds)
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
			eth := &fakeLive{startErrs: []error{errRejected, errRejected}}
			useLiveCaptures(t, map[string]*fakeLive{"en0": eth}, nil)

			_, _, err := sc.open(zerolog.Nop(), egress("en0", bothFams), ipv4Required)

			require.ErrorIs(t, err, errRejected)
			assert.EqualError(t, err, "on en0: program rejected")
			assert.Equal(t, []netutil.FamilySet{bothFams, ipv4Only}, eth.starts)
			assert.True(t, eth.closed, "the capture is closed")
		})

		t.Run(sc.name+"/second interface fails fatally", func(t *testing.T) {
			gif := &fakeLive{}
			eth := &fakeLive{startErrs: []error{errRejected}}
			opened := useLiveCaptures(t,
				map[string]*fakeLive{"gif0": gif, "en0": eth}, nil)

			_, _, err := sc.open(
				zerolog.Nop(),
				append(egress("gif0", ipv6Only), egress("en0", ipv4Only)...),
				ipv4Required,
			)

			require.ErrorIs(t, err, errRejected)
			assert.EqualError(t, err, "on en0: program rejected")
			assert.Equal(t, []string{"gif0", "en0"}, *opened)
			assert.True(t, eth.closed, "the failed capture is closed")
			assert.False(t, gif.closed, "the started sniffer keeps its capture")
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
			eth := &fakeLive{}
			useLiveCaptures(t, map[string]*fakeLive{"en0": eth}, nil)
			var logs bytes.Buffer

			n, captured, err := sc.open(
				zerolog.New(&logs), egress("en0", ipv6Only), netutil.FamilyV6,
			)

			require.NoError(t, err)
			assert.Equal(t, 1, n)
			assert.Equal(t, []netutil.FamilySet{ipv6Only}, eth.starts)
			assert.Equal(t, []string{sc.kind}, eth.kinds)
			assert.Empty(t, logs.String())
			if captured != nil {
				assert.True(t, captured(v6))
			}
		})

		t.Run(sc.name+"/ipv6 interface that does not open is fatal", func(t *testing.T) {
			useLiveCaptures(t, nil, map[string]error{"en0": errRejected})

			_, _, err := sc.open(zerolog.Nop(), egress("en0", ipv6Only), netutil.FamilyV6)

			require.ErrorIs(t, err, errRejected)
			assert.EqualError(t, err, "on en0: program rejected")
		})

		t.Run(sc.name+"/ipv6 filter rejected is fatal", func(t *testing.T) {
			eth := &fakeLive{startErrs: []error{errRejected}}
			useLiveCaptures(t, map[string]*fakeLive{"en0": eth}, nil)

			_, _, err := sc.open(zerolog.Nop(), egress("en0", ipv6Only), netutil.FamilyV6)

			require.ErrorIs(t, err, errRejected)
			assert.EqualError(t, err, "on en0: program rejected")
			assert.True(t, eth.closed, "the capture is closed")
		})

		t.Run(sc.name+"/shared interface does not fall back to ipv4", func(t *testing.T) {
			eth := &fakeLive{startErrs: []error{errRejected}}
			useLiveCaptures(t, map[string]*fakeLive{"en0": eth}, nil)

			_, _, err := sc.open(zerolog.Nop(), egress("en0", bothFams), netutil.FamilyV6)

			require.ErrorIs(t, err, errRejected)
			assert.Equal(t, []netutil.FamilySet{bothFams}, eth.starts)
			assert.True(t, eth.closed, "the capture is closed")
		})

		t.Run(sc.name+"/ipv4 interface failure is a warning", func(t *testing.T) {
			eth := &fakeLive{}
			useLiveCaptures(t,
				map[string]*fakeLive{"en0": eth},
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
			sll := &fakeLive{startErrs: []error{errUnsupportedLink}}
			useLiveCaptures(t, map[string]*fakeLive{"en0": sll}, nil)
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

// testSenders returns inject.Senders with a recording sender for each family.
func testSenders() (inject.Senders, *injecttest.Sender, *injecttest.Sender) {
	v4, v6 := &injecttest.Sender{}, &injecttest.Sender{}
	return inject.Senders{V4: v4, V6: v6}, v4, v6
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
