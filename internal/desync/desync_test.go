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

var errRejected = errors.New("program rejected")

// egress returns the egress interface name with the families fams.
func egress(name string, fams netutil.FamilySet) EgressIface {
	return EgressIface{Iface: net.Interface{Name: name}, Fams: fams}
}

// egressCapture is an egress interface and the capture opened on it.
type egressCapture struct {
	e    EgressIface
	live *fakeLive
}

// stackCase captures with a TCP or UDP stack for TestStacks_Capture.
type stackCase struct {
	name string
	// kind is the kind of capture fakeLive records for the stack.
	kind string
	warn captureWarnings
	// capture makes a stack that logs to logger and captures each of caps
	// on it, which must capture required, in order and up to the first
	// that fails, as spoofdpi does with the captures it opens. It returns
	// the stack's number of sniffers, and a func reporting whether it
	// captures the SYN/ACKs of an address, nil for a stack that learns no
	// sequence numbers.
	capture func(
		logger zerolog.Logger,
		required netutil.Family,
		caps ...egressCapture,
	) (int, func(net.IP) bool, error)
	// skip makes a stack that logs to logger and skips the capture of e,
	// which err kept from opening.
	skip func(logger zerolog.Logger, e EgressIface, err error)
}

var stackCases = []stackCase{
	{
		name: "tcp",
		kind: "tcp",
		warn: tcpCaptureWarnings,
		capture: func(
			logger zerolog.Logger,
			required netutil.Family,
			caps ...egressCapture,
		) (int, func(net.IP) bool, error) {
			s := NewTCPStack("", logger, inject.Senders{}, NewHopEstimator())
			for _, c := range caps {
				if err := s.Capture(c.e, required, c.live); err != nil {
					return 0, nil, err
				}
			}
			return len(s.Sniffers), func(ip net.IP) bool { return captures(s, ip) }, nil
		},
		skip: func(logger zerolog.Logger, e EgressIface, err error) {
			NewTCPStack("", logger, inject.Senders{}, NewHopEstimator()).
				SkipCapture(e, err)
		},
	},
	{
		name: "udp",
		kind: "udp",
		warn: udpCaptureWarnings,
		capture: func(
			logger zerolog.Logger,
			required netutil.Family,
			caps ...egressCapture,
		) (int, func(net.IP) bool, error) {
			s := NewUDPStack("", logger, inject.Senders{}, NewHopEstimator())
			for _, c := range caps {
				if err := s.Capture(c.e, required, c.live); err != nil {
					return 0, nil, err
				}
			}
			return len(s.Sniffers), nil, nil
		},
		skip: func(logger zerolog.Logger, e EgressIface, err error) {
			NewUDPStack("", logger, inject.Senders{}, NewHopEstimator()).
				SkipCapture(e, err)
		},
	},
}

// TestStacks_Capture checks that only the failures that cost IPv4 capture
// are fatal.
func TestStacks_Capture(t *testing.T) {
	v4 := net.ParseIP("203.0.113.1")
	v6 := net.ParseIP("2001:db8::1")

	for _, sc := range stackCases {
		t.Run(sc.name+"/ipv6 interface whose filter is rejected", func(t *testing.T) {
			eth := &fakeLive{}
			gif := &fakeLive{startErrs: []error{errRejected}}
			var logs bytes.Buffer

			n, captured, err := sc.capture(zerolog.New(&logs), ipv4Required,
				egressCapture{egress("en0", ipv4Only), eth},
				egressCapture{egress("gif0", ipv6Only), gif})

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
			var logs bytes.Buffer

			n, captured, err := sc.capture(zerolog.New(&logs), ipv4Required,
				egressCapture{egress("en0", bothFams), eth})

			require.NoError(t, err)
			assert.Equal(t, 1, n)
			assert.False(t, eth.closed)
			assert.True(t, eth.started())
			assert.Equal(t, []netutil.FamilySet{bothFams, ipv4Only}, eth.starts,
				"both families first, then ipv4 on the same capture")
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

			_, _, err := sc.capture(zerolog.Nop(), ipv4Required,
				egressCapture{egress("en0", bothFams), eth})

			require.ErrorIs(t, err, errRejected)
			assert.EqualError(t, err, "on en0: program rejected")
			assert.Equal(t, []netutil.FamilySet{bothFams, ipv4Only}, eth.starts)
			assert.True(t, eth.closed, "the capture is closed")
		})

		t.Run(sc.name+"/second interface fails fatally", func(t *testing.T) {
			gif := &fakeLive{}
			eth := &fakeLive{startErrs: []error{errRejected}}

			_, _, err := sc.capture(zerolog.Nop(), ipv4Required,
				egressCapture{egress("gif0", ipv6Only), gif},
				egressCapture{egress("en0", ipv4Only), eth})

			require.ErrorIs(t, err, errRejected)
			assert.EqualError(t, err, "on en0: program rejected")
			assert.True(t, gif.started())
			assert.True(t, eth.closed, "the failed capture is closed")
			assert.False(t, gif.closed, "the started sniffer keeps its capture")
		})
	}
}

// TestStacks_Capture_IPv6Required checks that on an IPv6-only network,
// where IPv6 is the family that must be captured, the failures that cost
// IPv6 capture are fatal, and the other failures stay warnings.
func TestStacks_Capture_IPv6Required(t *testing.T) {
	v6 := net.ParseIP("2001:db8::1")

	for _, sc := range stackCases {
		t.Run(sc.name+"/ipv6 interface starts", func(t *testing.T) {
			eth := &fakeLive{}
			var logs bytes.Buffer

			n, captured, err := sc.capture(zerolog.New(&logs), netutil.FamilyV6,
				egressCapture{egress("en0", ipv6Only), eth})

			require.NoError(t, err)
			assert.Equal(t, 1, n)
			assert.Equal(t, []netutil.FamilySet{ipv6Only}, eth.starts)
			assert.Equal(t, []string{sc.kind}, eth.kinds)
			assert.Empty(t, logs.String())
			if captured != nil {
				assert.True(t, captured(v6))
			}
		})

		t.Run(sc.name+"/ipv6 filter rejected is fatal", func(t *testing.T) {
			eth := &fakeLive{startErrs: []error{errRejected}}

			_, _, err := sc.capture(zerolog.Nop(), netutil.FamilyV6,
				egressCapture{egress("en0", ipv6Only), eth})

			require.ErrorIs(t, err, errRejected)
			assert.EqualError(t, err, "on en0: program rejected")
			assert.True(t, eth.closed, "the capture is closed")
		})

		t.Run(sc.name+"/shared interface does not fall back to ipv4", func(t *testing.T) {
			eth := &fakeLive{startErrs: []error{errRejected}}

			_, _, err := sc.capture(zerolog.Nop(), netutil.FamilyV6,
				egressCapture{egress("en0", bothFams), eth})

			require.ErrorIs(t, err, errRejected)
			assert.Equal(t, []netutil.FamilySet{bothFams}, eth.starts)
			assert.True(t, eth.closed, "the capture is closed")
		})

		t.Run(sc.name+"/ipv4 interface failure is a warning", func(t *testing.T) {
			tun := &fakeLive{startErrs: []error{errRejected}}
			eth := &fakeLive{}
			var logs bytes.Buffer

			n, _, err := sc.capture(zerolog.New(&logs), netutil.FamilyV6,
				egressCapture{egress("tun0", ipv4Only), tun},
				egressCapture{egress("en0", ipv6Only), eth})

			require.NoError(t, err)
			assert.Equal(t, 1, n)
			assert.True(t, tun.closed)
			assert.Contains(t, logs.String(), `"interface":"tun0"`)
			assert.Contains(t, logs.String(), sc.warn.none)
		})

		t.Run(sc.name+"/unsupported link type stays a warning", func(t *testing.T) {
			sll := &fakeLive{startErrs: []error{errUnsupportedLink}}
			var logs bytes.Buffer

			n, _, err := sc.capture(zerolog.New(&logs), netutil.FamilyV6,
				egressCapture{egress("en0", ipv6Only), sll})

			require.NoError(t, err)
			assert.Zero(t, n)
			assert.True(t, sll.closed)
			assert.Contains(t, logs.String(), sc.warn.none)
		})
	}
}

func TestStacks_SkipCapture(t *testing.T) {
	for _, sc := range stackCases {
		t.Run(sc.name, func(t *testing.T) {
			var logs bytes.Buffer

			sc.skip(zerolog.New(&logs), egress("gif0", ipv6Only), errRejected)

			assert.Contains(t, logs.String(), `"level":"warn"`)
			assert.Contains(t, logs.String(), `"interface":"gif0"`)
			assert.Contains(t, logs.String(), "program rejected")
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
