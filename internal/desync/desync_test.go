package desync

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"syscall"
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

// stubCapability answers v4 for IPv4 destinations and v6 for IPv6 ones.
type stubCapability struct{ v4, v6 error }

func (c stubCapability) Check(dst net.IP) error {
	if netutil.FamilyOfIP(dst) == netutil.FamilyV4 {
		return c.v4
	}
	return c.v6
}

// testCaps allows fakes to IPv4 servers only, as main wires it when IPv6
// fakes are off.
var testCaps = stubCapability{v6: errors.New("the IPv6 sender did not open")}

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

// fakeTTLCases are fake TTLs for the fake-ttl options a connection was
// given: the base options, or those of the rule it matched.
var fakeTTLCases = []struct {
	name    string
	hops    stubHops
	fakeTTL *config.DesyncOptions
	want    uint8
}{
	{"base options, not learned", stubHops{}, baseFakeTTL(), 7},
	{
		"base options, learned",
		stubHops{hopLearned: true, hops: 16},
		baseFakeTTL(),
		15,
	},
	{
		"rule fake-ttl-default, not learned",
		stubHops{},
		&config.DesyncOptions{
			FakeTTLDefault: 12,
			FakeTTLOffset:  0,
			FakeTTLMin:     1,
			FakeTTLMax:     255,
		},
		12,
	},
	{
		"rule fake-ttl-default, learned",
		stubHops{hopLearned: true, hops: 16},
		&config.DesyncOptions{
			FakeTTLDefault: 12,
			FakeTTLOffset:  0,
			FakeTTLMin:     1,
			FakeTTLMax:     255,
		},
		15,
	},
	{
		"rule fake-ttl-offset, learned",
		stubHops{hopLearned: true, hops: 16},
		&config.DesyncOptions{
			FakeTTLDefault: 7,
			FakeTTLOffset:  -5,
			FakeTTLMin:     1,
			FakeTTLMax:     255,
		},
		10,
	},
	{
		"rule fake-ttl-offset, not learned",
		stubHops{},
		&config.DesyncOptions{
			FakeTTLDefault: 7,
			FakeTTLOffset:  -5,
			FakeTTLMin:     1,
			FakeTTLMax:     255,
		},
		7,
	},
	{
		"rule fake-ttl-max",
		stubHops{hopLearned: true, hops: 43},
		&config.DesyncOptions{
			FakeTTLDefault: 7,
			FakeTTLOffset:  0,
			FakeTTLMin:     1,
			FakeTTLMax:     20,
		},
		20,
	},
	{
		"rule fake-ttl-min",
		stubHops{hopLearned: true, hops: 5},
		&config.DesyncOptions{
			FakeTTLDefault: 7,
			FakeTTLOffset:  0,
			FakeTTLMin:     10,
			FakeTTLMax:     255,
		},
		10,
	},
}

// TestDesync_UnknownServerGetsDefaultTTL checks that a server missing from
// the hop estimator, never registered or evicted, gets the fake TTL of an
// unlearned one rather than one that reaches it.
func TestDesync_UnknownServerGetsDefaultTTL(t *testing.T) {
	const want = 7 // baseFakeTTL's default

	t.Run("tls", func(t *testing.T) {
		w := &recordingWriter{}
		d := NewTLSDesyncer(zerolog.Nop(), w, NewHopEstimator(), nil, nil)
		opts := tlsOpts(1, 100)
		opts.TLSSynAckTimeout = 0

		_, err := d.Desync(
			context.Background(),
			newStubConn("203.0.113.1"),
			realHello(),
			withFakeTTL(opts, baseFakeTTL()),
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
		d := NewUDPDesyncer(zerolog.Nop(), w, NewHopEstimator(), nil)

		_, err := d.DesyncPlain(
			context.Background(),
			conn,
			withFakeTTL(
				&config.DesyncOptions{
					UDPFakePreflight:     1,
					UDPFakePreflightData: make([]byte, 8),
				},
				baseFakeTTL(),
			),
		)
		require.NoError(t, err)
		require.Equal(t, 1, w.n)
		assert.Equal(t, uint8(want), w.ttl)
	})
}

// TestDesync_LocalLinkIgnoresRuleFakeTTL checks that a server learned on
// the local link gets no fakes, even when the connection's options would
// raise its hop count.
func TestDesync_LocalLinkIgnoresRuleFakeTTL(t *testing.T) {
	hops := stubHops{hopLearned: true, hops: 0}
	fakeTTL := &config.DesyncOptions{
		FakeTTLDefault: 7,
		FakeTTLOffset:  5,
		FakeTTLMin:     10,
		FakeTTLMax:     255,
	}

	t.Run("tls", func(t *testing.T) {
		w := &recordingWriter{}
		d := NewTLSDesyncer(zerolog.Nop(), w, hops, nil, nil)
		opts := tlsOpts(1, 100)
		opts.TLSSynAckTimeout = 0

		_, err := d.Desync(
			context.Background(),
			newStubConn("192.168.1.20"),
			realHello(),
			withFakeTTL(opts, fakeTTL),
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
		d := NewUDPDesyncer(zerolog.Nop(), w, hops, nil)

		_, err := d.DesyncPlain(
			context.Background(),
			conn,
			withFakeTTL(
				&config.DesyncOptions{
					UDPFakePreflight:     1,
					UDPFakePreflightData: make([]byte, 8),
				},
				fakeTTL,
			),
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

// captureResult is what a stack's Capture returned.
type captureResult struct {
	captured netutil.FamilySet
	err      error
}

// stackCase captures with a TCP or UDP stack for TestStacks_Capture.
type stackCase struct {
	name string
	// kind is the kind of capture fakeLive records for the stack.
	kind string
	// capture makes a stack that logs to logger and captures each of caps
	// on it, in order, as spoofdpi does with the captures it
	// opens. It returns what each Capture returned, the stack's number of
	// sniffers, and a func reporting whether it captures the SYN/ACKs of
	// an address, nil for a stack that learns no sequence numbers.
	capture func(
		logger zerolog.Logger,
		caps ...egressCapture,
	) ([]captureResult, int, func(net.IP) bool)
}

var stackCases = []stackCase{
	{
		name: "tcp",
		kind: "tcp",
		capture: func(
			logger zerolog.Logger,
			caps ...egressCapture,
		) ([]captureResult, int, func(net.IP) bool) {
			s := NewTCPStack("", logger, inject.Senders{}, NewHopEstimator())
			var results []captureResult
			for _, c := range caps {
				captured, err := s.Capture(c.e, c.live)
				results = append(results, captureResult{captured, err})
			}
			return results, len(s.Sniffers), func(ip net.IP) bool { return captures(s, ip) }
		},
	},
	{
		name: "udp",
		kind: "udp",
		capture: func(
			logger zerolog.Logger,
			caps ...egressCapture,
		) ([]captureResult, int, func(net.IP) bool) {
			s := NewUDPStack("", logger, inject.Senders{}, NewHopEstimator())
			var results []captureResult
			for _, c := range caps {
				captured, err := s.Capture(c.e, c.live)
				results = append(results, captureResult{captured, err})
			}
			return results, len(s.Sniffers), nil
		},
	},
}

// TestStacks_Capture checks that a stack reports the families it captures
// and why it does not capture the others, without logging, and falls back
// to IPv4 on an interface of both families.
func TestStacks_Capture(t *testing.T) {
	v4 := net.ParseIP("203.0.113.1")
	v6 := net.ParseIP("2001:db8::1")

	for _, sc := range stackCases {
		t.Run(sc.name+"/ipv6 interface whose filter is rejected", func(t *testing.T) {
			eth := &fakeLive{}
			gif := &fakeLive{startErrs: []error{errRejected}}
			var logs bytes.Buffer

			results, n, captured := sc.capture(zerolog.New(&logs),
				egressCapture{egress("en0", ipv4Only), eth},
				egressCapture{egress("gif0", ipv6Only), gif})

			assert.Equal(t, []captureResult{
				{captured: ipv4Only},
				{captured: 0, err: errRejected},
			}, results)
			assert.Equal(t, 1, n)
			assert.False(t, eth.closed)
			assert.True(t, gif.closed, "the rejected capture is closed")
			assert.Equal(t, []netutil.FamilySet{ipv6Only}, gif.starts,
				"an interface without ipv4 is not retried")
			assert.False(t, gif.started())
			assert.Empty(t, logs.String(), "the caller logs the failure")
			if captured != nil {
				assert.True(t, captured(v4))
				assert.False(t, captured(v6))
			}
		})

		t.Run(sc.name+"/shared interface falls back to ipv4", func(t *testing.T) {
			eth := &fakeLive{startErrs: []error{errRejected}}
			var logs bytes.Buffer

			results, n, captured := sc.capture(zerolog.New(&logs),
				egressCapture{egress("en0", bothFams), eth})

			assert.Equal(t, []captureResult{{captured: ipv4Only, err: errRejected}},
				results, "ipv4 is captured, and the error says why ipv6 is not")
			assert.Equal(t, 1, n)
			assert.False(t, eth.closed)
			assert.True(t, eth.started())
			assert.Equal(t, []netutil.FamilySet{bothFams, ipv4Only}, eth.starts,
				"both families first, then ipv4 on the same capture")
			assert.Equal(t, []string{sc.kind, sc.kind}, eth.kinds)
			assert.Empty(t, logs.String())
			if captured != nil {
				assert.True(t, captured(v4))
				assert.False(t, captured(v6))
			}
		})

		t.Run(sc.name+"/shared interface without ipv4 either", func(t *testing.T) {
			ipv4Err := errors.New("ipv4 program rejected")
			eth := &fakeLive{startErrs: []error{errRejected, ipv4Err}}

			results, n, _ := sc.capture(zerolog.Nop(),
				egressCapture{egress("en0", bothFams), eth})

			assert.Equal(t, []captureResult{{captured: 0, err: ipv4Err}}, results,
				"the error is that of the fallback")
			assert.Zero(t, n)
			assert.Equal(t, []netutil.FamilySet{bothFams, ipv4Only}, eth.starts)
			assert.True(t, eth.closed, "the capture is closed")
		})

		t.Run(sc.name+"/shared interface of unsupported link", func(t *testing.T) {
			sll := &fakeLive{startErrs: []error{errUnsupportedLink}}

			results, n, _ := sc.capture(zerolog.Nop(),
				egressCapture{egress("sll0", bothFams), sll})

			assert.Equal(t, []captureResult{{captured: 0, err: errUnsupportedLink}},
				results)
			assert.Zero(t, n)
			assert.Equal(t, []netutil.FamilySet{bothFams}, sll.starts,
				"no filter works on the link, so ipv4 is not retried")
			assert.True(t, sll.closed)
		})

		t.Run(sc.name+"/a failure keeps the started sniffers", func(t *testing.T) {
			gif := &fakeLive{}
			eth := &fakeLive{startErrs: []error{errRejected}}

			results, n, captured := sc.capture(zerolog.Nop(),
				egressCapture{egress("gif0", ipv6Only), gif},
				egressCapture{egress("en0", ipv4Only), eth})

			assert.Equal(t, []captureResult{
				{captured: ipv6Only},
				{captured: 0, err: errRejected},
			}, results)
			assert.Equal(t, 1, n)
			assert.True(t, gif.started())
			assert.True(t, eth.closed, "the failed capture is closed")
			assert.False(t, gif.closed, "the started sniffer keeps its capture")
			if captured != nil {
				assert.False(t, captured(v4))
				assert.True(t, captured(v6))
			}
		})
	}
}

// TestStacks_Capture_IPv6 checks that a stack captures an interface of
// IPv6 alone, as on an IPv6-only network, and reports its failures as on
// any other network.
func TestStacks_Capture_IPv6(t *testing.T) {
	v6 := net.ParseIP("2001:db8::1")

	for _, sc := range stackCases {
		t.Run(sc.name+"/ipv6 interface starts", func(t *testing.T) {
			eth := &fakeLive{}
			var logs bytes.Buffer

			results, n, captured := sc.capture(zerolog.New(&logs),
				egressCapture{egress("en0", ipv6Only), eth})

			assert.Equal(t, []captureResult{{captured: ipv6Only}}, results)
			assert.Equal(t, 1, n)
			assert.Equal(t, []netutil.FamilySet{ipv6Only}, eth.starts)
			assert.Equal(t, []string{sc.kind}, eth.kinds)
			assert.Empty(t, logs.String())
			if captured != nil {
				assert.True(t, captured(v6))
			}
		})

		t.Run(sc.name+"/ipv6 filter rejected", func(t *testing.T) {
			eth := &fakeLive{startErrs: []error{errRejected}}

			results, n, _ := sc.capture(zerolog.Nop(),
				egressCapture{egress("en0", ipv6Only), eth})

			assert.Equal(t, []captureResult{{captured: 0, err: errRejected}}, results)
			assert.Zero(t, n)
			assert.True(t, eth.closed, "the capture is closed")
		})

		t.Run(sc.name+"/ipv4 interface failure keeps ipv6", func(t *testing.T) {
			tun := &fakeLive{startErrs: []error{errRejected}}
			eth := &fakeLive{}

			results, n, _ := sc.capture(zerolog.Nop(),
				egressCapture{egress("tun0", ipv4Only), tun},
				egressCapture{egress("en0", ipv6Only), eth})

			assert.Equal(t, []captureResult{
				{captured: 0, err: errRejected},
				{captured: ipv6Only},
			}, results)
			assert.Equal(t, 1, n)
			assert.True(t, tun.closed)
		})

		t.Run(sc.name+"/unsupported link type", func(t *testing.T) {
			sll := &fakeLive{startErrs: []error{errUnsupportedLink}}

			results, n, _ := sc.capture(zerolog.Nop(),
				egressCapture{egress("en0", ipv6Only), sll})

			assert.Equal(t, []captureResult{{captured: 0, err: errUnsupportedLink}},
				results)
			assert.Zero(t, n)
			assert.True(t, sll.closed)
		})
	}
}

type writtenPacket struct {
	ttl     uint8
	payload []byte
	cursor  TCPFlowCursor
	md5     bool
}

type recordingWriter struct {
	packets []writtenPacket
}

func (w *recordingWriter) WriteTCP(seg inject.TCPSegment) error {
	w.packets = append(w.packets, writtenPacket{
		ttl:     seg.HopLimit,
		payload: seg.Payload,
		cursor:  TCPFlowCursor{Seq: seg.Seq, Ack: seg.Ack},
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

func (s stubHops) Lookup(Proto, net.IP) HopEstimate {
	if !s.hopLearned {
		return HopEstimate{Source: HopSourceDefault}
	}
	return HopEstimate{Hops: s.hops, Source: HopSourceLearned}
}

// baseFakeTTL are the default fake-ttl options.
func baseFakeTTL() *config.DesyncOptions {
	return &config.DesyncOptions{
		FakeTTLDefault: 7,
		FakeTTLOffset:  0,
		FakeTTLMin:     1,
		FakeTTLMax:     255,
	}
}

// withFakeTTL returns a copy of opts with the fake-ttl options of fakeTTL.
func withFakeTTL(opts, fakeTTL *config.DesyncOptions) *config.DesyncOptions {
	o := *opts
	o.FakeTTLDefault = fakeTTL.FakeTTLDefault
	o.FakeTTLOffset = fakeTTL.FakeTTLOffset
	o.FakeTTLMin = fakeTTL.FakeTTLMin
	o.FakeTTLMax = fakeTTL.FakeTTLMax
	return &o
}

// stubConn is a net.Conn with TCP addresses that accepts every write.
type stubConn struct {
	net.Conn
	local, remote *net.TCPAddr
}

func (c *stubConn) LocalAddr() net.Addr { return c.local }

func (c *stubConn) RemoteAddr() net.Addr { return c.remote }

func (c *stubConn) Write(b []byte) (int, error) { return len(b), nil }

// recordingSegmentConn is a SegmentConn that records in calls, in order,
// its writes as "real:<payload>" and its DelayWrites calls as "delay:on" and
// "delay:off"; segmentFakeWriter records fakes there too. Each DelayWrites
// call fails with delayErr, and each DelayWrites(false) call with offErr
// when it is set. It counts in socketReads the attempts to reach a socket,
// which it does not have.
type recordingSegmentConn struct {
	*stubConn
	mss         int
	delayErr    error
	offErr      error
	calls       []string
	socketReads int
}

func (c *recordingSegmentConn) MSS() int { return c.mss }

func (c *recordingSegmentConn) DelayWrites(on bool) error {
	if on {
		c.calls = append(c.calls, "delay:on")
	} else {
		c.calls = append(c.calls, "delay:off")
		if c.offErr != nil {
			return c.offErr
		}
	}
	return c.delayErr
}

func (c *recordingSegmentConn) Write(b []byte) (int, error) {
	c.calls = append(c.calls, "real:"+string(b))
	return len(b), nil
}

func (c *recordingSegmentConn) SyscallConn() (syscall.RawConn, error) {
	c.socketReads++
	return nil, errors.New("no socket")
}

// segmentFakeWriter records each fake in the calls of conn as
// "fake:<payload>".
type segmentFakeWriter struct{ conn *recordingSegmentConn }

func (w segmentFakeWriter) WriteTCP(seg inject.TCPSegment) error {
	w.conn.calls = append(w.conn.calls, "fake:"+string(seg.Payload))
	return nil
}

func newStubConn(remoteIP string) *stubConn {
	return &stubConn{
		local:  &net.TCPAddr{IP: net.ParseIP("192.168.1.11"), Port: 50000},
		remote: &net.TCPAddr{IP: net.ParseIP(remoteIP), Port: 443},
	}
}

func tlsOpts(fakeCount, chunkSize uint8) *config.DesyncOptions {
	return &config.DesyncOptions{
		TLSFakePreflight:     fakeCount,
		TLSFakePreflightData: clientHelloRecord(longerFakeSize),
		TLSSplit: config.TLSSplit{
			Mode:       config.TLSSplitChunk,
			ChunkSizes: []int{int(chunkSize)},
		},
		TLSSynAckTimeout: 100 * time.Millisecond,
	}
}

// longerFakeSize is a fake's size that exceeds the generated real Client
// Hello, so that cutting the fake like the real one leaves a longer tail.
const longerFakeSize = 800

// clientHelloRecord returns a Client Hello record for www.google.com padded
// to size bytes, or unpadded when size is 0.
func clientHelloRecord(size int) []byte {
	raw, err := proto.NewTLSFakeClientHello("www.google.com", size)
	if err != nil {
		panic(err)
	}
	return raw
}

// realClientHello is the Client Hello the tests read as a real one from a
// client. It is generated once, as every generated record differs.
var realClientHello = clientHelloRecord(0)

// realHello returns realClientHello as a parsed Client Hello.
func realHello() *proto.TLSClientHello {
	return mustClientHello(realClientHello)
}

// mustClientHello returns the Client Hello in the TLS record raw, which must
// be one whole record.
func mustClientHello(raw []byte) *proto.TLSClientHello {
	msg, err := proto.ReadTLSMessage(bytes.NewReader(raw))
	if err != nil {
		panic(err)
	}
	hello, err := proto.ParseTLSClientHello(msg)
	if err != nil {
		panic(err)
	}
	return hello
}

// cursorSource returns a TCPFlowCursorSource that gives the cursors put in
// cursors, for the connections of the families in fams.
func cursorSource(cursors *TCPFlowCursorStore, fams netutil.FamilySet) *TCPStack {
	return &TCPStack{Cursors: cursors, Sniffers: []*TCPSniffer{{fams: fams}}}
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

// skipEntry is a "skipping fake packets" log entry.
type skipEntry struct {
	Level   string `json:"level"`
	Dst     string `json:"dst"`
	Error   string `json:"error"`
	Message string `json:"message"`
}

// requireSkipLog checks that logs hold exactly one entry saying fake packets
// are skipped, a debug one for dst with the message wantMsg and the error
// wantErr ("" for none). Other entries, such as the real segments', are
// ignored.
func requireSkipLog(t *testing.T, logs *bytes.Buffer, dst, wantMsg, wantErr string) {
	t.Helper()

	var skips []skipEntry
	lines := bufio.NewScanner(bytes.NewReader(logs.Bytes()))
	for lines.Scan() {
		var entry skipEntry
		require.NoError(t, json.Unmarshal(lines.Bytes(), &entry))
		if strings.HasSuffix(entry.Message, "skipping fake packets") {
			skips = append(skips, entry)
		}
	}
	require.NoError(t, lines.Err())
	require.Len(t, skips, 1)
	assert.Equal(t, "debug", skips[0].Level)
	assert.Equal(t, dst, skips[0].Dst)
	assert.Equal(t, wantMsg, skips[0].Message)
	assert.Equal(t, wantErr, skips[0].Error)
}

func TestTCPEndpoints(t *testing.T) {
	t.Run("ipv4-mapped source", func(t *testing.T) {
		src, dst, err := tcpEndpoints(
			&net.TCPAddr{IP: net.ParseIP("192.0.2.1").To16(), Port: 50000},
			&net.TCPAddr{IP: net.ParseIP("203.0.113.1").To4(), Port: 443},
		)
		require.NoError(t, err)
		assert.Equal(t, netip.MustParseAddrPort("192.0.2.1:50000"), src)
		assert.Equal(t, netip.MustParseAddrPort("203.0.113.1:443"), dst)
	})

	t.Run("zones are dropped", func(t *testing.T) {
		src, _, err := tcpEndpoints(
			&net.TCPAddr{IP: net.ParseIP("2001:db8::1"), Port: 50000, Zone: "en0"},
			&net.TCPAddr{IP: net.ParseIP("2001:db8::2"), Port: 443},
		)
		require.NoError(t, err)
		assert.Equal(t, netip.MustParseAddrPort("[2001:db8::1]:50000"), src)
	})

	tcp := &net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 50000}
	udp := &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 1}
	tcs := []struct {
		name     string
		src, dst net.Addr
		want     string
	}{
		{name: "src not tcp", src: udp, dst: tcp, want: "src is not *net.TCPAddr"},
		{name: "dst not tcp", src: tcp, dst: udp, want: "dst is not *net.TCPAddr"},
		{
			name: "invalid addresses",
			src:  &net.TCPAddr{Port: 1},
			dst:  tcp,
			want: "invalid addresses",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := tcpEndpoints(tc.src, tc.dst)
			require.ErrorContains(t, err, tc.want)
		})
	}
}

func TestUDPEndpoints(t *testing.T) {
	t.Run("ipv4-mapped source", func(t *testing.T) {
		src, dst, err := udpEndpoints(
			&net.UDPAddr{IP: net.ParseIP("192.0.2.1").To16(), Port: 50000},
			&net.UDPAddr{IP: net.ParseIP("203.0.113.1").To4(), Port: 443},
		)
		require.NoError(t, err)
		assert.Equal(t, netip.MustParseAddrPort("192.0.2.1:50000"), src)
		assert.Equal(t, netip.MustParseAddrPort("203.0.113.1:443"), dst)
	})

	udp := &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 50000}
	tcp := &net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 1}
	_, _, err := udpEndpoints(tcp, udp)
	require.EqualError(t, err, "src is not *net.UDPAddr")
	_, _, err = udpEndpoints(udp, tcp)
	require.EqualError(t, err, "dst is not *net.UDPAddr")
	_, _, err = udpEndpoints(udp, &net.UDPAddr{Port: 1})
	require.ErrorContains(t, err, "invalid addresses")
}
