package intercept

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/rs/zerolog"
	"github.com/samber/lo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/desync"
	"github.com/xvzc/spoofdpi/internal/logging"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/packetio/inject"
	"github.com/xvzc/spoofdpi/internal/packetio/inject/injecttest"
	pktintercept "github.com/xvzc/spoofdpi/internal/packetio/intercept"
	"github.com/xvzc/spoofdpi/internal/proto"
	"github.com/xvzc/spoofdpi/internal/proxy"
)

var (
	testSrc  = netip.MustParseAddrPort("192.0.2.10:50000")
	testDst  = netip.MustParseAddrPort("203.0.113.7:443")
	testSrc6 = netip.MustParseAddrPort("[2001:db8::10]:50000")
	testDst6 = netip.MustParseAddrPort("[2001:db8:1::7]:443")
)

const (
	// testISN is the sequence number of the first data byte of the test
	// flows, whose SYN has testISN-1.
	testISN uint32 = 1000
	testAck uint32 = 7001
	// testHopLimit and testWindow are those of the client's packets.
	testHopLimit uint8  = 61
	testWindow   uint16 = 502
)

// testTCPOptions are the options of the client's data packets: a
// timestamp, aligned by two NOPs, as Linux sends it.
func testTCPOptions() []layers.TCPOption {
	return []layers.TCPOption{
		{OptionType: layers.TCPOptionKindNop, OptionLength: 1},
		{OptionType: layers.TCPOptionKindNop, OptionLength: 1},
		{
			OptionType:   layers.TCPOptionKindTimestamps,
			OptionLength: 10,
			OptionData:   []byte{0, 0, 0x12, 0x34, 0, 0, 0x56, 0x78},
		},
	}
}

// outbound returns the packet that carries tcp, with payload, from src to
// dst, at testHopLimit.
func outbound(
	src, dst netip.AddrPort,
	tcp layers.TCP,
	payload []byte,
) pktintercept.TCPPacket {
	tcp.SrcPort = layers.TCPPort(src.Port())
	tcp.DstPort = layers.TCPPort(dst.Port())
	tcp.Payload = payload
	return pktintercept.TCPPacket{Src: src, Dst: dst, HopLimit: testHopLimit, TCP: &tcp}
}

// syn returns the SYN of the test flow from src to dst.
func syn(src, dst netip.AddrPort) pktintercept.TCPPacket {
	return outbound(src, dst, layers.TCP{SYN: true, Seq: testISN - 1, Window: 64240}, nil)
}

// data returns a data packet of the test flow from src to dst at seq.
func data(src, dst netip.AddrPort, seq uint32, payload []byte) pktintercept.TCPPacket {
	return outbound(src, dst, layers.TCP{
		ACK:     true,
		PSH:     true,
		Seq:     seq,
		Ack:     testAck,
		Window:  testWindow,
		Options: testTCPOptions(),
	}, payload)
}

// testHello returns a Client Hello record short enough for a few pieces.
func testHello(t *testing.T) []byte {
	t.Helper()
	hello, err := proto.BuildTLSClientHello("example.com", []tls.CurveID{tls.X25519})
	require.NoError(t, err)
	return hello.Raw()
}

// testEnv is a Proxy whose packets go to recording senders, with the hop
// estimator and cursor store its desyncer uses, and the time its clock
// reads.
type testEnv struct {
	proxy   *Proxy
	v4, v6  *injecttest.Sender
	hops    *desync.HopEstimator
	cursors *desync.TCPFlowCursorStore
	now     time.Time
}

// newTestEnv returns a testEnv of the default options without split, as
// edit changes them. Only IPv4 packets can be sent unless v6 is true.
func newTestEnv(t *testing.T, v6 bool, edit func(*config.DesyncOptions)) *testEnv {
	t.Helper()
	cfg := config.DefaultConfig().RuntimeConfig
	cfg.Desync.TLSSplit = config.TLSSplit{Mode: config.TLSSplitNone}
	if edit != nil {
		edit(&cfg.Desync)
	}
	policy, err := proxy.NewPolicy(&cfg, config.RuleSets{}, nil)
	require.NoError(t, err)

	env := &testEnv{
		v4:      &injecttest.Sender{},
		v6:      &injecttest.Sender{},
		hops:    desync.NewHopEstimator(),
		cursors: desync.NewTCPFlowCursorStore(time.Second),
		now:     time.Unix(1_700_000_000, 0),
	}
	senders := inject.Senders{V4: env.v4}
	if v6 {
		senders.V6 = env.v6
	}
	desyncer := desync.NewTLSDesyncer(zerolog.Nop(), senders, env.hops, env.cursors, nil)
	env.proxy = NewProxy(
		zerolog.Nop(),
		&fakeQueue{},
		desyncer,
		policy,
		senders,
		env.cursors,
	)
	env.proxy.now = func() time.Time { return env.now }
	return env
}

// flow returns the flow from src to dst, or nil.
func (e *testEnv) flow(src, dst netip.AddrPort) *flow {
	e.proxy.mu.Lock()
	defer e.proxy.mu.Unlock()
	return e.proxy.flows[flowKey(src, dst)]
}

// decodeTCP returns the TCP layer of p.
func decodeTCP(t *testing.T, p inject.Packet) *layers.TCP {
	t.Helper()
	pkt := gopacket.NewPacket(p.L4, layers.LayerTypeTCP, gopacket.Default)
	tcp, ok := pkt.Layer(layers.LayerTypeTCP).(*layers.TCP)
	require.True(t, ok, "a TCP packet")
	return tcp
}

// payloads returns the payloads of packets, in order; nil for none.
func payloads(t *testing.T, packets []inject.Packet) [][]byte {
	t.Helper()
	var out [][]byte
	for _, p := range packets {
		out = append(out, decodeTCP(t, p).Payload)
	}
	return out
}

// cut cuts b into pieces of mss bytes, the last one shorter.
func cut(b []byte, mss int) [][]byte {
	var out [][]byte
	for len(b) > 0 {
		n := min(len(b), mss)
		out = append(out, b[:n])
		b = b[n:]
	}
	return out
}

func TestProxy_Handle(t *testing.T) {
	h := testHello(t)
	n := len(h)
	require.Greater(t, n, 200)
	isn := testISN
	d := func(seq uint32, payload []byte) pktintercept.TCPPacket {
		return data(testSrc, testDst, seq, payload)
	}
	withFlags := func(p pktintercept.TCPPacket, set func(*layers.TCP)) pktintercept.TCPPacket {
		set(p.TCP)
		return p
	}
	// longRecord claims a payload longer than a TLS record can be.
	longRecord := []byte{0x16, 0x03, 0x01, 0x40, 0x01, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10}
	// serverHello is a complete handshake record, but no Client Hello.
	serverHello := []byte{0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00}
	failSends := func(e *testEnv) { e.v4.SetErr(syscall.ENOBUFS) }
	tail := []byte("tail")

	tcs := []struct {
		name     string
		edit     func(*config.DesyncOptions)
		setup    func(*testEnv)
		src, dst netip.AddrPort
		packets  []pktintercept.TCPPacket
		verdicts []pktintercept.Verdict
		// state is the state of the flow after the packets; nil when it has
		// none.
		state   *flowState
		sent    [][]byte
		started uint64
	}{
		{
			name:     "a syn starts a flow in its handshake",
			packets:  []pktintercept.TCPPacket{syn(testSrc, testDst)},
			verdicts: []pktintercept.Verdict{pktintercept.Accept},
			state:    lo.ToPtr(stateHandshake),
		},
		{
			name: "a syn with data is not tracked",
			packets: []pktintercept.TCPPacket{
				withFlags(syn(testSrc, testDst), func(tcp *layers.TCP) {
					tcp.Payload = []byte("fast open")
				}),
			},
			verdicts: []pktintercept.Verdict{pktintercept.Accept},
		},
		{
			name:     "data without a flow passes",
			packets:  []pktintercept.TCPPacket{d(isn, h)},
			verdicts: []pktintercept.Verdict{pktintercept.Accept},
		},
		{
			name: "a fin deletes the flow",
			packets: []pktintercept.TCPPacket{
				syn(testSrc, testDst),
				withFlags(d(isn, nil), func(tcp *layers.TCP) { tcp.FIN = true }),
			},
			verdicts: []pktintercept.Verdict{pktintercept.Accept, pktintercept.Accept},
		},
		{
			name: "a rst deletes the flow",
			packets: []pktintercept.TCPPacket{
				syn(testSrc, testDst),
				d(isn, h[:100]),
				withFlags(d(isn+100, nil), func(tcp *layers.TCP) { tcp.RST = true }),
			},
			verdicts: []pktintercept.Verdict{
				pktintercept.Accept, pktintercept.Drop, pktintercept.Accept,
			},
		},
		{
			name:     "an empty ack passes",
			packets:  []pktintercept.TCPPacket{syn(testSrc, testDst), d(isn, nil)},
			verdicts: []pktintercept.Verdict{pktintercept.Accept, pktintercept.Accept},
			state:    lo.ToPtr(stateHandshake),
		},
		{
			name: "data that is not a tls handshake passes",
			packets: []pktintercept.TCPPacket{
				syn(testSrc, testDst),
				d(isn, []byte("GET /")),
				d(isn+5, h),
			},
			verdicts: []pktintercept.Verdict{
				pktintercept.Accept, pktintercept.Accept, pktintercept.Accept,
			},
			state: lo.ToPtr(statePassthrough),
		},
		{
			name:     "first data that is not at the isn passes",
			packets:  []pktintercept.TCPPacket{syn(testSrc, testDst), d(isn+1, h)},
			verdicts: []pktintercept.Verdict{pktintercept.Accept, pktintercept.Accept},
			state:    lo.ToPtr(statePassthrough),
		},
		{
			name: "a flow of a family without a sender passes",
			src:  testSrc6,
			dst:  testDst6,
			packets: []pktintercept.TCPPacket{
				syn(testSrc6, testDst6),
				data(testSrc6, testDst6, isn, h),
			},
			verdicts: []pktintercept.Verdict{pktintercept.Accept, pktintercept.Accept},
			state:    lo.ToPtr(statePassthrough),
		},
		{
			name:     "a hello in one packet is sent desynchronized",
			packets:  []pktintercept.TCPPacket{syn(testSrc, testDst), d(isn, h)},
			verdicts: []pktintercept.Verdict{pktintercept.Accept, pktintercept.Drop},
			state:    lo.ToPtr(stateDone),
			sent:     [][]byte{h},
			started:  1,
		},
		{
			name: "a hello in two segments is collected",
			packets: []pktintercept.TCPPacket{
				syn(testSrc, testDst), d(isn, h[:100]), d(isn+100, h[100:]),
			},
			verdicts: []pktintercept.Verdict{
				pktintercept.Accept, pktintercept.Drop, pktintercept.Drop,
			},
			state:   lo.ToPtr(stateDone),
			sent:    cut(h, n-100),
			started: 1,
		},
		{
			name: "a retransmission inside the collected data is dropped",
			packets: []pktintercept.TCPPacket{
				syn(testSrc, testDst),
				d(isn, h[:100]),
				d(isn, h[:100]),
				d(isn+50, h[50:100]),
				d(isn+100, h[100:]),
			},
			verdicts: []pktintercept.Verdict{
				pktintercept.Accept,
				pktintercept.Drop,
				pktintercept.Drop,
				pktintercept.Drop,
				pktintercept.Drop,
			},
			state:   lo.ToPtr(stateDone),
			sent:    cut(h, n-100),
			started: 1,
		},
		{
			name: "a segment overlapping the end adds its new tail",
			packets: []pktintercept.TCPPacket{
				syn(testSrc, testDst), d(isn, h[:100]), d(isn+50, h[50:]),
			},
			verdicts: []pktintercept.Verdict{
				pktintercept.Accept, pktintercept.Drop, pktintercept.Drop,
			},
			state:   lo.ToPtr(stateDone),
			sent:    cut(h, n-50),
			started: 1,
		},
		{
			name: "a gap lets the flow pass, with the collected data sent as it came",
			packets: []pktintercept.TCPPacket{
				syn(testSrc, testDst), d(isn, h[:100]), d(isn+150, h[150:]),
			},
			verdicts: []pktintercept.Verdict{
				pktintercept.Accept, pktintercept.Drop, pktintercept.Accept,
			},
			state: lo.ToPtr(statePassthrough),
			sent:  [][]byte{h[:100]},
		},
		{
			name:     "a record too long for a hello in one packet passes",
			packets:  []pktintercept.TCPPacket{syn(testSrc, testDst), d(isn, longRecord)},
			verdicts: []pktintercept.Verdict{pktintercept.Accept, pktintercept.Accept},
			state:    lo.ToPtr(statePassthrough),
		},
		{
			name: "a record too long for a hello in two segments is sent as it came",
			packets: []pktintercept.TCPPacket{
				syn(testSrc, testDst), d(isn, longRecord[:3]), d(isn+3, longRecord[3:]),
			},
			verdicts: []pktintercept.Verdict{
				pktintercept.Accept, pktintercept.Drop, pktintercept.Drop,
			},
			state: lo.ToPtr(statePassthrough),
			sent:  cut(longRecord, len(longRecord)-3),
		},
		{
			name:     "a record that is no hello in one packet passes",
			packets:  []pktintercept.TCPPacket{syn(testSrc, testDst), d(isn, serverHello)},
			verdicts: []pktintercept.Verdict{pktintercept.Accept, pktintercept.Accept},
			state:    lo.ToPtr(statePassthrough),
		},
		{
			name: "a record that is no hello in two segments is sent as it came",
			packets: []pktintercept.TCPPacket{
				syn(testSrc, testDst), d(isn, serverHello[:2]), d(isn+2, serverHello[2:]),
			},
			verdicts: []pktintercept.Verdict{
				pktintercept.Accept, pktintercept.Drop, pktintercept.Drop,
			},
			state: lo.ToPtr(statePassthrough),
			sent:  cut(serverHello, len(serverHello)-2),
		},
		{
			name:     "tls-skip lets a hello in one packet pass",
			edit:     func(o *config.DesyncOptions) { o.TLSSkip = true },
			packets:  []pktintercept.TCPPacket{syn(testSrc, testDst), d(isn, h)},
			verdicts: []pktintercept.Verdict{pktintercept.Accept, pktintercept.Accept},
			state:    lo.ToPtr(statePassthrough),
		},
		{
			name: "tls-skip sends a hello in two segments as it is",
			edit: func(o *config.DesyncOptions) { o.TLSSkip = true },
			packets: []pktintercept.TCPPacket{
				syn(testSrc, testDst), d(isn, h[:100]), d(isn+100, h[100:]),
			},
			verdicts: []pktintercept.Verdict{
				pktintercept.Accept, pktintercept.Drop, pktintercept.Drop,
			},
			state:   lo.ToPtr(stateDone),
			sent:    cut(h, n-100),
			started: 1,
		},
		{
			name: "data after the record follows the hello",
			packets: []pktintercept.TCPPacket{
				syn(testSrc, testDst),
				d(isn, h[:100]),
				d(isn+100, slices.Concat(h[100:], tail)),
			},
			verdicts: []pktintercept.Verdict{
				pktintercept.Accept, pktintercept.Drop, pktintercept.Drop,
			},
			state:   lo.ToPtr(stateDone),
			sent:    append(cut(h, n-100+len(tail)), tail),
			started: 1,
		},
		{
			name: "a retransmitted hello is desynchronized twice, then passes",
			packets: []pktintercept.TCPPacket{
				syn(testSrc, testDst), d(isn, h), d(isn, h), d(isn+10, h[10:20]), d(isn, h),
			},
			verdicts: []pktintercept.Verdict{
				pktintercept.Accept,
				pktintercept.Drop,
				pktintercept.Drop,
				pktintercept.Drop,
				pktintercept.Accept,
			},
			state:   lo.ToPtr(statePassthrough),
			sent:    [][]byte{h, h, h},
			started: 1,
		},
		{
			name: "data after the hello passes",
			packets: []pktintercept.TCPPacket{
				syn(testSrc, testDst), d(isn, h), d(isn+uint32(n), []byte("GET /")),
			},
			verdicts: []pktintercept.Verdict{
				pktintercept.Accept, pktintercept.Drop, pktintercept.Accept,
			},
			state:   lo.ToPtr(stateDone),
			sent:    [][]byte{h},
			started: 1,
		},
		{
			name:  "a failed send lets the flow pass, and its retransmission too",
			setup: failSends,
			packets: []pktintercept.TCPPacket{
				syn(testSrc, testDst), d(isn, h), d(isn, h),
			},
			verdicts: []pktintercept.Verdict{
				pktintercept.Accept, pktintercept.Drop, pktintercept.Accept,
			},
			state:   lo.ToPtr(statePassthrough),
			started: 1,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestEnv(t, false, tc.edit)
			if tc.setup != nil {
				tc.setup(env)
			}
			require.Len(t, tc.verdicts, len(tc.packets))
			for i, pkt := range tc.packets {
				assert.Equal(t, tc.verdicts[i], env.proxy.handle(pkt), "packet %d", i)
			}

			src, dst := testSrc, testDst
			if tc.src.IsValid() {
				src, dst = tc.src, tc.dst
			}
			f := env.flow(src, dst)
			if tc.state == nil {
				assert.Nil(t, f, "no flow")
			} else if assert.NotNil(t, f, "a flow") {
				assert.Equal(t, *tc.state, f.state)
			}
			assert.Equal(t, tc.sent, payloads(t, env.v4.Packets()))
			assert.Empty(t, env.v6.Packets())
			assert.Equal(t, tc.started, env.proxy.StartedConns())
		})
	}
}

// A SYN registers its destination for hop-count learning and starts the
// flow at the byte after it; a retransmitted SYN restarts it. While the
// table is full, a new connection is not tracked.
func TestProxy_Handle_Track(t *testing.T) {
	t.Run("a syn registers its destination", func(t *testing.T) {
		env := newTestEnv(t, false, nil)
		env.proxy.handle(syn(testSrc, testDst))
		_, _, registered := env.hops.Learn(desync.ProtoTCP, testDst.Addr().AsSlice(), 52)
		assert.True(t, registered)

		f := env.flow(testSrc, testDst)
		require.NotNil(t, f)
		assert.Equal(t, testISN, f.isn)
		assert.Equal(t, env.now, f.touched)
		_, ok := logging.TraceIDFromContext(f.ctx)
		assert.True(t, ok, "the flow has a trace ID of its own")
	})

	t.Run("a retransmitted syn restarts the flow", func(t *testing.T) {
		env := newTestEnv(t, false, nil)
		env.proxy.handle(syn(testSrc, testDst))
		env.proxy.handle(data(testSrc, testDst, testISN, []byte("GET /")))
		env.proxy.handle(syn(testSrc, testDst))
		f := env.flow(testSrc, testDst)
		require.NotNil(t, f)
		assert.Equal(t, stateHandshake, f.state)
		assert.Len(t, env.proxy.flows, 1)
	})

	t.Run("a full table tracks no new connection", func(t *testing.T) {
		env := newTestEnv(t, false, nil)
		for i := range maxFlows {
			src := netip.AddrPortFrom(
				netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)}),
				1,
			)
			env.proxy.flows[flowKey(src, testDst)] = &flow{state: statePassthrough}
		}
		assert.Equal(t, pktintercept.Accept, env.proxy.handle(syn(testSrc, testDst)))
		assert.Nil(t, env.flow(testSrc, testDst))
		assert.Len(t, env.proxy.flows, maxFlows)
	})
}

// The first segment of a hello in two is held: nothing is sent before the
// record is complete.
func TestProxy_Handle_HoldsSegments(t *testing.T) {
	h := testHello(t)
	env := newTestEnv(t, false, nil)
	env.proxy.handle(syn(testSrc, testDst))
	assert.Equal(
		t,
		pktintercept.Drop,
		env.proxy.handle(data(testSrc, testDst, testISN, h[:100])),
	)
	f := env.flow(testSrc, testDst)
	require.NotNil(t, f)
	assert.Equal(t, stateCollecting, f.state)
	assert.Equal(t, h[:100], f.buf)
	assert.Empty(t, env.v4.Packets())
}

// The pieces of the real hello copy the header of the first data packet:
// its ports, flags, window and options, with consecutive sequence numbers
// from the isn and its acknowledgment number, at its hop limit, cut to the
// largest payload seen.
func TestProxy_Handle_Pieces(t *testing.T) {
	h := testHello(t)
	env := newTestEnv(t, false, nil)
	env.proxy.handle(syn(testSrc, testDst))
	for at := 0; at < len(h); at += 100 {
		end := min(at+100, len(h))
		env.proxy.handle(data(testSrc, testDst, testISN+uint32(at), h[at:end]))
	}

	sent := env.v4.Packets()
	require.Len(t, sent, (len(h)+99)/100)
	seq := testISN
	for i, p := range sent {
		assert.Equal(t, testSrc.Addr(), p.Src)
		assert.Equal(t, testDst.Addr(), p.Dst)
		assert.Equal(t, testHopLimit, p.HopLimit)
		tcp := decodeTCP(t, p)
		assert.Equal(t, layers.TCPPort(testSrc.Port()), tcp.SrcPort)
		assert.Equal(t, layers.TCPPort(testDst.Port()), tcp.DstPort)
		assert.Equal(t, seq, tcp.Seq, "piece %d", i)
		assert.Equal(t, testAck, tcp.Ack)
		assert.True(t, tcp.ACK && tcp.PSH && !tcp.SYN && !tcp.FIN)
		assert.Equal(t, testWindow, tcp.Window)
		assert.Equal(t, testTCPOptions(), tcp.Options)
		assert.LessOrEqual(t, len(tcp.Payload), 100)
		seq += uint32(len(tcp.Payload))
	}
	assert.Equal(t, h, bytes.Join(payloads(t, sent), nil))
}

// With split and disorder, the pieces that are not delayed go out first, in
// order, then the delayed ones, the last first; all at the hop limit of the
// connection. Put in order by sequence number, they are the hello.
func TestProxy_Handle_Disorder(t *testing.T) {
	const chunk = 50
	h := testHello(t)
	// The first 10 pieces are delayed every other one, from the first; the
	// later ones at random.
	require.LessOrEqual(t, len(h), 10*chunk)
	env := newTestEnv(t, false, func(o *config.DesyncOptions) {
		o.TLSSplit = config.TLSSplit{Mode: config.TLSSplitChunk, ChunkSizes: []int{chunk}}
		o.TLSSplitDisorder = true
	})
	env.proxy.handle(syn(testSrc, testDst))
	env.proxy.handle(data(testSrc, testDst, testISN, h))

	pieces := (len(h) + chunk - 1) / chunk
	var want []int
	for i := 1; i < pieces; i += 2 {
		want = append(want, i)
	}
	for i := (pieces - 1) &^ 1; i >= 0; i -= 2 {
		want = append(want, i)
	}

	sent := env.v4.Packets()
	var order []int
	bySeq := make(map[uint32][]byte)
	for _, p := range sent {
		assert.Equal(t, testHopLimit, p.HopLimit, "no piece has a lower hop limit")
		tcp := decodeTCP(t, p)
		order = append(order, int(tcp.Seq-testISN)/chunk)
		bySeq[tcp.Seq] = tcp.Payload
	}
	assert.Equal(t, want, order)

	var joined []byte
	for seq := testISN; len(joined) < len(h); {
		piece, ok := bySeq[seq]
		require.True(t, ok, "a piece at %d", seq)
		joined = append(joined, piece...)
		seq += uint32(len(piece))
	}
	assert.Equal(t, h, joined)
}

// Fakes go out at the hop count learned from the SYN/ACK, minus 1, and at
// the sequence numbers of the hello itself, without waiting for a SYN/ACK
// of their own; the real pieces at the hop limit of the connection.
func TestProxy_Handle_Fakes(t *testing.T) {
	h := testHello(t)
	env := newTestEnv(t, false, func(o *config.DesyncOptions) {
		o.TLSFakePreflight = 1
		o.TLSSynAckTimeout = time.Hour
	})
	env.proxy.handle(syn(testSrc, testDst))
	_, _, registered := env.hops.Learn(desync.ProtoTCP, testDst.Addr().AsSlice(), 64-12)
	require.True(t, registered)

	done := make(chan pktintercept.Verdict, 1)
	go func() { done <- env.proxy.handle(data(testSrc, testDst, testISN, h)) }()
	select {
	case v := <-done:
		assert.Equal(t, pktintercept.Drop, v)
	case <-time.After(5 * time.Second):
		require.Fail(t, "the desync waits for a SYN/ACK")
	}

	var fakes, real []inject.Packet
	for _, p := range env.v4.Packets() {
		if p.HopLimit == testHopLimit {
			real = append(real, p)
		} else {
			fakes = append(fakes, p)
		}
	}
	require.NotEmpty(t, fakes)
	// The fake hello, a little longer than the real one, may take two.
	seq := testISN
	for _, p := range fakes {
		assert.Equal(t, uint8(11), p.HopLimit, "12 hops learned, minus 1")
		tcp := decodeTCP(t, p)
		assert.Equal(t, seq, tcp.Seq, "the hello's own sequence numbers")
		assert.Equal(t, testAck, tcp.Ack)
		assert.NotEqual(t, h, tcp.Payload)
		seq += uint32(len(tcp.Payload))
	}
	assert.Equal(t, [][]byte{h}, payloads(t, real))
	assert.Zero(t, env.cursors.Len(), "the desyncer took the cursor")
}

// An IPv6 flow goes through the IPv6 sender: its real pieces at the hop
// limit of the connection, with a valid checksum over the IPv6
// pseudo-header, and its fakes at the hello's own sequence numbers, which
// the desyncer finds under the key of the flow.
func TestProxy_Handle_IPv6(t *testing.T) {
	h := testHello(t)
	env := newTestEnv(t, true, func(o *config.DesyncOptions) {
		o.TLSFakePreflight = 1
	})
	env.proxy.handle(syn(testSrc6, testDst6))
	_, _, registered := env.hops.Learn(desync.ProtoTCP, testDst6.Addr().AsSlice(), 64-12)
	require.True(t, registered)

	assert.Equal(t, pktintercept.Drop,
		env.proxy.handle(data(testSrc6, testDst6, testISN, h)))
	f := env.flow(testSrc6, testDst6)
	require.NotNil(t, f)
	assert.Equal(t, stateDone, f.state)
	assert.Empty(t, env.v4.Packets())
	assert.Zero(t, env.cursors.Len(), "the desyncer took the cursor of the flow")

	var real [][]byte
	var fakes int
	fakeSeq := testISN
	for _, p := range env.v6.Packets() {
		assert.Equal(t, testSrc6.Addr(), p.Src)
		assert.Equal(t, testDst6.Addr(), p.Dst)
		tcp := decodeTCP(t, p)
		require.NoError(t, tcp.SetNetworkLayerForChecksum(&layers.IPv6{
			SrcIP:      p.Src.AsSlice(),
			DstIP:      p.Dst.AsSlice(),
			NextHeader: layers.IPProtocolTCP,
		}))
		// The sum over a segment that carries its checksum is 0.
		sum, err := tcp.ComputeChecksum()
		require.NoError(t, err)
		assert.Zero(t, sum, "a valid checksum")
		switch p.HopLimit {
		case testHopLimit:
			real = append(real, tcp.Payload)
		default:
			fakes++
			assert.Equal(t, uint8(11), p.HopLimit, "12 hops learned, minus 1")
			assert.Equal(t, fakeSeq, tcp.Seq, "the hello's own sequence numbers")
			fakeSeq += uint32(len(tcp.Payload))
		}
	}
	assert.Positive(t, fakes)
	assert.Equal(t, [][]byte{h}, real)
}

func TestProxy_Sweep(t *testing.T) {
	h := testHello(t)

	t.Run("an incomplete hello is sent as it came after the timeout", func(t *testing.T) {
		env := newTestEnv(t, false, nil)
		start := env.now
		env.proxy.handle(syn(testSrc, testDst))
		env.proxy.handle(data(testSrc, testDst, testISN, h[:100]))
		env.now = start.Add(helloAssemblyTimeout / 2)
		env.proxy.handle(data(testSrc, testDst, testISN+100, h[100:150]))

		env.proxy.sweep(start.Add(helloAssemblyTimeout - time.Millisecond))
		assert.Empty(t, env.v4.Packets())
		assert.Equal(t, stateCollecting, env.flow(testSrc, testDst).state)

		env.proxy.sweep(start.Add(helloAssemblyTimeout))
		assert.Equal(t, [][]byte{h[:100], h[100:150]}, payloads(t, env.v4.Packets()))
		f := env.flow(testSrc, testDst)
		require.NotNil(t, f)
		assert.Equal(t, statePassthrough, f.state)
		assert.Equal(t, pktintercept.Accept,
			env.proxy.handle(data(testSrc, testDst, testISN+150, h[150:])))
	})

	t.Run("idle flows are deleted after their retention", func(t *testing.T) {
		env := newTestEnv(t, false, nil)
		start := env.now
		other := netip.MustParseAddrPort("192.0.2.10:50001")
		env.proxy.handle(syn(testSrc, testDst))
		env.proxy.handle(syn(other, testDst))
		env.proxy.handle(data(other, testDst, testISN, h))
		require.Equal(t, stateDone, env.flow(other, testDst).state)

		env.proxy.sweep(start.Add(flowRetention - time.Millisecond))
		assert.NotNil(t, env.flow(other, testDst))
		env.proxy.sweep(start.Add(flowRetention))
		assert.Nil(t, env.flow(other, testDst), "a flow past its handshake")

		env.proxy.sweep(start.Add(handshakeRetention - time.Millisecond))
		assert.NotNil(t, env.flow(testSrc, testDst))
		env.proxy.sweep(start.Add(handshakeRetention))
		assert.Nil(t, env.flow(testSrc, testDst), "a flow in its handshake")
	})
}

// fakeQueue is a queue whose Run hands the Handler it gets to the test.
type fakeQueue struct {
	openErr, runErr error

	mu      sync.Mutex
	handler pktintercept.Handler
	opened  bool
	closed  bool
	// running is closed once Run has its handler, when not nil.
	running chan struct{}
}

func (q *fakeQueue) Open() error {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.opened = q.openErr == nil
	return q.openErr
}

func (q *fakeQueue) Run(ctx context.Context, h pktintercept.Handler) error {
	q.mu.Lock()
	q.handler = h
	running := q.running
	q.mu.Unlock()
	if running != nil {
		close(running)
	}
	if q.runErr != nil {
		return q.runErr
	}
	<-ctx.Done()
	return nil
}

func (q *fakeQueue) Close() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.closed = true
}

func (q *fakeQueue) String() string { return "fake queue" }

func TestProxy_Start(t *testing.T) {
	newProxy := func(q *fakeQueue) *Proxy {
		return NewProxy(zerolog.Nop(), q, nil, nil, inject.Senders{}, nil)
	}

	t.Run("handles packets until the context ends", func(t *testing.T) {
		q := &fakeQueue{running: make(chan struct{})}
		p := newProxy(q)
		ctx, cancel := context.WithCancel(context.Background())
		require.NoError(t, p.Start(ctx))
		assert.Equal(t, "fake queue", p.Addr())

		<-q.running
		q.mu.Lock()
		h := q.handler
		q.mu.Unlock()
		require.NotNil(t, h)
		assert.Equal(t, pktintercept.Accept, h(syn(testSrc, testDst)))
		p.mu.Lock()
		assert.Len(t, p.flows, 1, "the handler is the proxy's")
		p.mu.Unlock()

		cancel()
		require.NoError(t, p.Wait())
		q.mu.Lock()
		defer q.mu.Unlock()
		assert.True(t, q.opened && q.closed)
	})

	t.Run("an open failure", func(t *testing.T) {
		openErr := errors.New("no queue")
		q := &fakeQueue{openErr: openErr}
		p := newProxy(q)
		assert.ErrorIs(t, p.Start(context.Background()), openErr)
		assert.NoError(t, p.Wait(), "returns at once")
	})

	t.Run("a run failure ends the proxy", func(t *testing.T) {
		runErr := errors.New("queue failed")
		q := &fakeQueue{runErr: runErr}
		p := newProxy(q)
		require.NoError(t, p.Start(context.Background()))
		assert.ErrorIs(t, p.Wait(), runErr)
		q.mu.Lock()
		defer q.mu.Unlock()
		assert.True(t, q.closed)
	})

	t.Run("nothing is counted before a hello", func(t *testing.T) {
		assert.Zero(t, newProxy(&fakeQueue{}).StartedConns())
	})
}

// The key of a flow is the one the desyncer asks the cursor store for.
func TestFlowKey(t *testing.T) {
	for _, pair := range [][2]netip.AddrPort{{testSrc, testDst}, {testSrc6, testDst6}} {
		conn := &flowConn{src: pair[0], dst: pair[1]}
		assert.Equal(t,
			desync.TCPFlowCursorKey(
				conn.LocalAddr().(*net.TCPAddr),
				conn.RemoteAddr().(*net.TCPAddr),
			),
			flowKey(pair[0], pair[1]),
		)
		assert.NotEqual(t, netutil.NATKey{}, flowKey(pair[0], pair[1]))
	}
}
