package probe

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/desync"
	"github.com/xvzc/spoofdpi/internal/packetio/inject"
)

// fakesReady is the fakesReady of a runner that can send fake packets.
func fakesReady() string { return "" }

// fooled returns a fakePass: the ttl fake fools the DPI when ttl is set,
// the seq and ack offset fakes up to magnitudes seq and ack, and the
// bad_md5 fake when md5 is set.
func fooled(ttl bool, seq, ack int64, md5 bool) func(fakeVariant) bool {
	return func(v fakeVariant) bool {
		switch {
		case v.seqOffset != 0:
			return -v.seqOffset <= seq
		case v.ackOffset != 0:
			return -v.ackOffset <= ack
		case v.badMD5:
			return md5
		}
		return ttl
	}
}

// allFakesPass fools the DPI with every fake.
func allFakesPass() func(fakeVariant) bool {
	return fooled(true, maxOffset, maxOffset, true)
}

func fakeRunner(f *fakeDPI) *dpiRunner {
	r := testRunner(f.attempt)
	r.fakesReady = fakesReady
	return r
}

func TestDPI_Fake(t *testing.T) {
	f := &fakeDPI{
		blocked:        outRST,
		passChunk:      8,
		disorderPasses: true,
		hop:            7,
		fakePass:       fooled(true, 5000, maxOffset, false),
	}
	got := fakeRunner(f).run(context.Background(), "")
	assert.Equal(t, FakeResult{
		State:     StepDone,
		TTL:       FakeVariantResult{State: StepDone, Pass: true},
		SeqOffset: FakeOffsetResult{State: StepDone, MaxPass: 4096, MinFail: 8192},
		AckOffset: FakeOffsetResult{State: StepDone, MaxPass: maxOffset},
		BadMD5:    FakeVariantResult{State: StepDone},
	}, got.Fake)
	assert.Empty(t, got.Notes)

	var tried []fakeVariant
	for _, a := range f.steps(stepFake) {
		assert.Equal(t, 7, a.ttl, "the fakes die at the DPI's hop")
		assert.Equal(t, testRunner(nil).timeout, a.wait)
		tried = append(tried, a.variant)
	}
	want := []fakeVariant{ttlVariant}
	// The powers of two up to the first that fails, and the one after it.
	for m := int64(1); m <= 16384; m *= 2 {
		want = append(want, seqVariant(m))
	}
	for m := int64(1); m <= maxOffset; m *= 2 {
		want = append(want, ackVariant(m))
	}
	want = append(want, badMD5Variant)
	assert.Equal(t, want, tried, "once each, in order")
	assert.Len(t, f.steps(stepBenign), 6, "a residual check after the fake check too")
}

func TestDPI_FakeOffsetSearch(t *testing.T) {
	tcs := []struct {
		name     string
		fakePass func(fakeVariant) bool
		// attempt, if set, answers the fakes it has an answer for.
		attempt func(a attempt) (outcome, bool)
		wantSeq FakeOffsetResult
		wantAck FakeOffsetResult
	}{
		{
			name:     "fails at -1",
			fakePass: fooled(true, 0, 66000, true),
			wantSeq:  FakeOffsetResult{State: StepDone, MinFail: 1},
			wantAck:  FakeOffsetResult{State: StepDone, MaxPass: 65536, MinFail: 131072},
		},
		{
			name:     "every offset",
			fakePass: allFakesPass(),
			wantSeq:  FakeOffsetResult{State: StepDone, MaxPass: maxOffset},
			wantAck:  FakeOffsetResult{State: StepDone, MaxPass: maxOffset},
		},
		{
			name: "passes again past a failing offset",
			fakePass: func(v fakeVariant) bool {
				if v.seqOffset == 0 {
					// ttl and bad_md5 pass, the ack offsets do not.
					return v.ackOffset == 0
				}
				m := -v.seqOffset
				return m <= 4 || m >= 16
			},
			wantSeq: FakeOffsetResult{State: StepUnstable},
			wantAck: FakeOffsetResult{State: StepDone, MinFail: 1},
		},
		{
			name:     "fails on this host",
			fakePass: allFakesPass(),
			attempt: func(a attempt) (outcome, bool) {
				if a.variant == ackVariant(8) {
					return localOutcome("seq not learned"), true
				}
				return outcome{}, false
			},
			wantSeq: FakeOffsetResult{State: StepDone, MaxPass: maxOffset},
			wantAck: FakeOffsetResult{State: StepDone, Reason: "seq not learned"},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeDPI{blocked: outRST, hop: 3, fakePass: tc.fakePass}
			r := fakeRunner(f)
			r.attempt = func(ctx context.Context, a attempt) outcome {
				if tc.attempt != nil && a.step == stepFake {
					if o, ok := tc.attempt(a); ok {
						return o
					}
				}
				return f.attempt(ctx, a)
			}
			got := r.run(context.Background(), "")
			assert.Equal(t, tc.wantSeq, got.Fake.SeqOffset)
			assert.Equal(t, tc.wantAck, got.Fake.AckOffset)
			assert.Equal(t, StepDone, got.Fake.BadMD5.State, "bad_md5 is still tried")
		})
	}
}

func TestDPI_FakeTTL(t *testing.T) {
	// No RST at any TTL: the position is unknown.
	f := &fakeDPI{blocked: outRST, fakePass: allFakesPass()}
	got := fakeRunner(f).run(context.Background(), "")
	assert.Equal(t, PositionResult{State: StepDone}, got.Position)
	assert.Equal(
		t,
		FakeOffsetResult{State: StepDone, MaxPass: maxOffset},
		got.Fake.SeqOffset,
	)
	assert.Equal(t, 11, f.steps(stepFake)[0].ttl, "the hop count minus 1")

	tcs := []struct {
		name         string
		hops         int
		hopsMeasured bool
		pos          PositionResult
		want         int
		wantReason   string
	}{
		{
			name: "position", hops: 12, hopsMeasured: true,
			pos: PositionResult{State: StepDone, Hop: 7}, want: 7,
		},
		{
			name: "no position", hops: 12, hopsMeasured: true,
			pos: PositionResult{State: StepDone, Reason: "needs root"}, want: 11,
		},
		{name: "one hop", hops: 1, hopsMeasured: true, want: 1},
		{
			name: "position without a measured hop count", hops: 32,
			pos: PositionResult{State: StepDone, Hop: 7}, wantReason: "hop count unknown",
		},
		{
			name:         "local link",
			hops:         0,
			hopsMeasured: true,
			wantReason:   "server on local link",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			r := testRunner(nil)
			r.hops, r.hopsMeasured = tc.hops, tc.hopsMeasured
			ttl, reason := r.fakeTTL(tc.pos)
			assert.Equal(t, tc.want, ttl)
			assert.Equal(t, tc.wantReason, reason)
		})
	}
}

func TestDPI_FakeWithoutTTL(t *testing.T) {
	f := &fakeDPI{blocked: outRST, hop: 3, fakePass: allFakesPass()}
	r := fakeRunner(f)
	r.hopsMeasured = false
	got := r.run(context.Background(), "")
	assert.Equal(t, FakeResult{State: StepDone, Reason: "hop count unknown"}, got.Fake)
	assert.Empty(t, f.steps(stepFake))
	assert.Len(t, f.steps(stepBenign), 5, "no residual check without fakes")
}

func TestDPI_FakeTTLFails(t *testing.T) {
	f := &fakeDPI{blocked: outRST, hop: 3}
	got := fakeRunner(f).run(context.Background(), "")
	assert.Equal(t, FakeResult{
		State: StepDone, TTL: FakeVariantResult{State: StepDone},
	}, got.Fake, "the other fakes are left out")
	assert.Len(t, f.steps(stepFake), 1)
}

func TestDPI_FakeReachesServer(t *testing.T) {
	f := &fakeDPI{blocked: outRST, hop: 3}
	r := fakeRunner(f)
	r.attempt = func(ctx context.Context, a attempt) outcome {
		if a.step == stepFake {
			return outcome{kind: outOther, serverReplied: true, answeredFake: true}
		}
		return f.attempt(ctx, a)
	}
	got := r.run(context.Background(), "")
	assert.Equal(t, FakeResult{
		State: StepDone,
		TTL:   FakeVariantResult{State: StepDone, Reason: "fake reached server"},
	}, got.Fake)
}

func TestDPI_FakeNotReady(t *testing.T) {
	f := &fakeDPI{blocked: outRST, hop: 3, fakePass: allFakesPass()}
	r := fakeRunner(f)
	r.fakesReady = func() string { return "fake packets unavailable" }
	got := r.run(context.Background(), "")
	assert.Equal(
		t,
		FakeResult{State: StepDone, Reason: "fake packets unavailable"},
		got.Fake,
	)
	assert.Empty(t, f.steps(stepFake))
}

func TestDPI_FakeResidualBlock(t *testing.T) {
	f := &fakeDPI{blocked: outRST, hop: 3, fakePass: allFakesPass()}
	benign := 0
	r := fakeRunner(f)
	r.attempt = func(ctx context.Context, a attempt) outcome {
		// The baseline and the residual checks after the block, chunks,
		// disorder and position checks are answered; the one after the
		// fake check is not.
		if a.step == stepBenign {
			if benign++; benign > 5 {
				return outcome{kind: outDrop}
			}
		}
		return f.attempt(ctx, a)
	}
	got := r.run(context.Background(), "")
	assert.Equal(t, FakeResult{State: StepSkipped}, got.Fake)
	assert.Equal(t, PositionResult{State: StepDone, Hop: 3}, got.Position)
	assert.Equal(t, []string{"residual block after the fake check"}, got.Notes)
	assert.True(t, r.residualLeft)
}

func TestDPI_FakeAfterPositionSkipped(t *testing.T) {
	f := &fakeDPI{blocked: outRST, hop: 3, fakePass: allFakesPass()}
	r := fakeRunner(f)
	r.attempt = func(ctx context.Context, a attempt) outcome {
		if a.step == stepPositionRST && a.ttl == 3 {
			return outcome{kind: outDrop, connectFailed: true}
		}
		return f.attempt(ctx, a)
	}
	got := r.run(context.Background(), "")
	assert.Equal(t, PositionResult{State: StepSkipped}, got.Position)
	assert.Equal(t, FakeResult{State: StepSkipped}, got.Fake)
	assert.Empty(t, f.steps(stepFake))
}

func TestDPI_FakeOnlyForCensored(t *testing.T) {
	f := &fakeDPI{fakePass: allFakesPass()}
	got := fakeRunner(f).run(context.Background(), "")
	assert.Equal(t, FakeResult{}, got.Fake, "clear")

	f = &fakeDPI{unreachable: true, fakePass: allFakesPass()}
	r := fakeRunner(f)
	r.reachedTCP = true
	got = r.run(context.Background(), "")
	assert.Equal(t, FakeResult{}, got.Fake, "unknown")
}

func TestDPI_FakeInterrupted(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	f := &fakeDPI{blocked: outRST, hop: 3, fakePass: allFakesPass()}
	r := fakeRunner(f)
	r.attempt = func(c context.Context, a attempt) outcome {
		if a.step == stepFake {
			cancel()
		}
		return f.attempt(c, a)
	}
	r.run(ctx, "")
	assert.Len(t, f.steps(stepFake), 1)
}

func TestDPI_FakeProgressPhases(t *testing.T) {
	f := &fakeDPI{blocked: outRST, hop: 3, fakePass: allFakesPass()}
	r := fakeRunner(f)
	var phases []string
	r.progress = targetProgress{
		report: func(e progressEvent) { phases = append(phases, e.phase) },
	}
	r.run(context.Background(), "")
	assert.Contains(t, phases, "preparing fake packets")
	assert.Contains(t, phases, "dpi fake ttl")
	assert.Contains(t, phases, "dpi fake seq_offset -4096")
	assert.Contains(t, phases, "dpi fake ack_offset -2147483648")
	assert.Contains(t, phases, "dpi fake bad_md5")
	assert.Equal(t, "dpi residual check", phases[len(phases)-1])
}

// stubHops is a hop registry that has learned a hop count of 0 for every
// server, which makes spoofdpi's desyncer skip the fakes.
type stubHops struct {
	registered []netip.Addr
}

func (s *stubHops) Register(_ desync.Proto, addrs []netip.Addr) {
	s.registered = append(s.registered, addrs...)
}

func (s *stubHops) Lookup(desync.Proto, net.IP) desync.HopEstimate {
	return desync.HopEstimate{Hops: 0, Source: desync.HopSourceLearned}
}

// stubWriter records the fake segments it is asked to send, and fails
// them with err.
type stubWriter struct {
	mu   sync.Mutex
	sent []inject.TCPSegment
	err  error
}

func (w *stubWriter) WriteTCP(seg inject.TCPSegment) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.err != nil {
		return w.err
	}
	w.sent = append(w.sent, seg)
	return nil
}

func TestUnlearnedHops(t *testing.T) {
	inner := &stubHops{}
	h := unlearnedHops{HopRegistry: inner}
	est := h.Lookup(desync.ProtoTCP, net.IPv4(203, 0, 113, 1))
	assert.Equal(
		t,
		desync.HopEstimate{Source: desync.HopSourceDefault},
		est,
		"the desyncer must not skip the fakes",
	)
	h.Register(desync.ProtoTCP, []netip.Addr{netip.MustParseAddr("203.0.113.1")})
	assert.Len(t, inner.registered, 1, "registration reaches the store")
}

func TestFixedTTLWriter(t *testing.T) {
	w := &stubWriter{}
	fw := fixedTTLWriter{TCPFakeWriter: w, ttl: 9}
	seg := inject.TCPSegment{Seq: 1, Ack: 2, HopLimit: 3, Payload: []byte("a")}
	require.NoError(t, fw.WriteTCP(seg))
	want := seg
	want.HopLimit = 9
	assert.Equal(t, []inject.TCPSegment{want}, w.sent)
}

func TestRecordingWriter(t *testing.T) {
	w := &stubWriter{}
	log := &fakeLog{}
	rw := recordingWriter{TCPFakeWriter: w, log: log}
	first := inject.TCPSegment{
		Seq:      1,
		Ack:      2,
		HopLimit: 5,
		MD5Sig:   &[inject.MD5SigDigestLen]byte{},
		Payload:  []byte("a"),
	}
	require.NoError(t, rw.WriteTCP(first))
	require.NoError(t, rw.WriteTCP(
		inject.TCPSegment{Seq: 2, Ack: 2, HopLimit: 5, Payload: []byte("b")}))
	assert.Equal(t, fakeLog{
		sent:  2,
		first: desync.TCPFlowCursor{Seq: 1, Ack: 2},
		pieces: []fakePiece{
			{TCPFlowCursor: desync.TCPFlowCursor{Seq: 1, Ack: 2}, length: 1},
			{TCPFlowCursor: desync.TCPFlowCursor{Seq: 2, Ack: 2}, length: 1},
		},
	}, *log)

	w.err = errors.New("boom")
	require.Error(t, rw.WriteTCP(first))
	assert.Equal(t, 2, log.sent)
	assert.EqualError(t, log.err, "boom")
}

// TestFakeDesyncer drives spoofdpi's desyncer with the probe's adapters,
// as desyncFakes builds it, on a loopback connection whose sequence
// numbers the tracker knows.
func TestFakeDesyncer(t *testing.T) {
	variants := []fakeVariant{
		ttlVariant,
		seqVariant(1),
		seqVariant(maxOffset),
		ackVariant(1),
		ackVariant(maxOffset),
		badMD5Variant,
	}
	for _, v := range variants {
		t.Run(v.name, func(t *testing.T) {
			client, server := loopbackPair(t)
			got := make(chan []byte, 1)
			go func() {
				buf := make([]byte, 4096)
				n, _ := server.Read(buf)
				got <- buf[:n]
			}()

			real := desync.TCPFlowCursor{Seq: 1000, Ack: 70000}
			cursors := desync.NewTCPFlowCursorStore(time.Second)
			local := client.LocalAddr().(*net.TCPAddr)
			remote := client.RemoteAddr().(*net.TCPAddr)
			cursors.Put(desync.TCPFlowCursorKey(local, remote), real)
			w := &stubWriter{}
			log := &fakeLog{}
			d := desync.NewTLSDesyncer(
				zerolog.Nop(),
				recordingWriter{
					TCPFakeWriter: fixedTTLWriter{TCPFakeWriter: w, ttl: 7},
					log:           log,
				},
				unlearnedHops{HopRegistry: &stubHops{}},
				cursors,
				nil,
			)
			msg, err := buildClientHello("www.example.com")
			require.NoError(t, err)
			_, err = d.Desync(
				context.Background(), client, msg, fakeOpts(v), &config.FakeTTLOptions{},
			)
			require.NoError(t, err)

			require.Len(t, w.sent, 1, "one fake, in one piece")
			sent := w.sent[0]
			assert.Equal(t, uint8(7), sent.HopLimit)
			assert.Equal(t, []byte(config.FakeClientHello), sent.Payload)
			cursor := desync.TCPFlowCursor{Seq: sent.Seq, Ack: sent.Ack}
			assert.Equal(t, real.Offset(v.seqOffset, v.ackOffset), cursor)
			assert.Equal(t, v.badMD5, sent.MD5Sig != nil)
			assert.Equal(t, fakeLog{sent: 1, first: cursor, pieces: []fakePiece{
				{TCPFlowCursor: cursor, length: len(sent.Payload)},
			}}, *log)
			assert.Equal(t, msg.Raw()[:10], (<-got)[:10], "the real ClientHello follows")
		})
	}
}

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

var testLocal = netip.MustParseAddrPort("192.0.2.1:40001")

func TestFlowWatch(t *testing.T) {
	src := newFakeSource(t)
	w := newFlowWatch(src)
	defer w.Close()

	flow := flowKey{server: testServer, localPort: testLocal.Port()}
	untrack := w.track(flow)

	other := netip.MustParseAddrPort("192.0.2.1:40002")
	src.frames <- segmentFrame(t, segment{src: other, dst: testServer, ttl: 64, seq: 1})
	src.frames <- segmentFrame(t, segment{src: testLocal, dst: testServer, ttl: 5, seq: 100, payload: 10})
	src.frames <- segmentFrame(t, segment{
		src: testServer, dst: testLocal, ttl: 50, ack: 100, sack: [][2]uint32{{110, 111}},
	})

	var got []flowSegment
	v := w.await(
		context.Background(),
		flow,
		5*time.Second,
		func(segs []flowSegment) verdict {
			if len(segs) < 2 {
				return undecided
			}
			got = segs
			return matched
		},
	)
	require.Equal(t, matched, v)
	require.Len(t, got, 2, "the other connection is not kept")
	assert.True(t, got[0].out)
	assert.Equal(t, uint8(5), got[0].TTL)
	assert.Equal(t, 10, got[0].PayloadLen)
	assert.False(t, got[1].out)
	assert.Equal(t, [][2]uint32{{110, 111}}, got[1].SACK)

	assert.Equal(t, failed, w.await(context.Background(), flow, time.Second,
		func([]flowSegment) verdict { return failed }))

	untrack()
	src.frames <- segmentFrame(t, segment{src: testLocal, dst: testServer, ttl: 5, seq: 110})
	assert.Equal(t, undecided, w.await(context.Background(), flow, 100*time.Millisecond,
		func(segs []flowSegment) verdict {
			if len(segs) > 0 {
				return matched
			}
			return undecided
		}), "an untracked connection is forgotten")
}

func TestFlowWatch_AwaitStopsOnContext(t *testing.T) {
	src := newFakeSource(t)
	w := newFlowWatch(src)
	defer w.Close()

	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	start := time.Now()
	v := w.await(ctx, flowKey{server: testServer, localPort: 1}, time.Minute,
		func([]flowSegment) verdict { return undecided })
	assert.Equal(t, undecided, v)
	assert.Less(t, time.Since(start), 5*time.Second)
}

func TestFlowWatch_CloseClosesSource(t *testing.T) {
	src := newFakeSource(t)
	w := newFlowWatch(src)
	w.Close()
	assert.True(t, src.closed.Load())
}
