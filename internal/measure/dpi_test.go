package measure

import (
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/xvzc/spoofdpi/internal/packetio/capture"
	"github.com/xvzc/spoofdpi/internal/proto"
	"github.com/xvzc/spoofdpi/internal/testutil"
)

// position is the TLSCensorship of a site blocked as kind, whose attempts
// wait wait.
func position(kind TLSKind, wait time.Duration) TLSCensorship {
	return TLSCensorship{
		Connect:    TLSAnswer{Kind: TLSPass},
		Block:      TLSAnswer{Kind: kind},
		AnswerWait: wait,
	}
}

func TestRSTPositionAttempt(t *testing.T) {
	// On loopback the TTL does not matter: the server gets the ClientHello.
	o := rstPositionAttempt(context.Background(), helloConfig(),
		testutil.FakeTLSServer(t, resetConn), "a.test", 5, time.Second)
	assert.Equal(t, TLSAnswer{Kind: TLSReset}, o.answer)

	o = rstPositionAttempt(context.Background(), helloConfig(),
		testutil.FakeTLSServer(t, stayQuiet), "a.test", 5, 200*time.Millisecond)
	assert.Equal(t, TLSAnswer{Kind: TLSSilent}, o.answer)
}

func TestScanDPILocation_RST(t *testing.T) {
	cfg := helloConfig()
	steps := recordSteps(&cfg)
	// On loopback every TTL reaches the server, which resets the first.
	loc, ok := ScanDPILocation(
		context.Background(),
		cfg,
		testutil.FakeTLSServer(t, resetConn),
		"a.test",
		position(TLSReset, time.Second),
		3,
		nil,
	)
	assert.True(t, ok)
	assert.Equal(t, DPILocation{Hop: 1, Sent: true}, loc)
	assert.Equal(t, []string{"position TTL 1"}, *steps)
}

func TestScanDPILocation_NotScanned(t *testing.T) {
	for _, tc := range []struct {
		name  string
		block TLSKind
		watch *capture.FlowWatch
		want  DPILocation
	}{
		{
			name:  "silent without capture",
			block: TLSSilent,
			want:  DPILocation{Reason: "needs root"},
		},
		{
			name:  "other block",
			block: TLSOther,
			want:  DPILocation{Reason: "block is neither RST nor silent"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			loc, ok := ScanDPILocation(context.Background(), helloConfig(), testServer,
				"a.test", position(tc.block, time.Second), 5, tc.watch)
			assert.True(t, ok)
			assert.Equal(t, tc.want, loc)
		})
	}

	loc, ok := ScanDPILocation(context.Background(), helloConfig(), testServer,
		"a.test", position(TLSReset, time.Second), 0, nil)
	assert.True(t, ok)
	assert.Equal(t, DPILocation{}, loc, "a server on the local link: nothing sent")
}

func TestScanDPILocation_Interrupted(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	_, ok := ScanDPILocation(
		ctx,
		helloConfig(),
		testutil.FakeTLSServer(t, stayQuiet),
		"a.test",
		position(TLSReset, time.Minute),
		5,
		nil,
	)
	assert.False(t, ok)
}

// silentServer answers like a server behind a path where every packet
// gets through, and feeds src the segments a capture would see: the
// ClientHello leaving with helloTTL, the byte with byteTTL, and the
// server's duplicate ACK unless dupAck is false.
func silentServer(
	t *testing.T,
	src *fakeSource,
	helloTTL, byteTTL uint8,
	dupAck bool,
) netip.AddrPort {
	t.Helper()
	return testutil.FakeTLSServer(t, func(conn net.Conn, hello *proto.TLSMessage) {
		client := netip.MustParseAddrPort(conn.RemoteAddr().String())
		self := netip.MustParseAddrPort(conn.LocalAddr().String())
		const isn = 1000
		end := uint32(isn + hello.Len())
		src.frames <- segmentFrame(t, segment{
			src: client, dst: self, ttl: helloTTL,
			seq: isn, payload: hello.Len(),
		})
		var b [1]byte
		if _, err := io.ReadFull(conn, b[:]); err != nil {
			return
		}
		src.frames <- segmentFrame(t, segment{
			src: client, dst: self, ttl: byteTTL,
			seq: end, payload: 1,
		})
		if dupAck {
			src.frames <- segmentFrame(t, segment{
				src: self, dst: client, ttl: 64,
				ack: isn, sack: [][2]uint32{{end, end + 1}},
			})
		}
		_, _ = io.Copy(io.Discard, conn)
	})
}

func TestSilentPositionAttempt(t *testing.T) {
	tcs := []struct {
		name              string
		helloTTL, byteTTL uint8
		dupAck            bool
		want              outcome
	}{
		{
			name:     "dup ACK",
			helloTTL: 3,
			byteTTL:  64,
			dupAck:   true,
			want:     outcome{answer: TLSAnswer{Kind: TLSPass}},
		},
		{
			name:     "no dup ACK",
			helloTTL: 3,
			byteTTL:  64,
			want:     outcome{answer: TLSAnswer{Kind: TLSSilent}},
		},
		{
			name:     "hello with wrong TTL",
			helloTTL: 64,
			byteTTL:  64,
			dupAck:   true,
			want:     inconclusive,
		},
		{
			name:     "byte with wrong TTL",
			helloTTL: 3,
			byteTTL:  3,
			dupAck:   true,
			want:     inconclusive,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			src := newFakeSource()
			server := silentServer(t, src, tc.helloTTL, tc.byteTTL, tc.dupAck)
			watch := capture.NewFlowWatch(src)
			defer watch.Close()

			o := silentPositionAttempt(context.Background(), helloConfig(), server,
				"a.test", 3, 300*time.Millisecond, watch)
			assert.Equal(t, tc.want, o)
		})
	}
}

func TestSilentPositionAttempt_NothingCaptured(t *testing.T) {
	server := testutil.FakeTLSServer(t, stayQuiet)
	watch := capture.NewFlowWatch(newFakeSource())
	defer watch.Close()
	o := silentPositionAttempt(context.Background(), helloConfig(), server, "a.test",
		3, time.Second, watch)
	assert.Equal(t, inconclusive, o)
}

func TestScanDPILocation_Silent(t *testing.T) {
	src := newFakeSource()
	server := silentServer(t, src, 1, 64, true)
	watch := capture.NewFlowWatch(src)
	defer watch.Close()
	// Every try's ClientHello leaves with TTL 1 in the capture, so only
	// the try with TTL 1 is confirmed.
	loc, ok := ScanDPILocation(context.Background(), helloConfig(), server, "a.test",
		position(TLSSilent, 300*time.Millisecond), 2, watch)
	assert.True(t, ok)
	assert.Equal(t, DPILocation{Reason: "could not control TTL", Sent: true}, loc)
}

func tcpSeg(seq, ack uint32, payload int, ttl uint8) capture.TCPSegment {
	return capture.TCPSegment{Seq: seq, Ack: ack, PayloadLen: payload, TTL: ttl}
}

func TestSegmentChecks(t *testing.T) {
	out := func(seq uint32, n int, ttl uint8) capture.FlowSegment {
		return capture.FlowSegment{Out: true, TCPSegment: tcpSeg(seq, 0, n, ttl)}
	}
	in := func(ack uint32, sack ...[2]uint32) capture.FlowSegment {
		s := capture.FlowSegment{TCPSegment: tcpSeg(0, ack, 0, 50)}
		s.ACK, s.SACK = true, sack
		return s
	}

	// The ClientHello wraps around the sequence space.
	start := uint32(0xffffff00)
	segs := []capture.FlowSegment{out(start, 0x100, 3)}
	_, _, v := helloSent(segs, 0x180, 3)
	assert.Equal(t, undecided, v, "not all of it left yet")
	segs = append(segs, out(0, 0x80, 3))
	s, e, v := helloSent(segs, 0x180, 3)
	assert.Equal(t, matched, v)
	assert.Equal(t, start, s)
	assert.Equal(t, uint32(0x80), e)
	_, _, v = helloSent([]capture.FlowSegment{out(start, 0x180, 4)}, 0x180, 3)
	assert.Equal(t, failed, v)

	assert.Equal(
		t,
		matched,
		byteSent([]capture.FlowSegment{out(e, 1, restoredTTL)}, e, 3),
	)
	assert.Equal(t, failed, byteSent([]capture.FlowSegment{out(e, 1, 3)}, e, 3))
	assert.Equal(
		t,
		failed,
		byteSent([]capture.FlowSegment{out(e, 2, restoredTTL)}, e, 3),
		"merged",
	)
	assert.Equal(t, failed,
		byteSent([]capture.FlowSegment{out(start, 0x10, restoredTTL)}, e, 3),
		"a retransmission with the restored TTL")
	assert.Equal(t, undecided, byteSent([]capture.FlowSegment{out(start, 0x10, 3)}, e, 3))

	assert.Equal(
		t,
		matched,
		dupAcked([]capture.FlowSegment{in(start, [2]uint32{e, e + 1})}, start, e),
	)
	assert.Equal(
		t,
		matched,
		dupAcked([]capture.FlowSegment{in(start)}, start, e),
		"no SACK",
	)
	assert.Equal(
		t,
		undecided,
		dupAcked([]capture.FlowSegment{in(start, [2]uint32{5, 6})}, start, e),
	)
	assert.Equal(
		t,
		undecided,
		dupAcked([]capture.FlowSegment{in(e + 1)}, start, e),
		"acks it all",
	)
}

func TestSilentPosition(t *testing.T) {
	pass := outcome{answer: TLSAnswer{Kind: TLSPass}}
	drop := outcome{answer: TLSAnswer{Kind: TLSSilent}}
	tcs := []struct {
		name string
		hops int
		// answer is the outcome of a try with the given TTL.
		answer func(ttl int) outcome
		want   DPILocation
	}{
		{
			name: "found",
			hops: 6,
			answer: func(ttl int) outcome {
				if ttl >= 4 {
					return drop
				}
				return pass
			},
			want: DPILocation{Hop: 4},
		},
		{
			name: "found at the last router",
			hops: 6,
			answer: func(ttl int) outcome {
				if ttl == 6 {
					return drop
				}
				return pass
			},
			want: DPILocation{Hop: 6},
		},
		{
			name:   "no dup ACK at TTL 1",
			hops:   6,
			answer: func(int) outcome { return drop },
			want:   DPILocation{Reason: "no dup ACK"},
		},
		{
			name:   "no dup ACK with one hop",
			hops:   1,
			answer: func(int) outcome { return drop },
			want:   DPILocation{Reason: "no dup ACK"},
		},
		{
			name:   "dup ACK with one hop",
			hops:   1,
			answer: func(int) outcome { return pass },
			want:   DPILocation{Reason: "per-packet drop"},
		},
		{
			name:   "dup ACK at every TTL",
			hops:   6,
			answer: func(int) outcome { return pass },
			want:   DPILocation{Reason: "per-packet drop"},
		},
		{
			name:   "inconclusive",
			hops:   6,
			answer: func(int) outcome { return inconclusive },
			want:   DPILocation{Reason: "could not control TTL"},
		},
		{
			name: "connection failed",
			hops: 6,
			answer: func(ttl int) outcome {
				if ttl == 3 {
					return outcome{answer: TLSAnswer{Kind: TLSSilent}, connectFailed: true}
				}
				return pass
			},
			want: DPILocation{Residual: true},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var ttls []int
			cfg := testConfig()
			steps := recordSteps(&cfg)
			got, ok := silentPosition(context.Background(), cfg, tc.hops,
				func(ttl int) outcome {
					ttls = append(ttls, ttl)
					return tc.answer(ttl)
				})
			assert.True(t, ok)
			assert.Equal(t, tc.want, got)
			assert.Equal(t, 1, ttls[0], "the calibration at TTL 1 runs")
			assert.LessOrEqual(t, ttls[len(ttls)-1], tc.hops, "TTLs up to the hops")
			if tc.want.Reason == "per-packet drop" {
				assert.Equal(t, tc.hops, ttls[len(ttls)-1], "the last router is tried")
			}
			assert.Len(t, *steps, len(ttls), "a step per TTL")
		})
	}
}

func TestRSTPosition(t *testing.T) {
	var ttls []int
	got, ok := rstPosition(context.Background(), testConfig(), 12, func(ttl int) outcome {
		ttls = append(ttls, ttl)
		if ttl >= 3 {
			return outcome{answer: TLSAnswer{Kind: TLSReset}}
		}
		return outcome{answer: TLSAnswer{Kind: TLSSilent}}
	})
	assert.True(t, ok)
	assert.Equal(t, DPILocation{Hop: 3}, got)
	assert.Equal(t, []int{1, 2, 3}, ttls, "once per TTL")

	got, _ = rstPosition(context.Background(), testConfig(), 12, func(int) outcome {
		return outcome{answer: localAnswer("cannot set TTL")}
	})
	assert.Equal(t, DPILocation{Reason: "cannot set TTL"}, got,
		"a local failure is not a missing RST")

	got, _ = rstPosition(context.Background(), testConfig(), 3, func(ttl int) outcome {
		if ttl == 3 {
			return outcome{answer: TLSAnswer{Kind: TLSSilent}, connectFailed: true}
		}
		return outcome{answer: TLSAnswer{Kind: TLSSilent}}
	})
	assert.Equal(t, DPILocation{Residual: true}, got, "a residual block")

	got, _ = rstPosition(context.Background(), testConfig(), 3, func(int) outcome {
		return outcome{answer: TLSAnswer{Kind: TLSSilent}}
	})
	assert.Equal(t, DPILocation{}, got, "no RST at any TTL")

	ctx, cancel := context.WithCancel(context.Background())
	_, ok = rstPosition(ctx, testConfig(), 3, func(int) outcome {
		cancel()
		return outcome{answer: TLSAnswer{Kind: TLSReset}}
	})
	assert.False(t, ok)
}
