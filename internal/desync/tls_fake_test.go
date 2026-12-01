package desync

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/packetio/inject"
)

func TestPreflight_CutLikeTheRealClientHello(t *testing.T) {
	for _, mode := range []config.HTTPSSplitModeType{
		config.HTTPSSplitModeSNI,
		config.HTTPSSplitModeRandom,
	} {
		for _, disorder := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s disorder=%v", mode, disorder), func(t *testing.T) {
				events, raw := stutterRun(t, func(o *config.HTTPSOptions) {
					o.SplitMode = mode
					o.Disorder = disorder
					o.FakePreflight = 1
					o.FakePacket = []byte(config.FakeClientHello)
				})

				// The fake goes first, whole and in order, from the real
				// start, then the real segments.
				var fakeCuts, realCuts []int
				var fake, real []byte
				for _, e := range events {
					if e.fake {
						require.Empty(t, real, "every fake precedes the real data")
						require.Equal(t, uint32(1000+len(fake)), e.seq.Seq)
						if len(fake) > 0 {
							fakeCuts = append(fakeCuts, len(fake))
						}
						fake = append(fake, e.payload...)
						continue
					}
					if len(e.payload) == 0 {
						continue
					}
					if len(real) > 0 {
						realCuts = append(realCuts, len(real))
					}
					real = append(real, e.payload...)
				}
				require.Equal(t, raw, real)
				require.Equal(t, []byte(config.FakeClientHello), fake)
				require.Less(t, len(raw), len(fake))
				require.NotEmpty(t, realCuts)
				assert.Equal(t, realCuts, fakeCuts)
			})
		}
	}
}

// The fake of TestPreflight_CutLikeTheRealClientHello is longer than the
// real Client Hello; a shorter one keeps only the cuts inside it.
func TestPreflight_ShortFakeKeepsInnerCuts(t *testing.T) {
	events, _ := stutterRun(t, func(o *config.HTTPSOptions) {
		o.FakePreflight = 1
		o.FakePacket = bytes.Repeat([]byte{0xAB}, 250)
	})

	var lens []int
	for _, e := range events {
		if e.fake {
			lens = append(lens, len(e.payload))
		}
	}
	assert.Equal(t, []int{100, 100, 50}, lens, "chunk:100 cuts at 100 and 200")
}

func TestPreflight_EmptyFakeSendsNothing(t *testing.T) {
	events, raw := stutterRun(t, func(o *config.HTTPSOptions) {
		o.FakePreflight = 2
		o.FakePacket = []byte{}
	})

	var real []byte
	for _, e := range events {
		require.False(t, e.fake)
		real = append(real, e.payload...)
	}
	assert.Equal(t, raw, real)
}

// event is a packet put on the wire: a crafted fake, or a real write.
type event struct {
	fake    bool
	seq     SeqAck                        // fakes only
	md5     bool                          // fakes only
	digest  *[inject.MD5SigDigestLen]byte // fakes with md5 only
	ttl     uint8                         // fakes only
	payload []byte
}

type eventLog struct{ events []event }

// eventWriter records crafted fakes. If failAt > 0, the failAt-th fake
// (1-based) fails, and later ones are recorded again, so that a test sees
// any fake sent after the failure.
type eventWriter struct {
	log    *eventLog
	failAt int
	sent   *int
}

func (w eventWriter) WriteTCP(seg inject.TCPSegment) error {
	if w.failAt > 0 {
		*w.sent++
		if *w.sent == w.failAt {
			return errors.New("injected writer failure")
		}
	}
	w.log.events = append(w.log.events, event{
		fake:    true,
		seq:     SeqAck{Seq: seg.Seq, Ack: seg.Ack},
		md5:     seg.MD5Sig != nil,
		digest:  seg.MD5Sig,
		ttl:     seg.HopLimit,
		payload: seg.Payload,
	})
	return nil
}

type eventConn struct {
	*stubConn
	log *eventLog
}

func (c eventConn) Write(b []byte) (int, error) {
	c.log.events = append(c.log.events, event{payload: append([]byte(nil), b...)})
	return len(b), nil
}

// realLast puts the real segment after all of its copies.
func realLast(n int) int { return n - 1 }

// stutterRun runs Desync over the built-in Client Hello split into
// 100-byte chunks, with the real numbers learned as {1000, 5000}, a
// 300-byte fake packet of 0xAB, and each real segment sent after its
// copies.
func stutterRun(t *testing.T, mutate func(*config.HTTPSOptions)) ([]event, []byte) {
	t.Helper()
	return stutterRunWith(t, SeqAck{Seq: 1000, Ack: 5000}, 0, realLast, nil, mutate)
}

// stutterRunWith is stutterRun with the learned numbers, the writer's
// failAt and the position of each real segment among its sends given. If
// logs is not nil, the desyncer logs to it.
func stutterRunWith(
	t *testing.T,
	real SeqAck,
	failAt int,
	realPosition func(n int) int,
	logs *bytes.Buffer,
	mutate func(*config.HTTPSOptions),
) ([]event, []byte) {
	t.Helper()

	logger := zerolog.Nop()
	if logs != nil {
		logger = zerolog.New(logs)
	}
	log := &eventLog{}
	var sent int
	seqs := NewTCPSeqStore(time.Minute)
	d := NewTLSDesyncer(
		logger,
		eventWriter{log: log, failAt: failAt, sent: &sent},
		stubHops{hopLearned: true, hops: 10},
		seqSource(seqs, ipv4Only),
		FakeCapability{},
	)
	d.realPosition = realPosition
	sc := newStubConn("203.0.113.1")
	seqs.Put(SeqKey(sc.local, sc.remote), real)

	opts := tlsOpts(0, 100)
	opts.FakePacket = bytes.Repeat([]byte{0xAB}, 300)
	mutate(opts)

	msg := fakeMsg()
	_, err := d.Desync(
		context.Background(),
		eventConn{sc, log},
		msg,
		opts,
		baseConnOpts(),
	)
	require.NoError(t, err)

	return log.events, msg.Raw()
}

// realSegments returns the 100-byte chunks of raw.
func realSegments(raw []byte) [][]byte {
	var out [][]byte
	for len(raw) > 0 {
		n := min(100, len(raw))
		out = append(out, raw[:n])
		raw = raw[n:]
	}
	return out
}

// assertStuttered asserts that events are, for each 100-byte segment of
// raw, n copies of it with the given offsets added to its numbers and the
// real segment once at position realAt among them.
func assertStuttered(
	t *testing.T,
	events []event,
	raw []byte,
	n, realAt int,
	seqOffset, ackOffset uint32,
) {
	t.Helper()

	segments := realSegments(raw)
	require.Len(t, events, len(segments)*(n+1), "n copies + 1 real per segment")

	offset := 0
	for k, segment := range segments {
		sends := events[k*(n+1) : (k+1)*(n+1)]
		for i, e := range sends {
			assert.Equal(t, segment, e.payload, "segment %d send %d", k, i)
			if i == realAt {
				assert.False(t, e.fake, "segment %d send %d is the real one", k, i)
				continue
			}
			require.True(t, e.fake, "segment %d send %d is a copy", k, i)
			assert.Equal(t, SeqAck{
				Seq: uint32(1000+offset) + seqOffset,
				Ack: 5000 + ackOffset,
			}, e.seq, "segment %d send %d", k, i)
		}
		offset += len(segment)
	}
}

func TestStutter_CopiesSurroundTheRealSegment(t *testing.T) {
	for _, tc := range []struct {
		name   string
		realAt int
	}{
		{"real first", 0},
		{"real in the middle", 1},
		{"real last", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var drawn []int
			pick := func(n int) int {
				drawn = append(drawn, n)
				return tc.realAt
			}
			events, raw := stutterRunWith(t, SeqAck{Seq: 1000, Ack: 5000}, 0, pick, nil,
				func(o *config.HTTPSOptions) { o.FakeStutter = 2 })

			assertStuttered(t, events, raw, 2, tc.realAt, 0, 0)
			segments := len(realSegments(raw))
			assert.Equal(t, slices.Repeat([]int{3}, segments), drawn,
				"one position among 3 sends per segment")
		})
	}
}

func TestStutter_CopiesIgnoreTheFakePacket(t *testing.T) {
	events, raw := stutterRun(t, func(o *config.HTTPSOptions) {
		o.FakeStutter = 1
		o.FakePacket = []byte{}
	})
	assertStuttered(t, events, raw, 1, 1, 0, 0)
}

func TestStutter_AfterPreflight(t *testing.T) {
	events, raw := stutterRun(t, func(o *config.HTTPSOptions) {
		o.FakePreflight = 1
		o.FakeStutter = 1
	})

	// Preflight: the 300-byte fake split into 100-byte chunks, from 1000.
	for i := range 3 {
		e := events[i]
		require.True(t, e.fake)
		assert.Equal(t, uint32(1000+100*i), e.seq.Seq)
		assert.Equal(t, bytes.Repeat([]byte{0xAB}, 100), e.payload)
	}
	// Then a copy of each real segment before it, with the same TTL.
	assertStuttered(t, events[3:], raw, 1, 1, 0, 0)
	for _, e := range events[3:] {
		if e.fake {
			assert.Equal(t, events[0].ttl, e.ttl)
		}
	}
	assert.NotZero(t, events[0].ttl)
}

func TestStutter_SeqAckOffsets(t *testing.T) {
	t.Run("offsets apply to every copy", func(t *testing.T) {
		events, raw := stutterRun(t, func(o *config.HTTPSOptions) {
			o.FakeStutter = 2
			o.FakeSeqOffset = -10
			o.FakeAckOffset = -1073741824
		})
		assertStuttered(t, events, raw, 2, 2, uint32(1<<32-10), uint32(1<<32-1073741824))
	})

	t.Run("preflight and stutter share the offsets", func(t *testing.T) {
		events, _ := stutterRun(t, func(o *config.HTTPSOptions) {
			o.FakePreflight = 1
			o.FakeStutter = 1
			o.FakeSeqOffset = -10000
		})
		assert.Equal(t, uint32(1000+(1<<32)-10000), events[0].seq.Seq, "preflight")
		assert.Equal(t, uint32(1000+(1<<32)-10000), events[3].seq.Seq, "first copy")
	})
}

func TestStutter_Disabled(t *testing.T) {
	t.Run("zero copies", func(t *testing.T) {
		var drawn int
		pick := func(n int) int { drawn++; return 0 }
		events, raw := stutterRunWith(t, SeqAck{Seq: 1000, Ack: 5000}, 0, pick, nil,
			func(o *config.HTTPSOptions) { o.FakePreflight = 1 })
		segments := len(realSegments(raw))
		require.Len(t, events, 3+segments)
		for _, e := range events[3:] {
			assert.False(t, e.fake)
		}
		assert.Zero(t, drawn, "no position drawn")
	})

	gated := []struct {
		name   string
		hops   uint8
		remote string
		caps   FakeCapability
	}{
		{"local link", 0, "203.0.113.1", FakeCapability{}},
		{"link-scoped destination", 10, "169.254.1.1", FakeCapability{}},
		{
			"cannot fake",
			10,
			"203.0.113.1",
			NewFakeCapability(errors.New("no fakes here"), nil),
		},
		{"ipv6 fakes off", 10, "2001:db8::1", NewFakeCapability(nil, &FakesOffError{
			Family: netutil.FamilyV6, Kind: FakesOffIPv6Disabled, Reason: "off for the test",
		})},
	}
	for _, tc := range gated {
		t.Run(tc.name, func(t *testing.T) {
			log := &eventLog{}
			d := NewTLSDesyncer(
				zerolog.Nop(),
				eventWriter{log: log},
				stubHops{hopLearned: true, hops: tc.hops},
				nil,
				tc.caps,
			)
			opts := tlsOpts(0, 100)
			opts.FakeStutter = 2
			opts.SynAckTimeout = 0
			msg := fakeMsg()
			_, err := d.Desync(
				context.Background(),
				eventConn{newStubConn(tc.remote), log},
				msg,
				opts,
				baseConnOpts(),
			)
			require.NoError(t, err)
			var real []byte
			for _, e := range log.events {
				require.False(t, e.fake)
				real = append(real, e.payload...)
			}
			assert.Equal(t, msg.Raw(), real)
		})
	}
}

func TestStutter_WithDisorder(t *testing.T) {
	events, raw := stutterRun(t, func(o *config.HTTPSOptions) {
		o.FakeStutter = 1
		o.Disorder = true
	})

	// Every real segment, lazy or not, is preceded by its copy, and the
	// real bytes still go out once each, in order.
	assertStuttered(t, events, raw, 1, 1, 0, 0)
}

func TestStutter_WriterError(t *testing.T) {
	for _, tc := range []struct {
		name         string
		realAt       int
		failAt       int
		wantLastFake int // index in the events of the last copy sent
	}{
		// Copies go before each real segment: the 3rd copy, the first
		// one of the second segment, fails.
		{"failure before a real segment", 2, 3, 1},
		// Each real segment goes between its two copies: the 2nd copy,
		// the one after the first segment, fails.
		{"failure after a real segment", 1, 2, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			realAt := func(int) int { return tc.realAt }
			events, raw := stutterRunWith(t, SeqAck{Seq: 1000, Ack: 5000}, tc.failAt,
				realAt, &logs, func(o *config.HTTPSOptions) { o.FakeStutter = 2 })

			// Stutter stops at the failure: the writer would accept later
			// copies, but none is sent. Every real segment is sent.
			var fakes, lastFake int
			var got []byte
			for i, e := range events {
				if e.fake {
					fakes++
					lastFake = i
				} else {
					got = append(got, e.payload...)
				}
			}
			assert.Equal(t, tc.failAt-1, fakes, "only the copies before the failure")
			assert.Equal(t, tc.wantLastFake, lastFake)
			assert.Equal(t, raw, got)
			assert.Equal(t, 1, strings.Count(logs.String(), "failed to send stutter fakes"))
			assert.Contains(t, logs.String(), `"level":"warn"`)
			assert.NotContains(t, logs.String(), "sent stutter fakes")
		})
	}
}

func TestStutter_SeqWrapAround(t *testing.T) {
	start := uint32(0xFFFFFFC0)
	events, raw := stutterRunWith(t, SeqAck{Seq: start, Ack: 5000}, 0, realLast, nil,
		func(o *config.HTTPSOptions) {
			o.FakePreflight = 1
			o.FakeStutter = 1
			o.FakeSeqOffset = -10
		})

	// Preflight: the 300-byte fake in three pieces from start-10.
	for k := range 3 {
		assert.Equal(t, start-10+uint32(100*k), events[k].seq.Seq, "preflight piece %d", k)
	}
	assert.Equal(t, uint32(0x24-10+100), events[2].seq.Seq, "wraps past 2^32")

	// Stutter: each segment's sequence number minus 10.
	rest := events[3:]
	segments := len(realSegments(raw))
	for k := range segments {
		assert.Equal(t, start+uint32(100*k)-10, rest[2*k].seq.Seq, "segment %d", k)
	}
	assert.Equal(t, uint32(0x24-10), rest[2].seq.Seq, "wraps past 2^32")
}

func TestFakeSender_SplitsByMSS(t *testing.T) {
	newSender := func(log *eventLog) *fakeSender {
		return newFakeSender(
			eventWriter{log: log},
			newStubConn("203.0.113.1"),
			8,
			50,
			false,
		)
	}
	pieces := func(events []event) (seqs []uint32, lens []int) {
		for _, e := range events {
			seqs = append(seqs, e.seq.Seq)
			lens = append(lens, len(e.payload))
		}
		return seqs, lens
	}
	segment := make([]byte, 120)
	for i := range segment {
		segment[i] = byte(i)
	}

	t.Run("write", func(t *testing.T) {
		log := &eventLog{}
		n, err := newSender(log).write(
			context.Background(), segment, SeqAck{Seq: 2000, Ack: 5000})
		require.NoError(t, err)
		assert.Equal(t, 120, n)
		seqs, lens := pieces(log.events)
		assert.Equal(t, []uint32{2000, 2050, 2100}, seqs)
		assert.Equal(t, []int{50, 50, 20}, lens)
		var copied []byte
		for _, e := range log.events {
			copied = append(copied, e.payload...)
		}
		assert.Equal(t, segment, copied, "the pieces are the payload's bytes")
	})

	t.Run("writeChunks", func(t *testing.T) {
		log := &eventLog{}
		n, err := newSender(log).writeChunks(
			context.Background(), [][]byte{segment}, SeqAck{Seq: 1000, Ack: 5000})
		require.NoError(t, err)
		assert.Equal(t, 120, n)
		seqs, lens := pieces(log.events)
		assert.Equal(t, []uint32{1000, 1050, 1100}, seqs)
		assert.Equal(t, []int{50, 50, 20}, lens)
	})

	t.Run("short payloads are one packet", func(t *testing.T) {
		log := &eventLog{}
		_, err := newSender(log).write(
			context.Background(), segment[:50], SeqAck{Seq: 2000, Ack: 5000})
		require.NoError(t, err)
		assert.Len(t, log.events, 1)
	})
}

func TestFakeSender_WriteChunks(t *testing.T) {
	chunks := [][]byte{
		bytes.Repeat([]byte{1}, 30),
		bytes.Repeat([]byte{2}, 10),
		bytes.Repeat([]byte{3}, 20),
	}
	newSender := func(log *eventLog, failAt int) *fakeSender {
		var sent int
		return newFakeSender(eventWriter{log: log, failAt: failAt, sent: &sent},
			newStubConn("203.0.113.1"), 8, fallbackMSS, false)
	}

	t.Run("chunks follow each other from seq", func(t *testing.T) {
		log := &eventLog{}
		n, err := newSender(log, 0).writeChunks(
			context.Background(), chunks, SeqAck{Seq: 0xFFFFFFF0, Ack: 5000})
		require.NoError(t, err)
		assert.Equal(t, 60, n)
		require.Len(t, log.events, 3)
		for i, want := range []uint32{0xFFFFFFF0, 0x0E, 0x18} {
			assert.Equal(t, SeqAck{Seq: want, Ack: 5000}, log.events[i].seq, "chunk %d", i)
			assert.Equal(t, chunks[i], log.events[i].payload, "chunk %d", i)
		}
	})

	t.Run("stops at the first failure", func(t *testing.T) {
		log := &eventLog{}
		n, err := newSender(log, 2).writeChunks(
			context.Background(), chunks, SeqAck{Seq: 1000, Ack: 5000})
		require.Error(t, err)
		assert.Equal(t, 30, n, "the bytes written before the failure")
		require.Len(t, log.events, 1, "no chunk after the failing one")
		assert.Equal(t, chunks[0], log.events[0].payload)
	})

	t.Run("no chunks", func(t *testing.T) {
		log := &eventLog{}
		n, err := newSender(log, 0).writeChunks(
			context.Background(), nil, SeqAck{Seq: 1000, Ack: 5000})
		require.NoError(t, err)
		assert.Zero(t, n)
		assert.Empty(t, log.events)
	})
}

func TestConnMSS(t *testing.T) {
	t.Run("fallback when it cannot be read", func(t *testing.T) {
		assert.Equal(t, fallbackMSS, connMSS(newStubConn("203.0.113.1")))
	})

	t.Run("real tcp connection", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		defer func() { _ = ln.Close() }()
		go func() {
			if c, err := ln.Accept(); err == nil {
				defer func() { _ = c.Close() }()
				time.Sleep(100 * time.Millisecond)
			}
		}()

		conn, err := net.Dial("tcp", ln.Addr().String())
		require.NoError(t, err)
		defer func() { _ = conn.Close() }()

		mss := connMSS(conn)
		assert.Positive(t, mss)
		assert.NotEqual(t, fallbackMSS, mss, "read from the socket")
	})
}

func TestFakeSender_BadMD5Sig(t *testing.T) {
	t.Run("every fake carries the option", func(t *testing.T) {
		events, _ := stutterRun(t, func(o *config.HTTPSOptions) {
			o.FakePreflight = 1
			o.FakeStutter = 1
			o.FakeBadMD5Sig = true
		})
		var fakes int
		for _, e := range events {
			if e.fake {
				fakes++
				assert.True(t, e.md5)
			}
		}
		assert.Positive(t, fakes)
	})

	t.Run("off by default", func(t *testing.T) {
		events, _ := stutterRun(t, func(o *config.HTTPSOptions) { o.FakeStutter = 1 })
		for _, e := range events {
			assert.False(t, e.md5)
		}
	})

	t.Run("each piece gets a new digest", func(t *testing.T) {
		log := &eventLog{}
		f := newFakeSender(
			eventWriter{log: log},
			newStubConn("203.0.113.1"),
			8,
			minFakeMSS,
			true,
		)
		_, err := f.write(
			context.Background(), make([]byte, 2*minFakeMSS), SeqAck{Seq: 1, Ack: 2})
		require.NoError(t, err)
		require.Len(t, log.events, 2)
		require.NotNil(t, log.events[0].digest)
		require.NotNil(t, log.events[1].digest)
		assert.NotEqual(t, *log.events[0].digest, *log.events[1].digest)
	})

	t.Run("pieces leave room for the option", func(t *testing.T) {
		assert.Equal(t, fallbackMSS, fakeMSS(newStubConn("203.0.113.1"), false))
		assert.Equal(t, fallbackMSS-inject.MD5SigOptionLen,
			fakeMSS(newStubConn("203.0.113.1"), true))
	})
}
