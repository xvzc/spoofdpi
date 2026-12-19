package desync

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/packetio/inject"
	"github.com/xvzc/spoofdpi/internal/proto"
)

func TestCutPieces(t *testing.T) {
	// Real Client Hello of 300 bytes cut at 120 and 135.
	cutAt120And135 := []int{120, 135}

	tcs := []struct {
		name    string
		fakeLen int
		cuts    []int
		want    [][2]int // [start, end) of each piece
	}{
		{"longer fake", 658, cutAt120And135, [][2]int{{0, 120}, {120, 135}, {135, 658}}},
		{
			"fake as long as the real", 300, cutAt120And135,
			[][2]int{{0, 120}, {120, 135}, {135, 300}},
		},
		{"shorter fake", 200, cutAt120And135, [][2]int{{0, 120}, {120, 135}, {135, 200}}},
		{"fake ends at a cut", 135, cutAt120And135, [][2]int{{0, 120}, {120, 135}}},
		{"fake ends between cuts", 130, cutAt120And135, [][2]int{{0, 120}, {120, 130}}},
		{"fake before the first cut", 100, cutAt120And135, [][2]int{{0, 100}}},
		{"1-byte fake", 1, cutAt120And135, [][2]int{{0, 1}}},
		{"no real cuts", 658, nil, [][2]int{{0, 658}}},
		{"cuts of a shorter real", 658, []int{120}, [][2]int{{0, 120}, {120, 658}}},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			fake := make([]byte, tc.fakeLen)
			for i := range fake {
				fake[i] = byte(i)
			}

			var want [][]byte
			for _, r := range tc.want {
				want = append(want, fake[r[0]:r[1]])
			}
			assert.Equal(t, want, cutPieces(fake, tc.cuts))
		})
	}

	t.Run("empty data has no pieces", func(t *testing.T) {
		assert.Empty(t, cutPieces(nil, cutAt120And135))
	})
}

// sniLastHello returns a Client Hello record whose only extension is the
// SNI sni, so that the server name ends the record.
func sniLastHello(sni string) *proto.TLSClientHello {
	ext := binary.BigEndian.AppendUint16(nil, uint16(len(sni)+3)) // list length
	ext = append(ext, 0)                                          // host_name
	ext = binary.BigEndian.AppendUint16(ext, uint16(len(sni)))
	ext = append(ext, sni...)

	body := []byte{0x03, 0x03}                  // version
	body = append(body, make([]byte, 32)...)    // random
	body = append(body, 0, 0, 2, 0x13, 0x01, 1) // session id, cipher suites
	body = append(body, 0)                      // null compression
	body = binary.BigEndian.AppendUint16(body, uint16(4+len(ext)))
	body = binary.BigEndian.AppendUint16(body, 0) // server_name
	body = binary.BigEndian.AppendUint16(body, uint16(len(ext)))
	body = append(body, ext...)

	hs := append(
		[]byte{0x01, 0},
		binary.BigEndian.AppendUint16(nil, uint16(len(body)))...)
	hs = append(hs, body...)
	rec := append(
		[]byte{0x16, 0x03, 0x01},
		binary.BigEndian.AppendUint16(nil, uint16(len(hs)))...)
	return mustClientHello(append(rec, hs...))
}

// noSNIHello returns a Client Hello without an SNI.
func noSNIHello(t *testing.T) *proto.TLSClientHello {
	t.Helper()
	hello, err := proto.BuildTLSClientHello("1.1.1.1", []tls.CurveID{tls.X25519})
	require.NoError(t, err)
	_, _, ok := hello.SNIOffset()
	require.False(t, ok)
	return hello
}

// mustParseSplit returns the split s, which must be valid.
func mustParseSplit(t *testing.T, s string) config.TLSSplit {
	t.Helper()
	split, err := config.ParseTLSSplit(s)
	require.NoError(t, err)
	return split
}

// splitSeeds is the number of random sources the property tests of the
// split run with.
const splitSeeds = 200

func seedRand(seed int) *rand.Rand {
	return rand.New(rand.NewPCG(uint64(seed), uint64(seed)*0x9e3779b97f4a7c15))
}

// resolvedRange returns the offsets p can be drawn at in hello, as
// planSplit resolves them, and false when p has no anchor in hello.
func resolvedRange(
	hello *proto.TLSClientHello,
	p config.SegmentPlan,
) (lo, hi int, ok bool) {
	start, end, hasSNI := hello.SNIOffset()
	var base int
	switch p.Anchor {
	case config.SegmentAnchorStart:
		base = 0
	case config.SegmentAnchorSNI:
		base = start
	case config.SegmentAnchorMidSNI:
		base = start + (end-start)/2
	case config.SegmentAnchorEndSNI:
		base = end
	case config.SegmentAnchorEnd:
		base = hello.Len()
	}
	if !hasSNI && p.Anchor != config.SegmentAnchorStart &&
		p.Anchor != config.SegmentAnchorEnd {
		return 0, 0, false
	}
	return base + p.Min, base + p.Max, true
}

func TestPlanSplit_Properties(t *testing.T) {
	hellos := map[string]*proto.TLSClientHello{
		"real":     realHello(),
		"no sni":   noSNIHello(t),
		"sni last": sniLastHello("www.example.com"),
	}
	splits := []string{
		"mode=sni",
		"mode=random",
		"mode=none",
		"mode=chunk",
		"mode=chunk:size=1",
		"mode=chunk:size=3..7",
		"mode=chunk:size=35..40",
		"mode=custom:pos=1..3,5..6,7,sni-1..3,sni+1,midsni,endsni-1,endsni+1",
		"mode=custom:pos=0,end,end+1,end-1..10,sni-2..2,midsni-3..3,endsni+0..4,9999",
	}
	for helloName, hello := range hellos {
		raw := hello.Raw()
		n := hello.Len()
		for _, s := range splits {
			split := mustParseSplit(t, s)
			t.Run(helloName+" "+s, func(t *testing.T) {
				for seed := range splitSeeds {
					cuts := planSplit(hello, &split, seedRand(seed))

					for i, at := range cuts {
						require.Greater(t, at, 0, "seed %d", seed)
						require.Less(t, at, n, "seed %d", seed)
						if i > 0 {
							require.Greater(t, at, cuts[i-1], "seed %d: strictly increasing", seed)
						}
					}
					pieces := cutPieces(raw, cuts)
					require.Len(t, pieces, len(cuts)+1, "seed %d", seed)
					require.Equal(t, raw, bytes.Join(pieces, nil), "seed %d", seed)

					switch split.Mode {
					case config.TLSSplitChunk:
						assertChunkPieces(t, pieces, split.ChunkSizes, seed)
					case config.TLSSplitCustom:
						assertCustomCuts(t, hello, split.Positions, cuts, seed)
					case config.TLSSplitNone:
						assert.Empty(t, cuts)
					}
				}
			})
		}
	}
}

// assertChunkPieces asserts that every piece but the last is one of sizes,
// that the first len(sizes) pieces use each size once, and that the order
// of the sizes repeats after them.
func assertChunkPieces(t *testing.T, pieces [][]byte, sizes []int, seed int) {
	t.Helper()
	lens := make([]int, len(pieces))
	for i, p := range pieces {
		lens[i] = len(p)
	}
	full := lens[:len(lens)-1]
	for i, l := range full {
		require.Contains(t, sizes, l, "seed %d piece %d", seed, i)
		if i >= len(sizes) {
			require.Equal(t, lens[i%len(sizes)], l, "seed %d piece %d repeats", seed, i)
		}
	}
	assert.LessOrEqual(
		t,
		lens[len(lens)-1],
		sizes[len(sizes)-1],
		"seed %d last piece",
		seed,
	)
	if len(full) >= len(sizes) {
		first := slices.Clone(full[:len(sizes)])
		slices.Sort(first)
		require.Equal(t, sizes, first, "seed %d: each size once", seed)
	}
}

// assertCustomCuts asserts that every cut lies in the resolved range of a
// plan, and that every plan whose range lies inside hello has a cut in it.
func assertCustomCuts(
	t *testing.T,
	hello *proto.TLSClientHello,
	plans []config.SegmentPlan,
	cuts []int,
	seed int,
) {
	t.Helper()
	for _, at := range cuts {
		inRange := slices.ContainsFunc(plans, func(p config.SegmentPlan) bool {
			lo, hi, ok := resolvedRange(hello, p)
			return ok && lo <= at && at <= hi
		})
		require.True(t, inRange, "seed %d: cut %d in no range", seed, at)
	}
	for _, p := range plans {
		lo, hi, ok := resolvedRange(hello, p)
		if !ok || lo <= 0 || hi >= hello.Len() {
			continue
		}
		has := slices.ContainsFunc(cuts, func(at int) bool { return lo <= at && at <= hi })
		require.True(t, has, "seed %d: no cut in %d..%d of %+v", seed, lo, hi, p)
	}
}

func TestPlanSplit_Modes(t *testing.T) {
	hello := realHello()
	n := hello.Len()
	start, end, ok := hello.SNIOffset()
	require.True(t, ok)

	t.Run("sni cuts at every byte of the server name", func(t *testing.T) {
		split := config.TLSSplit{Mode: config.TLSSplitSNI}
		var want []int
		for at := start; at <= end; at++ {
			want = append(want, at)
		}
		assert.Equal(t, want, planSplit(hello, &split, seededRand()))
	})

	t.Run("random cuts around the set bits of the mask", func(t *testing.T) {
		split := config.TLSSplit{Mode: config.TLSSplitRandom}
		mask := genPatternMask(seededRand())
		cuts := planSplit(hello, &split, seededRand())
		for i := range n {
			if mask&(1<<(i%64)) == 0 {
				continue
			}
			// Each set bit is a 1-byte piece.
			if i > 0 {
				assert.Contains(t, cuts, i, "byte %d", i)
			}
			if i+1 < n {
				assert.Contains(t, cuts, i+1, "byte %d", i)
			}
		}
		assert.Equal(t, 1, cuts[0], "the first byte is a piece")
	})

	t.Run("one chunk size", func(t *testing.T) {
		split := mustParseSplit(t, "mode=chunk:size=100")
		var want []int
		for at := 100; at < n; at += 100 {
			want = append(want, at)
		}
		assert.Equal(t, want, planSplit(hello, &split, seededRand()))
	})

	t.Run("chunk sizes are drawn in a new order per Client Hello", func(t *testing.T) {
		split := mustParseSplit(t, "mode=chunk:size=1..8")
		orders := map[string]bool{}
		for seed := range splitSeeds {
			pieces := cutPieces(hello.Raw(), planSplit(hello, &split, seedRand(seed)))
			orders[fmt.Sprint(lenOf(pieces[:8]))] = true
		}
		assert.Greater(t, len(orders), 1)
		assert.Equal(
			t,
			[]int{1, 2, 3, 4, 5, 6, 7, 8},
			split.ChunkSizes,
			"shared sizes untouched",
		)
	})

	t.Run("custom positions", func(t *testing.T) {
		split := mustParseSplit(t, "mode=custom:pos=10,5,sni,sni+2,endsni-1,end-10,10")
		want := []int{5, 10, start, start + 2, end - 1, n - 10}
		slices.Sort(want)
		assert.Equal(
			t, want, planSplit(hello, &split, seededRand()), "sorted and deduplicated",
		)
	})

	t.Run("custom positions outside the record are dropped", func(t *testing.T) {
		split := mustParseSplit(t, "mode=custom:pos=0,end,end+1,65535,sni-65535")
		assert.Empty(t, planSplit(hello, &split, seededRand()))
	})

	t.Run("none", func(t *testing.T) {
		split := config.TLSSplit{Mode: config.TLSSplitNone}
		assert.Empty(t, planSplit(hello, &split, seededRand()))
	})
}

func lenOf(pieces [][]byte) []int {
	lens := make([]int, len(pieces))
	for i, p := range pieces {
		lens[i] = len(p)
	}
	return lens
}

func TestPlanSplit_Edges(t *testing.T) {
	t.Run("no sni: sni anchors are dropped, numbers and end kept", func(t *testing.T) {
		hello := noSNIHello(t)
		split := mustParseSplit(t, "mode=custom:pos=5,sni,sni+1,midsni,endsni-1,end-10")
		assert.Equal(t, []int{5, hello.Len() - 10}, planSplit(hello, &split, seededRand()))

		sni := config.TLSSplit{Mode: config.TLSSplitSNI}
		assert.Empty(t, planSplit(hello, &sni, seededRand()), "sni mode sends it whole")

		_, pieces, _ := splitHello(hello, &config.DesyncOptions{TLSSplit: sni})
		assert.Equal(t, [][]byte{hello.Raw()}, pieces)
	})

	t.Run("sni at the end of the record", func(t *testing.T) {
		hello := sniLastHello("www.example.com")
		start, end, ok := hello.SNIOffset()
		require.True(t, ok)
		require.Equal(t, hello.Len(), end)

		sni := config.TLSSplit{Mode: config.TLSSplitSNI}
		cuts := planSplit(hello, &sni, seededRand())
		require.Len(t, cuts, end-start, "no cut at the end of the record")
		pieces := cutPieces(hello.Raw(), cuts)
		assert.Equal(t, []byte("m"), pieces[len(pieces)-1])

		custom := mustParseSplit(t, "mode=custom:pos=endsni,endsni-1,end-1")
		assert.Equal(t, []int{end - 1}, planSplit(hello, &custom, seededRand()))
	})

	t.Run("hello shorter than one chunk", func(t *testing.T) {
		hello := sniLastHello("a.example")
		require.Less(t, hello.Len(), 255)
		split := mustParseSplit(t, "mode=chunk:size=255")
		assert.Empty(t, planSplit(hello, &split, seededRand()))
		_, pieces, _ := splitHello(hello, &config.DesyncOptions{TLSSplit: split})
		assert.Equal(t, [][]byte{hello.Raw()}, pieces)
	})

	t.Run("end minus", func(t *testing.T) {
		hello := realHello()
		split := mustParseSplit(t, "mode=custom:pos=end-10")
		cuts := planSplit(hello, &split, seededRand())
		assert.Equal(t, []int{hello.Len() - 10}, cuts)
		pieces := cutPieces(hello.Raw(), cuts)
		assert.Len(t, pieces[1], 10)
	})

	t.Run("midsni rounds down", func(t *testing.T) {
		split := mustParseSplit(t, "mode=custom:pos=midsni")
		for _, tc := range []struct {
			sni  string
			want int // bytes of the server name before the cut
		}{
			{"abcd.example", 6},  // even
			{"abcde.example", 6}, // odd
			{"a", 0},
			{"ab", 1},
		} {
			hello := sniLastHello(tc.sni)
			start, _, _ := hello.SNIOffset()
			assert.Equal(
				t, []int{start + tc.want}, planSplit(hello, &split, seededRand()), tc.sni,
			)
		}
	})
}

// splitHello runs split without logs.
func splitHello(
	hello *proto.TLSClientHello,
	opts *config.DesyncOptions,
) ([]int, [][]byte, []bool) {
	return split(zerolog.Nop(), hello, seededRand(), opts)
}

func TestSplit_Disorder(t *testing.T) {
	opts := tlsOpts(0, 100)
	_, pieces, delayed := splitHello(realHello(), opts)
	require.Greater(t, len(pieces), 1)
	assert.Nil(t, delayed, "nothing delayed without split-disorder")

	opts.TLSSplitDisorder = true
	_, pieces, delayed = splitHello(realHello(), opts)
	require.Len(t, delayed, len(pieces))
	assert.True(t, delayed[0], "the first piece is delayed")
	assert.False(t, delayed[1])
}

func TestPlanDisorder(t *testing.T) {
	t.Run("fewer than two pieces are not delayed", func(t *testing.T) {
		assert.Empty(t, planDisorder(0, seededRand()))
		assert.Equal(t, []bool{false}, planDisorder(1, seededRand()))
	})

	t.Run("every other one of the first ten, from the first", func(t *testing.T) {
		for n := 2; n <= 30; n++ {
			for seed := range splitSeeds {
				delayed := planDisorder(n, seedRand(seed))
				require.Len(t, delayed, n)
				for i := range min(n, 10) {
					require.Equal(t, i%2 == 0, delayed[i], "n %d seed %d piece %d", n, seed, i)
				}
			}
		}
	})

	t.Run("about one in ten after the first ten", func(t *testing.T) {
		const n = 60
		var later, delayed int
		for seed := range splitSeeds {
			for _, d := range planDisorder(n, seedRand(seed))[10:] {
				later++
				if d {
					delayed++
				}
			}
		}
		// 10000 draws: the share is 10% within a few tenths of a percent.
		assert.InDelta(t, 0.10, float64(delayed)/float64(later), 0.03)
	})
}

func TestSendPreflight_SegmentsAndCopies(t *testing.T) {
	w := &recordingWriter{}
	opts := tlsOpts(2, 100)
	f := newTCPFakeSender(w, newStubConn("203.0.113.1"), 8, fallbackMSS, false)
	cuts, _, _ := splitHello(realHello(), opts)

	d := &TLSDesyncer{}
	_, err := d.sendPreflight(
		context.Background(), opts.TLSFakePreflightData, cuts, f,
		TCPFlowCursor{Seq: 1000, Ack: 5000}, opts)
	require.NoError(t, err)

	// The fake is cut where the shorter real record is cut, every 100
	// bytes, and sent whole: the last piece holds the rest of the fake.
	realLen, fakeLen := realHello().Len(), len(opts.TLSFakePreflightData)
	require.Less(t, realLen, fakeLen)
	var wantLens []int
	for at := 100; at < realLen; at += 100 {
		wantLens = append(wantLens, 100)
	}
	wantLens = append(wantLens, fakeLen-100*len(wantLens))
	require.Len(t, w.packets, 2*len(wantLens))
	for c := range 2 {
		want := uint32(1000)
		for i, wantLen := range wantLens {
			p := w.packets[c*len(wantLens)+i]
			assert.Equal(t, want, p.cursor.Seq, "copy %d segment %d", c, i)
			assert.Equal(t, uint32(5000), p.cursor.Ack)
			assert.Len(t, p.payload, wantLen, "copy %d segment %d", c, i)
			want += uint32(len(p.payload))
		}
	}
}

// registeringHops records the registrations for hop-count learning.
type registeringHops struct {
	HopRegistry
	protos []Proto
	addrs  [][]netip.Addr
}

func (h *registeringHops) Register(p Proto, addrs []netip.Addr) {
	h.protos = append(h.protos, p)
	h.addrs = append(h.addrs, addrs)
}

func TestTLSDesyncer_PreparePassiveLearning(t *testing.T) {
	addrs := []netip.Addr{
		netip.MustParseAddr("203.0.113.7"),
		netip.MustParseAddr("2001:db8::1"),
	}

	t.Run("registers the addresses for tcp", func(t *testing.T) {
		hops := &registeringHops{}
		d := NewTLSDesyncer(zerolog.Nop(), nil, hops, nil, nil)

		d.PreparePassiveLearning(addrs)

		assert.Equal(t, []Proto{ProtoTCP}, hops.protos)
		assert.Equal(t, [][]netip.Addr{addrs}, hops.addrs)
	})

	t.Run("no hop registry", func(t *testing.T) {
		d := NewTLSDesyncer(zerolog.Nop(), nil, nil, nil, nil)
		assert.NotPanics(t, func() { d.PreparePassiveLearning(addrs) })
	})

	t.Run("nil desyncer", func(t *testing.T) {
		var d *TLSDesyncer
		assert.NotPanics(t, func() { d.PreparePassiveLearning(addrs) })
	})
}

// writeRecordingConn is a stubConn that records each write.
type writeRecordingConn struct {
	stubConn
	writes [][]byte
}

func (c *writeRecordingConn) Write(b []byte) (int, error) {
	c.writes = append(c.writes, append([]byte(nil), b...))
	return len(b), nil
}

func TestDesync_FakeCapability(t *testing.T) {
	tcs := []struct {
		name      string
		local     string
		remote    string
		wantFakes bool
	}{
		{"ipv4 server", "192.168.1.11", "203.0.113.1", true},
		{"ipv6 server", "2001:db8::2", "2001:db8::1", false},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			w := &recordingWriter{}
			d := NewTLSDesyncer(zerolog.Nop(), w, stubHops{}, nil, testCaps)
			conn := &writeRecordingConn{stubConn: stubConn{
				local:  &net.TCPAddr{IP: net.ParseIP(tc.local), Port: 50000},
				remote: &net.TCPAddr{IP: net.ParseIP(tc.remote), Port: 443},
			}}
			opts := tlsOpts(1, 100)
			opts.TLSSynAckTimeout = 0
			hello := realHello()

			res, err := d.Desync(
				context.Background(),
				conn,
				hello,
				withFakeTTL(opts, baseFakeTTL()),
			)
			require.NoError(t, err)

			if tc.wantFakes {
				assert.NotEmpty(t, w.packets)
			} else {
				assert.Empty(t, w.packets, "the writer is not called")
			}

			// The ClientHello is split either way.
			assert.Equal(t, len(hello.Raw()), res.Written)
			assert.Greater(t, len(conn.writes), 1)
			assert.Equal(t, hello.Raw(), bytes.Join(conn.writes, nil))
		})
	}
}

// Every skipped fake is logged at debug level with its destination and
// the reason, whichever desyncer skips it and however often the reason
// repeats.
func TestDesync_CannotFakeLogsEachSkipAtDebug(t *testing.T) {
	var log bytes.Buffer
	logger := zerolog.New(&log).Level(zerolog.DebugLevel)
	other := stubCapability{v6: errors.New("no route")}
	tlsD := NewTLSDesyncer(logger, &recordingWriter{}, stubHops{}, nil, testCaps)
	udpA := NewUDPDesyncer(logger, &udpWriter{}, stubHops{}, testCaps)
	udpB := NewUDPDesyncer(logger, &udpWriter{}, stubHops{}, other)

	assert.Zero(t, desyncTLS(t, tlsD, "2001:db8::1"))
	assert.Zero(t, desyncUDP(t, udpA, "2001:db8::1"))
	assert.Zero(t, desyncUDP(t, udpB, "2001:db8::1"))
	assert.Zero(t, desyncUDP(t, udpA, "2001:db8::2"))

	var entries []map[string]any
	lines := bufio.NewScanner(&log)
	for lines.Scan() {
		var e map[string]any
		require.NoError(t, json.Unmarshal(lines.Bytes(), &e))
		// Only the skips count: split logs its segments at debug level too.
		if e["message"] == "skipping fake packets" {
			entries = append(entries, e)
		}
	}
	require.NoError(t, lines.Err())
	require.Len(t, entries, 4)
	wantDsts := []string{"2001:db8::1", "2001:db8::1", "2001:db8::1", "2001:db8::2"}
	wantErrs := []string{
		"the IPv6 sender did not open",
		"the IPv6 sender did not open",
		"no route",
		"the IPv6 sender did not open",
	}
	for i, e := range entries {
		assert.Equal(t, "debug", e["level"])
		assert.Equal(t, "skipping fake packets", e["message"])
		assert.Equal(t, wantDsts[i], e["dst"])
		assert.Equal(t, wantErrs[i], e["error"])
	}
}

// TestTLSDesync_FakesPerFamily checks the TLS fake path of each family,
// from the SYN/ACK the sniffer learns to the packets the sender is given:
// the fakes carry the learned sequence numbers and a hop limit from the
// learned hop count, and leave through the sender of their family.
func TestTLSDesync_FakesPerFamily(t *testing.T) {
	for name, addrs := range familyAddrs {
		t.Run(name, func(t *testing.T) {
			local := &net.TCPAddr{IP: net.ParseIP(addrs[0]), Port: 50000}
			remote := &net.TCPAddr{IP: net.ParseIP(addrs[1]), Port: 443}

			hops := newTestHopEstimator()
			cursors := NewTCPFlowCursorStore(time.Minute)
			sniffer := &TCPSniffer{logger: zerolog.Nop(), hops: hops, cursors: cursors}
			senders, v4, v6 := testSenders()
			d := NewTLSDesyncer(
				zerolog.Nop(),
				senders,
				hops,
				cursorSource(cursors, bothFams),
				nil,
			)
			opts := tlsOpts(1, 100)

			d.PreparePassiveLearning(addrsOf(remote.IP))
			sniffer.handleSynAck(
				context.Background(),
				synAck(remote, local, 52, 7000, 1001),
			)

			res, err := d.Desync(
				context.Background(),
				&stubConn{local: local, remote: remote},
				realHello(),
				withFakeTTL(opts, baseFakeTTL()),
			)
			require.NoError(t, err)
			assert.Equal(t, realHello().Len(), res.Written)

			used, unused := familySenders(remote.IP, v4, v6)
			assert.Empty(t, unused.Packets())
			sent := used.Packets()
			require.NotEmpty(t, sent)
			p := sent[0]
			assert.Equal(t, netip.MustParseAddr(addrs[0]), p.Src)
			assert.Equal(t, netip.MustParseAddr(addrs[1]), p.Dst)
			assert.Equal(t, uint8(11), p.HopLimit,
				"12 hops learned from 52 left of 64, minus 1, plus fake-ttl-offset 0")
			assert.True(t, l4ChecksumValid(p))

			pkt := gopacket.NewPacket(p.L4, layers.LayerTypeTCP, gopacket.Default)
			tcp, ok := pkt.Layer(layers.LayerTypeTCP).(*layers.TCP)
			require.True(t, ok)
			assert.Equal(t, uint32(1001), tcp.Seq, "the SYN/ACK's ack")
			assert.Equal(t, uint32(7001), tcp.Ack, "the SYN/ACK's seq plus 1")
		})
	}
}

// TestDesync_SkipsFakesToLinkScoped checks that no fake packets go to a
// link-local or multicast destination of either family, though no hop
// count is learned for it.
func TestDesync_SkipsFakesToLinkScoped(t *testing.T) {
	tcs := []struct {
		name, local, remote string
		wantFakes           bool
	}{
		{"ipv6 link-local", "fe80::11", "fe80::1", false},
		{"ipv6 multicast", "2001:db8::11", "ff02::fb", false},
		{"ipv4 link-local", "169.254.1.11", "169.254.1.1", false},
		{"ipv4 multicast", "192.168.1.11", "224.0.0.251", false},
		{"ipv6 global", "2001:db8::11", "2001:db8:1::1", true},
		{"ipv4 global", "192.168.1.11", "203.0.113.1", true},
	}

	for _, tc := range tcs {
		t.Run("tls/"+tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			w := &recordingWriter{}
			d := NewTLSDesyncer(
				zerolog.New(&logs), w, stubHops{}, nil, nil,
			)
			opts := tlsOpts(1, 100)
			opts.TLSSynAckTimeout = 0
			conn := &stubConn{
				local:  &net.TCPAddr{IP: net.ParseIP(tc.local), Port: 50000},
				remote: &net.TCPAddr{IP: net.ParseIP(tc.remote), Port: 443},
			}

			res, err := d.Desync(
				context.Background(),
				conn,
				realHello(),
				withFakeTTL(opts, baseFakeTTL()),
			)
			require.NoError(t, err)
			assert.Equal(t, realHello().Len(), res.Written, "the real Client Hello is sent")
			assert.Equal(t, tc.wantFakes, len(w.packets) > 0)
		})

		t.Run("udp/"+tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			w := &udpWriter{}
			d := NewUDPDesyncer(
				zerolog.New(&logs),
				w,
				stubHops{},
				nil,
			)
			conn := udpConn{
				local:  &net.UDPAddr{IP: net.ParseIP(tc.local), Port: 50000},
				remote: &net.UDPAddr{IP: net.ParseIP(tc.remote), Port: 443},
			}

			_, err := d.DesyncPlain(
				context.Background(),
				conn,
				withFakeTTL(
					&config.DesyncOptions{
						UDPFakePreflight:     2,
						UDPFakePreflightData: make([]byte, 8),
					},
					baseFakeTTL(),
				),
			)
			require.NoError(t, err)
			assert.Equal(t, tc.wantFakes, w.n > 0)
		})
	}
}

func TestDesync_FakeTTLFromOptions(t *testing.T) {
	for _, tc := range fakeTTLCases {
		t.Run(tc.name, func(t *testing.T) {
			w := &recordingWriter{}
			d := NewTLSDesyncer(zerolog.Nop(), w, tc.hops, nil, nil)
			opts := tlsOpts(1, 100)
			opts.TLSSynAckTimeout = 0

			_, err := d.Desync(
				context.Background(),
				newStubConn("203.0.113.1"),
				realHello(),
				withFakeTTL(opts, tc.fakeTTL),
			)
			require.NoError(t, err)

			require.NotEmpty(t, w.packets)
			for _, p := range w.packets {
				assert.Equal(t, tc.want, p.ttl)
			}
		})
	}
}

// hopEstimatorWith returns an estimator that learned hops for each server over p.
func hopEstimatorWith(p Proto, hops uint8, servers ...string) *HopEstimator {
	estimator := NewHopEstimator()
	for _, s := range servers {
		ip := net.ParseIP(s)
		estimator.Register(p, addrsOf(ip))
		estimator.Learn(p, ip, ttlOf(hops))
	}
	return estimator
}

// desyncTLS runs a TLS desync with one fake to server, and returns the
// number of fake packets sent.
func desyncTLS(t *testing.T, d *TLSDesyncer, server string) int {
	t.Helper()

	w := d.writer.(*recordingWriter)
	before := len(w.packets)
	opts := tlsOpts(1, 100)
	opts.TLSSynAckTimeout = 0
	_, err := d.Desync(
		context.Background(),
		newStubConn(server),
		realHello(),
		withFakeTTL(opts, baseFakeTTL()),
	)
	require.NoError(t, err)
	return len(w.packets) - before
}

// desyncUDP runs a UDP desync with one fake to server, and returns the
// number of fake packets sent.
func desyncUDP(t *testing.T, d *UDPDesyncer, server string) int {
	t.Helper()

	w := d.fakes.writer.(*udpWriter)
	before := w.n
	conn := udpConn{
		local:  &net.UDPAddr{IP: net.ParseIP("192.168.1.11"), Port: 50000},
		remote: &net.UDPAddr{IP: net.ParseIP(server), Port: 443},
	}
	_, err := d.DesyncPlain(
		context.Background(),
		conn,
		withFakeTTL(
			&config.DesyncOptions{UDPFakePreflight: 1, UDPFakePreflightData: make([]byte, 8)},
			baseFakeTTL(),
		),
	)
	require.NoError(t, err)
	return w.n - before
}

// writeRecorder is a net.Conn that records what is written to it.
type writeRecorder struct {
	net.Conn
	written []byte
	writes  int
}

func (c *writeRecorder) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP("192.168.1.11"), Port: 50000}
}

func (c *writeRecorder) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP("203.0.113.7"), Port: 443}
}

func (c *writeRecorder) Write(b []byte) (int, error) {
	c.written = append(c.written, b...)
	c.writes++
	return len(b), nil
}

func TestTLSDesyncer_NilReceiver(t *testing.T) {
	var d *TLSDesyncer
	addrs := []netip.Addr{netip.MustParseAddr("203.0.113.7")}
	raw := realClientHello
	conn := &writeRecorder{}

	assert.NotPanics(t, func() { d.PreparePassiveLearning(addrs) })
	res, err := d.Desync(
		context.Background(),
		conn,
		mustClientHello(raw),
		withFakeTTL(&config.DesyncOptions{}, baseFakeTTL()),
	)
	require.NoError(t, err)
	assert.Equal(t, len(raw), res.Written)
	assert.Equal(t, raw, conn.written)
}

// skipTLSOptions returns options that would split, disorder and send fakes
// if TLSSkip did not override them.
func skipTLSOptions() *config.DesyncOptions {
	return &config.DesyncOptions{
		TLSSkip:              true,
		TLSSplitDisorder:     true,
		TLSFakePreflight:     2,
		TLSFakePreflightData: clientHelloRecord(longerFakeSize),
		TLSSplit: config.TLSSplit{
			Mode:       config.TLSSplitChunk,
			ChunkSizes: []int{3},
		},
	}
}

func TestTLSDesyncer_Skip(t *testing.T) {
	raw := realClientHello

	t.Run("sends the raw message in one write without fakes", func(t *testing.T) {
		w := &recordingWriter{}
		d := NewTLSDesyncer(zerolog.Nop(), w, stubHops{}, nil, nil)
		conn := &writeRecorder{}

		res, err := d.Desync(
			context.Background(),
			conn,
			mustClientHello(raw),
			withFakeTTL(skipTLSOptions(), baseFakeTTL()),
		)

		require.NoError(t, err)
		assert.Equal(t, len(raw), res.Written)
		assert.Equal(t, 1, conn.writes)
		assert.Equal(t, raw, conn.written)
		assert.Empty(t, w.packets)
	})

	t.Run("nil desyncer", func(t *testing.T) {
		var d *TLSDesyncer
		conn := &writeRecorder{}

		res, err := d.Desync(
			context.Background(),
			conn,
			mustClientHello(raw),
			withFakeTTL(skipTLSOptions(), baseFakeTTL()),
		)

		require.NoError(t, err)
		assert.Equal(t, len(raw), res.Written)
		assert.Equal(t, 1, conn.writes)
		assert.Equal(t, raw, conn.written)
	})
}

func TestTLSDesync_LogsCarrySNI(t *testing.T) {
	want := realHello().SNI()
	require.NotEmpty(t, want)

	var log bytes.Buffer
	const server = "203.0.113.7"
	d := NewTLSDesyncer(
		zerolog.New(&log).Level(zerolog.DebugLevel),
		&recordingWriter{},
		hopEstimatorWith(ProtoTCP, 12, server),
		nil,
		nil,
	)
	require.Positive(t, desyncTLS(t, d, server))

	snis := map[string]string{}
	lines := bufio.NewScanner(bytes.NewReader(log.Bytes()))
	for lines.Scan() {
		var entry struct {
			Message string `json:"message"`
			SNI     string `json:"sni"`
		}
		require.NoError(t, json.Unmarshal(lines.Bytes(), &entry))
		snis[entry.Message] = entry.SNI
	}
	require.NoError(t, lines.Err())

	assert.Equal(t, want, snis["sent fake packets"])
	assert.Equal(t, want, snis["segments ready"])
}

func TestSendSegments_AdvancesSeq(t *testing.T) {
	d := NewTLSDesyncer(zerolog.Nop(), nil, nil, nil, nil)
	cursor := &TCPFlowCursor{Seq: 1000, Ack: 5000}

	res, err := d.sendSegments(
		context.Background(),
		zerolog.Nop(),
		newStubConn("203.0.113.1"),
		[][]byte{[]byte("abc"), []byte("defgh")},
		nil,
		nil,
		cursor,
		nil,
		&config.DesyncOptions{},
	)
	require.NoError(t, err)
	assert.Equal(t, TLSDesyncResult{Written: 8, Pieces: 2, Delayed: nil}, res)
	assert.Equal(t, TCPFlowCursor{Seq: 1008, Ack: 5000}, *cursor)
}

func TestSendSegments_RealPos(t *testing.T) {
	pieces := [][]byte{[]byte("abc"), []byte("def")}
	realPos := []int{2, 0}

	log := &eventLog{}
	d := NewTLSDesyncer(zerolog.Nop(), nil, nil, nil, nil)
	conn := eventConn{newStubConn("203.0.113.1"), log}
	cursor := &TCPFlowCursor{Seq: 1000, Ack: 5000}
	fakes := newTCPFakeSender(eventWriter{log: log}, conn, 5, 1400, false)

	res, err := d.sendSegments(
		context.Background(),
		zerolog.Nop(),
		conn,
		pieces,
		nil,
		realPos,
		cursor,
		fakes,
		&config.DesyncOptions{TLSFakeStutter: 2},
	)
	require.NoError(t, err)
	assert.Equal(t, 6, res.Written)

	var order []string
	for _, e := range log.events {
		kind := "real"
		if e.fake {
			kind = "fake"
		}
		order = append(order, kind+":"+string(e.payload))
	}
	assert.Equal(t, []string{
		"fake:abc", "fake:abc", "real:abc",
		"real:def", "fake:def", "fake:def",
	}, order)
}

func TestSendSegments_SegmentConn(t *testing.T) {
	pieces := [][]byte{[]byte("abc"), []byte("def"), []byte("ghi")}
	delayed := []bool{true, false, true}

	t.Run("delayed pieces are bracketed by DelayWrites", func(t *testing.T) {
		d := NewTLSDesyncer(zerolog.Nop(), nil, nil, nil, nil)
		conn := &recordingSegmentConn{stubConn: newStubConn("203.0.113.1")}

		res, err := d.sendSegments(
			context.Background(),
			zerolog.Nop(),
			conn,
			pieces,
			delayed,
			nil,
			nil,
			nil,
			&config.DesyncOptions{},
		)
		require.NoError(t, err)
		assert.Equal(t, TLSDesyncResult{Written: 9, Pieces: 3, Delayed: []int{0, 2}}, res)
		assert.Equal(t, []string{
			"delay:on", "real:abc", "delay:off",
			"real:def",
			"delay:on", "real:ghi", "delay:off",
		}, conn.calls)
		assert.Zero(t, conn.socketReads, "no TTL is read or set")
	})

	t.Run("stutter fakes keep their positions", func(t *testing.T) {
		d := NewTLSDesyncer(zerolog.Nop(), nil, nil, nil, nil)
		conn := &recordingSegmentConn{stubConn: newStubConn("203.0.113.1")}
		fakes := newTCPFakeSender(segmentFakeWriter{conn: conn}, conn, 5, 1400, false)

		res, err := d.sendSegments(
			context.Background(),
			zerolog.Nop(),
			conn,
			pieces[:2],
			delayed[:2],
			[]int{1, 0},
			&TCPFlowCursor{Seq: 1000, Ack: 5000},
			fakes,
			&config.DesyncOptions{TLSFakeStutter: 2},
		)
		require.NoError(t, err)
		assert.Equal(t, []int{0}, res.Delayed)
		assert.Equal(t, []string{
			"fake:abc", "delay:on", "real:abc", "delay:off", "fake:abc",
			"real:def", "fake:def", "fake:def",
		}, conn.calls)
		assert.Zero(t, conn.socketReads, "no TTL is read or set")
	})

	t.Run("DelayWrites error sends in order", func(t *testing.T) {
		var logs bytes.Buffer
		d := NewTLSDesyncer(zerolog.Nop(), nil, nil, nil, nil)
		conn := &recordingSegmentConn{
			stubConn: newStubConn("203.0.113.1"),
			delayErr: errors.New("cannot delay"),
		}

		res, err := d.sendSegments(
			context.Background(),
			zerolog.New(&logs),
			conn,
			pieces,
			delayed,
			nil,
			nil,
			nil,
			&config.DesyncOptions{},
		)
		require.NoError(t, err)
		assert.Equal(t, TLSDesyncResult{Written: 9, Pieces: 3, Delayed: nil}, res)
		assert.Equal(t, []string{
			"delay:on", "real:abc", "real:def", "real:ghi",
		}, conn.calls, "no more delays are tried after the first fails")
		assert.Zero(t, conn.socketReads, "no TTL is read or set")
		assert.Contains(t, logs.String(), "cannot delay")
		assert.Contains(t, logs.String(), `"level":"warn"`)
	})

	t.Run("failed DelayWrites(false) keeps later pieces delayed", func(t *testing.T) {
		var logs bytes.Buffer
		d := NewTLSDesyncer(zerolog.Nop(), nil, nil, nil, nil)
		conn := &recordingSegmentConn{
			stubConn: newStubConn("203.0.113.1"),
			offErr:   errors.New("cannot undelay"),
		}

		res, err := d.sendSegments(
			context.Background(),
			zerolog.New(&logs),
			conn,
			pieces,
			delayed,
			nil,
			nil,
			nil,
			&config.DesyncOptions{},
		)
		require.NoError(t, err)
		assert.Equal(
			t,
			TLSDesyncResult{Written: 9, Pieces: 3, Delayed: []int{0, 1, 2}},
			res,
			"the writes stay delayed, as the socket stays at TTL 1 after a failed restore",
		)
		assert.Equal(t, []string{
			"delay:on", "real:abc", "delay:off", "real:def", "real:ghi",
		}, conn.calls, "no more delays are tried after the failure")
		assert.Zero(t, conn.socketReads, "no TTL is read or set")
		assert.Contains(t, logs.String(), "cannot undelay")
		assert.Contains(t, logs.String(), `"level":"warn"`)
	})
}

func TestPlanStutter(t *testing.T) {
	t.Run("positions among the copies", func(t *testing.T) {
		got := planStutter(200, 3, seededRand())
		require.Len(t, got, 200)
		for _, pos := range got {
			assert.GreaterOrEqual(t, pos, 0)
			assert.LessOrEqual(t, pos, 3)
		}
		assert.Greater(t, len(slices.Compact(slices.Sorted(slices.Values(got)))), 1)
	})

	t.Run("deterministic for a seed", func(t *testing.T) {
		assert.Equal(t, planStutter(20, 4, seededRand()), planStutter(20, 4, seededRand()))
	})

	t.Run("no pieces", func(t *testing.T) {
		assert.Empty(t, planStutter(0, 2, seededRand()))
	})
}

// loopbackConn returns the client side of a TCP connection to a local
// listener that discards what it reads; setting the TTL of one's own socket
// needs no root.
func loopbackConn(t *testing.T) *net.TCPConn {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	return dialAccepted(t, ln)
}

// loopbackConnV6 is loopbackConn on [::1]. It skips the test when the host
// has no IPv6 loopback.
func loopbackConnV6(t *testing.T) *net.TCPConn {
	t.Helper()
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 loopback: %v", err)
	}
	return dialAccepted(t, ln)
}

// dialAccepted returns the client side of a connection to ln, whose server
// side discards what it reads.
func dialAccepted(t *testing.T, ln net.Listener) *net.TCPConn {
	t.Helper()
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		_, _ = io.Copy(io.Discard, c)
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })
	return c.(*net.TCPConn)
}

// socketTTL returns the TTL set on conn's socket.
func socketTTL(t *testing.T, conn *net.TCPConn) int {
	t.Helper()
	ttl, err := netutil.TTL(conn, true)
	require.NoError(t, err)
	return ttl
}

// ttlRecordingConn records the TTL of its socket at each Write.
type ttlRecordingConn struct {
	*net.TCPConn
	ttls []int
}

func (c *ttlRecordingConn) Write(b []byte) (int, error) {
	ttl, err := netutil.TTL(c.TCPConn, true)
	if err != nil {
		return 0, err
	}
	c.ttls = append(c.ttls, ttl)
	return c.TCPConn.Write(b)
}

func TestOriginalTTL(t *testing.T) {
	t.Run("ttl of the socket", func(t *testing.T) {
		conn := loopbackConn(t)
		require.NoError(t, netutil.SetTTL(conn, true, 77))
		assert.Equal(t, 77, originalTTL(zerolog.Nop(), conn, true))
	})

	t.Run("conn without a socket", func(t *testing.T) {
		client, server := net.Pipe()
		defer func() { _ = client.Close(); _ = server.Close() }()
		assert.Equal(t, fallbackTTL, originalTTL(zerolog.Nop(), client, true))
	})
}

func TestTLSDesyncer_Desync_Result(t *testing.T) {
	disorderOpts := func() *config.DesyncOptions {
		opts := tlsOpts(0, 100)
		opts.TLSSplitDisorder = true
		return opts
	}

	t.Run("delayed pieces are those written with TTL 1", func(t *testing.T) {
		// 12 pieces cover both the every-other-piece rule of the first 10
		// and the random choice after them.
		hello := realHello()
		opts := disorderOpts()
		opts.TLSSplit.ChunkSizes = []int{(hello.Len() + 11) / 12}

		d := NewTLSDesyncer(zerolog.Nop(), nil, nil, nil, nil)
		d.newRand = seededRand
		conn := &ttlRecordingConn{TCPConn: loopbackConn(t)}
		// A TTL that is no OS default shows that the socket's own TTL, not
		// a fixed one, is restored.
		const ownTTL = 77
		require.NoError(t, netutil.SetTTL(conn.TCPConn, true, ownTTL))
		res, err := d.Desync(
			context.Background(),
			conn,
			hello,
			withFakeTTL(opts, baseFakeTTL()),
		)
		require.NoError(t, err)
		require.Equal(t, 12, res.Pieces)

		var wantDelayed []int
		for i, ttl := range conn.ttls {
			if ttl == 1 {
				wantDelayed = append(wantDelayed, i)
			} else {
				assert.Equal(t, ownTTL, ttl, "piece %d", i)
			}
		}
		require.Len(t, conn.ttls, res.Pieces)
		assert.NotEmpty(t, wantDelayed)
		assert.Equal(t, wantDelayed, res.Delayed)
		assert.Equal(t, hello.Len(), res.Written)
		assert.Equal(t, ownTTL, socketTTL(t, conn.TCPConn))
	})

	t.Run("ipv6 socket gets its own hop limit back", func(t *testing.T) {
		conn := loopbackConnV6(t)
		before, err := netutil.TTL(conn, false)
		require.NoError(t, err)
		t.Logf("hop limit before: %d", before)

		d := NewTLSDesyncer(zerolog.Nop(), nil, nil, nil, nil)
		d.newRand = seededRand
		res, err := d.Desync(
			context.Background(),
			conn,
			realHello(),
			withFakeTTL(disorderOpts(), baseFakeTTL()),
		)
		require.NoError(t, err)
		require.NotEmpty(t, res.Delayed)
		after, err := netutil.TTL(conn, false)
		require.NoError(t, err)
		assert.Equal(t, before, after)
	})

	t.Run("no disorder", func(t *testing.T) {
		d := NewTLSDesyncer(zerolog.Nop(), nil, nil, nil, nil)
		hello := realHello()
		res, err := d.Desync(
			context.Background(),
			loopbackConn(t),
			hello,
			withFakeTTL(tlsOpts(0, 100), baseFakeTTL()),
		)
		require.NoError(t, err)
		assert.Nil(t, res.Delayed)
		assert.Equal(t, (hello.Len()+99)/100, res.Pieces)
		assert.Equal(t, hello.Len(), res.Written)
	})

	t.Run("TTL cannot be set", func(t *testing.T) {
		d := NewTLSDesyncer(zerolog.Nop(), nil, nil, nil, nil)
		hello := realHello()
		res, err := d.Desync(
			context.Background(),
			newStubConn("203.0.113.1"),
			hello,
			withFakeTTL(disorderOpts(), baseFakeTTL()),
		)
		require.NoError(t, err)
		assert.Nil(t, res.Delayed, "no piece is delayed when the TTL is not set")
		assert.Equal(t, (hello.Len()+99)/100, res.Pieces)
		assert.Equal(t, hello.Len(), res.Written)
	})

	t.Run("skip", func(t *testing.T) {
		d := NewTLSDesyncer(zerolog.Nop(), nil, nil, nil, nil)
		hello := realHello()
		res, err := d.Desync(
			context.Background(),
			&writeRecorder{},
			hello,
			withFakeTTL(skipTLSOptions(), baseFakeTTL()),
		)
		require.NoError(t, err)
		assert.Equal(t, TLSDesyncResult{Written: hello.Len(), Pieces: 1, Delayed: nil}, res)
	})

	t.Run("nil desyncer", func(t *testing.T) {
		var d *TLSDesyncer
		hello := realHello()
		res, err := d.Desync(
			context.Background(),
			&writeRecorder{},
			hello,
			withFakeTTL(disorderOpts(), baseFakeTTL()),
		)
		require.NoError(t, err)
		assert.Equal(t, TLSDesyncResult{Written: hello.Len(), Pieces: 1, Delayed: nil}, res)
	})
}

func TestDesync_UsesLearnedCursorWithOffsets(t *testing.T) {
	w := &recordingWriter{}
	cursors := NewTCPFlowCursorStore(time.Minute)
	d := NewTLSDesyncer(
		zerolog.Nop(),
		w,
		stubHops{},
		cursorSource(cursors, ipv4Only),
		nil,
	)
	conn := newStubConn("203.0.113.1")
	cursors.Put(
		TCPFlowCursorKey(conn.local, conn.remote),
		TCPFlowCursor{Seq: 20000, Ack: 30000},
	)

	opts := tlsOpts(1, 100)
	opts.TLSFakeSeqOffset = -10000
	opts.TLSFakeAckOffset = 66000

	_, err := d.Desync(
		context.Background(),
		conn,
		realHello(),
		withFakeTTL(opts, baseFakeTTL()),
	)
	require.NoError(t, err)

	require.NotEmpty(t, w.packets)
	assert.Equal(t, TCPFlowCursor{Seq: 10000, Ack: 96000}, w.packets[0].cursor)
}

func TestDesync_UnlearnedFakeSegmentsLineUp(t *testing.T) {
	w := &recordingWriter{}
	d := NewTLSDesyncer(
		zerolog.Nop(),
		w,
		stubHops{},
		cursorSource(NewTCPFlowCursorStore(time.Minute), ipv4Only),
		nil,
	)
	opts := tlsOpts(1, 100)
	opts.TLSSynAckTimeout = 0

	_, err := d.Desync(
		context.Background(),
		newStubConn("203.0.113.1"),
		realHello(),
		withFakeTTL(opts, baseFakeTTL()),
	)
	require.NoError(t, err)

	require.Greater(t, len(w.packets), 1)
	for i := 1; i < len(w.packets); i++ {
		prev, cur := w.packets[i-1], w.packets[i]
		assert.Equal(t, prev.cursor.Seq+uint32(len(prev.payload)), cur.cursor.Seq,
			"segments of one fake are contiguous even with random numbers")
		assert.Equal(t, prev.cursor.Ack, cur.cursor.Ack)
	}
}

// TestDesync_WaitRules checks when Desync waits for the SYN/ACK. Nothing is
// ever learned here, so a wait always runs until SynAckTimeout.
func TestDesync_WaitRules(t *testing.T) {
	const timeout = 500 * time.Millisecond

	tcs := []struct {
		name       string
		remote     string
		fams       netutil.FamilySet
		fakeCount  uint8
		hopLearned bool
		timeout    time.Duration
		wantWait   bool
	}{
		{"waits", "203.0.113.1", ipv4Only, 1, false, timeout, true},
		{
			"waits even once the hop is learned",
			"203.0.113.1",
			ipv4Only,
			1,
			true,
			timeout,
			true,
		},
		{"timeout 0 does not wait", "203.0.113.1", ipv4Only, 1, false, 0, false},
		{"private server waits", "192.168.1.1", ipv4Only, 1, false, timeout, true},
		{
			"unlearned ipv6 server does not wait",
			"2001:db8::1",
			ipv4Only,
			1,
			false,
			timeout,
			false,
		},
		{"learned ipv6 server waits", "2001:db8::1", bothFams, 1, false, timeout, true},
		{
			"unlearned ipv4 server does not wait",
			"203.0.113.1",
			ipv6Only,
			1,
			false,
			timeout,
			false,
		},
		{"no fakes, no wait", "203.0.113.1", ipv4Only, 0, false, timeout, false},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			d := NewTLSDesyncer(
				zerolog.Nop(),
				&recordingWriter{},
				stubHops{hopLearned: tc.hopLearned},
				cursorSource(NewTCPFlowCursorStore(time.Minute), tc.fams),
				nil,
			)
			opts := tlsOpts(tc.fakeCount, 100)
			opts.TLSSynAckTimeout = tc.timeout

			start := time.Now()
			_, err := d.Desync(
				context.Background(),
				newStubConn(tc.remote),
				realHello(),
				withFakeTTL(opts, baseFakeTTL()),
			)
			require.NoError(t, err)
			elapsed := time.Since(start)

			if tc.wantWait {
				assert.GreaterOrEqual(t, elapsed, timeout-20*time.Millisecond)
			} else {
				assert.Less(t, elapsed, timeout/2)
			}
		})
	}
}

func TestDesync_SkipsFakesOnLocalLink(t *testing.T) {
	tcs := []struct {
		name      string
		hops      stubHops
		wantFakes bool
	}{
		{"server on the local link", stubHops{hopLearned: true, hops: 0}, false},
		{"server one hop away", stubHops{hopLearned: true, hops: 1}, true},
		{"hop count not learned", stubHops{}, true},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			w := &recordingWriter{}
			d := NewTLSDesyncer(zerolog.Nop(), w, tc.hops, nil, nil)
			opts := tlsOpts(1, 100)
			opts.TLSSynAckTimeout = 0

			res, err := d.Desync(
				context.Background(),
				newStubConn("192.168.1.20"),
				realHello(),
				withFakeTTL(opts, baseFakeTTL()),
			)
			require.NoError(t, err)
			assert.Equal(
				t,
				realHello().Len(),
				res.Written,
				"the real Client Hello is still sent",
			)
			assert.Equal(t, tc.wantFakes, len(w.packets) > 0)
		})
	}
}

func TestPreflight_CutLikeTheRealClientHello(t *testing.T) {
	fakeData := clientHelloRecord(longerFakeSize)
	for _, split := range []string{
		"mode=sni",
		"mode=random",
		"mode=chunk:size=20..40",
		"mode=custom:pos=1..3,sni-1..3,midsni,end-10",
	} {
		for _, disorder := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s disorder=%v", split, disorder), func(t *testing.T) {
				events, raw := stutterRun(t, func(o *config.DesyncOptions) {
					o.TLSSplit = mustParseSplit(t, split)
					o.TLSSplitDisorder = disorder
					o.TLSFakePreflight = 1
					o.TLSFakePreflightData = fakeData
				})

				// The fake goes first, whole and in order, from the real
				// start, then the real segments.
				var fakeCuts, realCuts []int
				var fake, real []byte
				for _, e := range events {
					if e.fake {
						require.Empty(t, real, "every fake precedes the real data")
						require.Equal(t, uint32(1000+len(fake)), e.cursor.Seq)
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
				require.Equal(t, fakeData, fake)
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
	events, _ := stutterRun(t, func(o *config.DesyncOptions) {
		o.TLSFakePreflight = 1
		o.TLSFakePreflightData = bytes.Repeat([]byte{0xAB}, 250)
	})

	var lens []int
	for _, e := range events {
		if e.fake {
			lens = append(lens, len(e.payload))
		}
	}
	assert.Equal(t, []int{100, 100, 50}, lens, "chunk:100 cuts at 100 and 200")
}

// safeSNIRun runs Desync as stutterRun does, with hello as the real Client
// Hello, safeSNI as the safe SNI and no fake preflight data, and returns the
// fakes and the real writes apart, with the logs.
func safeSNIRun(
	t *testing.T,
	hello *proto.TLSClientHello,
	safeSNI string,
	mutate func(*config.DesyncOptions),
) (fakes, reals []event, logs string) {
	t.Helper()
	var buf bytes.Buffer
	events, _ := desyncRun(
		t,
		TCPFlowCursor{Seq: 1000, Ack: 5000},
		0,
		realLast,
		&buf,
		hello,
		safeSNI,
		func(o *config.DesyncOptions) {
			o.TLSFakePreflightData = nil
			mutate(o)
		},
	)
	for _, e := range events {
		if e.fake {
			require.Empty(t, reals, "every fake precedes the real data")
			fakes = append(fakes, e)
		} else if len(e.payload) > 0 {
			reals = append(reals, e)
		}
	}
	return fakes, reals, buf.String()
}

// payloadLens returns the payload lengths of events.
func payloadLens(events []event) []int {
	lens := make([]int, 0, len(events))
	for _, e := range events {
		lens = append(lens, len(e.payload))
	}
	return lens
}

// joinPayloads returns the payloads of events, one after the other.
func joinPayloads(events []event) []byte {
	var b []byte
	for _, e := range events {
		b = append(b, e.payload...)
	}
	return b
}

// requireClientHelloFor asserts that raw is one TLS record holding a Client
// Hello for sni.
func requireClientHelloFor(t *testing.T, raw []byte, sni string) {
	t.Helper()
	msg, err := proto.ReadTLSMessage(bytes.NewReader(raw))
	require.NoError(t, err)
	hello, err := proto.ParseTLSClientHello(msg)
	require.NoError(t, err)
	require.Equal(t, len(raw), hello.Len())
	assert.Equal(t, sni, hello.SNI())
}

func TestPreflight_SafeSNIFakeWithoutData(t *testing.T) {
	const safeSNI = "www.google.com"
	hello := realHello()
	fakes, reals, logs := safeSNIRun(t, hello, safeSNI, func(o *config.DesyncOptions) {
		o.TLSFakePreflight = 2
	})

	raw := hello.Raw()
	require.Equal(t, raw, joinPayloads(reals), "the real Client Hello is sent")
	realLens := payloadLens(reals)
	require.Len(t, fakes, 2*len(realLens))

	first, second := fakes[:len(realLens)], fakes[len(realLens):]
	for _, copyOf := range [][]event{first, second} {
		assert.Equal(t, realLens, payloadLens(copyOf), "cut like the real segments")
		offset := 0
		for _, e := range copyOf {
			assert.Equal(t, uint32(1000+offset), e.cursor.Seq, "from the real cursor")
			offset += len(e.payload)
		}
	}
	fake := joinPayloads(first)
	require.Len(t, fake, len(raw), "padded to the length of the real one")
	assert.Equal(t, fake, joinPayloads(second), "every copy sends the same bytes")
	requireClientHelloFor(t, fake, safeSNI)

	assert.Contains(t, logs, `"fake_sni":"www.google.com"`)
	assert.Contains(t, logs, fmt.Sprintf(`"fake_len":%d`, len(raw)))
}

// A real Client Hello shorter than the unpadded fake gets the unpadded fake,
// cut at the real cuts, so that its last piece is longer.
func TestPreflight_SafeSNIFakeLongerThanTheReal(t *testing.T) {
	const safeSNI = "www.google.com"
	short, err := proto.NewTLSFakeClientHello("a.io", 0)
	require.NoError(t, err)
	unpadded, err := proto.NewTLSFakeClientHello(safeSNI, 0)
	require.NoError(t, err)
	require.Less(t, len(short), len(unpadded))

	fakes, reals, _ := safeSNIRun(
		t,
		mustClientHello(short),
		safeSNI,
		func(o *config.DesyncOptions) {
			o.TLSFakePreflight = 1
		},
	)

	require.Equal(t, short, joinPayloads(reals))
	realLens := payloadLens(reals)
	fakeLens := payloadLens(fakes)
	require.Len(t, fakeLens, len(realLens))
	last := len(realLens) - 1
	assert.Equal(t, realLens[:last], fakeLens[:last])
	assert.Equal(t, realLens[last]+len(unpadded)-len(short), fakeLens[last])

	fake := joinPayloads(fakes)
	assert.Len(t, fake, len(unpadded), "not padded")
	requireClientHelloFor(t, fake, safeSNI)
}

func TestPreflight_SafeSNIFakeIgnoresDisorder(t *testing.T) {
	const safeSNI = "www.google.com"
	fakes, reals, _ := safeSNIRun(t, realHello(), safeSNI, func(o *config.DesyncOptions) {
		o.TLSFakePreflight = 1
		o.TLSSplitDisorder = true
	})

	require.Equal(t, realHello().Raw(), joinPayloads(reals))
	require.Len(t, fakes, len(reals))
	offset := 0
	for i, e := range fakes {
		assert.Equal(t, uint32(1000+offset), e.cursor.Seq, "piece %d in order", i)
		offset += len(e.payload)
	}
	requireClientHelloFor(t, joinPayloads(fakes), safeSNI)
}

func TestPreflight_InvalidSafeSNISendsNoFake(t *testing.T) {
	for _, safeSNI := range []string{"", "192.0.2.1"} {
		t.Run(fmt.Sprintf("safe-sni=%q", safeSNI), func(t *testing.T) {
			fakes, reals, logs := safeSNIRun(
				t,
				realHello(),
				safeSNI,
				func(o *config.DesyncOptions) {
					o.TLSFakePreflight = 2
				},
			)

			assert.Empty(t, fakes)
			assert.Equal(
				t,
				realHello().Raw(),
				joinPayloads(reals),
				"the real Client Hello is sent",
			)
			assert.Contains(t, logs, "failed to send fake packets")
		})
	}
}

// event is a packet put on the wire: a crafted fake, or a real write.
type event struct {
	fake    bool
	cursor  TCPFlowCursor                 // fakes only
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
		cursor:  TCPFlowCursor{Seq: seg.Seq, Ack: seg.Ack},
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

// seededRand returns a fixed random source, for tests that do not depend on
// the choices drawn from it.
func seededRand() *rand.Rand { return rand.New(rand.NewPCG(1, 2)) }

// pinnedSource is a rand.Source whose every draw is one that makes
// rand.Rand.IntN(n) return pick(n); it pins where the real segment of a
// stuttered one goes.
type pinnedSource struct {
	n    int
	pick func(n int) int
	// jitter varies the bits of a draw that IntN(n) ignores. The split is
	// planned from the same source with other bounds, and rand.Rand draws
	// again, forever, while a draw it rejects for a bound does not change.
	jitter rand.PCG
}

func (s *pinnedSource) Uint64() uint64 {
	k := uint64(s.pick(s.n))
	j := s.jitter.Uint64()
	if s.n&(s.n-1) == 0 {
		// IntN masks the low bits of a power of two.
		return j&^uint64(s.n-1) | k
	}
	// IntN scales the draw to [0, n): the middle half of the k-th bucket.
	bucket := math.MaxUint64 / uint64(s.n)
	return k*bucket + bucket/4 + j%(bucket/2)
}

// realLast puts the real segment after all of its copies.
func realLast(n int) int { return n - 1 }

// TestPinnedSource guards the stutter tests: pinnedSource relies on how
// rand.Rand.IntN maps a draw to [0, n), so it fails here first, not as a
// confusing order mismatch, if that mapping changes.
func TestPinnedSource(t *testing.T) {
	for n := 2; n <= 8; n++ {
		for k := range n {
			r := rand.New(&pinnedSource{n: n, pick: func(int) int { return k }})
			assert.Equal(t, k, r.IntN(n), "n=%d k=%d", n, k)
		}
	}

	// Draws for other bounds, such as a shuffle of chunk sizes or a custom
	// range, must still end while the stutter position is pinned.
	r := rand.New(&pinnedSource{n: 3, pick: realLast})
	for range 100 {
		assert.Less(t, r.IntN(7), 7)
	}
	s := make([]int, 21)
	r.Shuffle(len(s), func(i, j int) { s[i], s[j] = s[j], s[i] })
	assert.Equal(t, 2, r.IntN(3))
}

// stutterRun runs Desync over the built-in Client Hello split into
// 100-byte chunks, with the real numbers learned as {1000, 5000}, a
// 300-byte fake packet of 0xAB, and each real segment sent after its
// copies.
func stutterRun(t *testing.T, mutate func(*config.DesyncOptions)) ([]event, []byte) {
	t.Helper()
	return stutterRunWith(
		t,
		TCPFlowCursor{Seq: 1000, Ack: 5000},
		0,
		realLast,
		nil,
		mutate,
	)
}

// stutterRunWith is stutterRun with the learned numbers, the writer's
// failAt and the position of each real segment among its sends given. If
// logs is not nil, the desyncer logs to it.
func stutterRunWith(
	t *testing.T,
	real TCPFlowCursor,
	failAt int,
	realPosition func(n int) int,
	logs *bytes.Buffer,
	mutate func(*config.DesyncOptions),
) ([]event, []byte) {
	t.Helper()
	return desyncRun(t, real, failAt, realPosition, logs, realHello(), "", mutate)
}

// desyncRun is stutterRunWith with hello as the real Client Hello and safeSNI
// as the safe SNI given.
func desyncRun(
	t *testing.T,
	real TCPFlowCursor,
	failAt int,
	realPosition func(n int) int,
	logs *bytes.Buffer,
	hello *proto.TLSClientHello,
	safeSNI string,
	mutate func(*config.DesyncOptions),
) ([]event, []byte) {
	t.Helper()

	logger := zerolog.Nop()
	if logs != nil {
		logger = zerolog.New(logs)
	}
	log := &eventLog{}
	var sent int
	cursors := NewTCPFlowCursorStore(time.Minute)
	d := NewTLSDesyncer(
		logger,
		eventWriter{log: log, failAt: failAt, sent: &sent},
		stubHops{hopLearned: true, hops: 10},
		cursorSource(cursors, ipv4Only),
		nil,
	)
	sc := newStubConn("203.0.113.1")
	cursors.Put(TCPFlowCursorKey(sc.local, sc.remote), real)

	opts := tlsOpts(0, 100)
	opts.TLSFakePreflightData = bytes.Repeat([]byte{0xAB}, 300)
	opts.SafeSNI = safeSNI
	mutate(opts)
	d.newRand = func() *rand.Rand {
		return rand.New(&pinnedSource{n: int(opts.TLSFakeStutter) + 1, pick: realPosition})
	}

	_, err := d.Desync(
		context.Background(),
		eventConn{sc, log},
		hello,
		withFakeTTL(opts, baseFakeTTL()),
	)
	require.NoError(t, err)

	return log.events, hello.Raw()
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
			assert.Equal(t, TCPFlowCursor{
				Seq: uint32(1000+offset) + seqOffset,
				Ack: 5000 + ackOffset,
			}, e.cursor, "segment %d send %d", k, i)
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
			events, raw := stutterRunWith(
				t,
				TCPFlowCursor{Seq: 1000, Ack: 5000},
				0,
				pick,
				nil,
				func(o *config.DesyncOptions) { o.TLSFakeStutter = 2 },
			)

			assertStuttered(t, events, raw, 2, tc.realAt, 0, 0)
			segments := len(realSegments(raw))
			assert.Equal(t, slices.Repeat([]int{3}, segments), drawn,
				"one position among 3 sends per segment")
		})
	}
}

func TestStutter_CopiesIgnoreTheFakePreflightData(t *testing.T) {
	events, raw := stutterRun(t, func(o *config.DesyncOptions) {
		o.TLSFakeStutter = 1
		o.TLSFakePreflightData = []byte{}
	})
	assertStuttered(t, events, raw, 1, 1, 0, 0)
}

func TestStutter_AfterPreflight(t *testing.T) {
	events, raw := stutterRun(t, func(o *config.DesyncOptions) {
		o.TLSFakePreflight = 1
		o.TLSFakeStutter = 1
	})

	// Preflight: the 300-byte fake split into 100-byte chunks, from 1000.
	for i := range 3 {
		e := events[i]
		require.True(t, e.fake)
		assert.Equal(t, uint32(1000+100*i), e.cursor.Seq)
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

func TestStutter_CursorOffsets(t *testing.T) {
	t.Run("offsets apply to every copy", func(t *testing.T) {
		events, raw := stutterRun(t, func(o *config.DesyncOptions) {
			o.TLSFakeStutter = 2
			o.TLSFakeSeqOffset = -10
			o.TLSFakeAckOffset = -1073741824
		})
		assertStuttered(t, events, raw, 2, 2, uint32(1<<32-10), uint32(1<<32-1073741824))
	})

	t.Run("preflight and stutter share the offsets", func(t *testing.T) {
		events, _ := stutterRun(t, func(o *config.DesyncOptions) {
			o.TLSFakePreflight = 1
			o.TLSFakeStutter = 1
			o.TLSFakeSeqOffset = -10000
		})
		assert.Equal(t, uint32(1000+(1<<32)-10000), events[0].cursor.Seq, "preflight")
		assert.Equal(t, uint32(1000+(1<<32)-10000), events[3].cursor.Seq, "first copy")
	})
}

func TestStutter_Disabled(t *testing.T) {
	t.Run("zero copies", func(t *testing.T) {
		var drawn int
		pick := func(n int) int { drawn++; return 0 }
		events, raw := stutterRunWith(t, TCPFlowCursor{Seq: 1000, Ack: 5000}, 0, pick, nil,
			func(o *config.DesyncOptions) { o.TLSFakePreflight = 1 })
		segments := len(realSegments(raw))
		require.Len(t, events, 3+segments)
		for _, e := range events[3:] {
			assert.False(t, e.fake)
		}
		assert.Zero(t, drawn, "no position drawn")
	})

	gated := []struct {
		name    string
		hops    uint8
		remote  string
		caps    FakeCapability
		wantMsg string
		wantErr string
	}{
		{
			"local link",
			0,
			"203.0.113.1",
			nil,
			"server is on the local link, skipping fake packets",
			"",
		},
		{
			"link-scoped destination",
			10,
			"169.254.1.1",
			nil,
			"link-local or multicast destination, skipping fake packets", "",
		},
		{
			"cannot fake",
			10,
			"203.0.113.1",
			stubCapability{v4: errors.New("no fakes here")},
			"skipping fake packets", "no fakes here",
		},
		{
			"ipv6 fakes off",
			10,
			"2001:db8::1",
			stubCapability{v6: errors.New("off for the test")},
			"skipping fake packets", "off for the test",
		},
	}
	for _, tc := range gated {
		t.Run(tc.name, func(t *testing.T) {
			log := &eventLog{}
			var logs bytes.Buffer
			d := NewTLSDesyncer(
				zerolog.New(&logs),
				eventWriter{log: log},
				stubHops{hopLearned: true, hops: tc.hops},
				nil,
				tc.caps,
			)
			opts := tlsOpts(0, 100)
			opts.TLSFakeStutter = 2
			opts.TLSSynAckTimeout = 0
			hello := realHello()
			_, err := d.Desync(
				context.Background(),
				eventConn{newStubConn(tc.remote), log},
				hello,
				withFakeTTL(opts, baseFakeTTL()),
			)
			require.NoError(t, err)
			var real []byte
			for _, e := range log.events {
				require.False(t, e.fake)
				real = append(real, e.payload...)
			}
			assert.Equal(t, hello.Raw(), real)
			requireSkipLog(t, &logs, tc.remote, tc.wantMsg, tc.wantErr)
		})
	}
}

func TestStutter_WithDisorder(t *testing.T) {
	events, raw := stutterRun(t, func(o *config.DesyncOptions) {
		o.TLSFakeStutter = 1
		o.TLSSplitDisorder = true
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
			events, raw := stutterRunWith(t, TCPFlowCursor{Seq: 1000, Ack: 5000}, tc.failAt,
				realAt, &logs, func(o *config.DesyncOptions) { o.TLSFakeStutter = 2 })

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
	events, raw := stutterRunWith(
		t,
		TCPFlowCursor{Seq: start, Ack: 5000},
		0,
		realLast,
		nil,
		func(o *config.DesyncOptions) {
			o.TLSFakePreflight = 1
			o.TLSFakeStutter = 1
			o.TLSFakeSeqOffset = -10
		},
	)

	// Preflight: the 300-byte fake in three pieces from start-10.
	for k := range 3 {
		assert.Equal(
			t,
			start-10+uint32(100*k),
			events[k].cursor.Seq,
			"preflight piece %d",
			k,
		)
	}
	assert.Equal(t, uint32(0x24-10+100), events[2].cursor.Seq, "wraps past 2^32")

	// Stutter: each segment's sequence number minus 10.
	rest := events[3:]
	segments := len(realSegments(raw))
	for k := range segments {
		assert.Equal(t, start+uint32(100*k)-10, rest[2*k].cursor.Seq, "segment %d", k)
	}
	assert.Equal(t, uint32(0x24-10), rest[2].cursor.Seq, "wraps past 2^32")
}

// TestDesync_ConcurrentUse checks that the desyncer shared by all connections
// runs Desync in parallel; under -race, a random source shared between
// the calls fails it.
func TestDesync_ConcurrentUse(t *testing.T) {
	d := NewTLSDesyncer(zerolog.Nop(), nil, nil, nil, nil)
	hello := realHello()

	var wg sync.WaitGroup
	for _, s := range []string{
		"mode=random",
		"mode=chunk:size=20..40",
		"mode=custom:pos=5..15,sni-3..3",
	} {
		split := mustParseSplit(t, s)
		for range 8 {
			wg.Go(func() {
				opts := tlsOpts(0, 100)
				opts.TLSSplit = split
				opts.TLSSplitDisorder = true
				res, err := d.Desync(
					context.Background(),
					newStubConn("203.0.113.1"),
					hello,
					withFakeTTL(opts, baseFakeTTL()),
				)
				assert.NoError(t, err)
				assert.Equal(t, hello.Len(), res.Written)
			})
		}
	}
	wg.Wait()
}
