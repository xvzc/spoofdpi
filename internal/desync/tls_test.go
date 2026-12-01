package desync

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/proto"
)

func TestApplyCuts(t *testing.T) {
	// Real Client Hello of 300 bytes cut at 120 and 135.
	cutAt120And135 := []cut{{at: 120}, {at: 135}}

	tcs := []struct {
		name    string
		fakeLen int
		cuts    []cut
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
		{"empty fake", 0, cutAt120And135, nil},
		{"no real cuts", 658, nil, [][2]int{{0, 658}}},
		{
			"real end is no cut", 658, mustChunkCuts(t, 135, 120),
			[][2]int{{0, 120}, {120, 658}},
		},
		{
			"repeated cuts", 658,
			[]cut{{at: 0}, {at: 120}, {at: 120}, {at: 135}, {at: 135}},
			[][2]int{{0, 120}, {120, 135}, {135, 658}},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			fake := make([]byte, tc.fakeLen)
			for i := range fake {
				fake[i] = byte(i)
			}

			var want []Segment
			for _, r := range tc.want {
				want = append(want, Segment{Packet: fake[r[0]:r[1]]})
			}
			assert.Equal(t, want, applyCuts(fake, tc.cuts))
		})
	}

	t.Run("lazy flags the segment a cut starts", func(t *testing.T) {
		data := make([]byte, 10)
		got := applyCuts(data, []cut{{at: 0, lazy: true}, {at: 3}, {at: 7, lazy: true}})
		assert.Equal(t, []Segment{
			{Packet: data[:3], Lazy: true},
			{Packet: data[3:7]},
			{Packet: data[7:], Lazy: true},
		}, got)
	})

	t.Run("data before the first cut is not lazy", func(t *testing.T) {
		data := make([]byte, 10)
		got := applyCuts(data, []cut{{at: 4, lazy: true}})
		assert.Equal(t, []Segment{
			{Packet: data[:4]},
			{Packet: data[4:], Lazy: true},
		}, got)
	})
}

// mustChunkCuts returns the cuts of n bytes into chunks of size bytes.
func mustChunkCuts(t *testing.T, n, size int) []cut {
	t.Helper()
	cuts, err := chunkCuts(n, size, false)
	require.NoError(t, err)
	return cuts
}

func TestCustomCuts(t *testing.T) {
	// Using the FakeClientHello from config/types.go

	fakeRaw := []byte(config.FakeClientHello)

	customSegments := func(raw []byte, plans []config.SegmentPlan) ([]Segment, error) {
		cuts, err := customCuts(raw, plans)
		if err != nil {
			return nil, err
		}
		return applyCuts(raw, cuts), nil
	}

	// We know where SNI is in FakeClientHello.
	// Let's verify SNI offset first to write correct assertions.
	sniStart, _, _ := proto.SNIOffset(fakeRaw)
	t.Run("cut head", func(t *testing.T) {
		plans := []config.SegmentPlan{
			{
				From: config.SegmentFromHead,
				At:   5,
			},
		}

		chunks, err := customSegments(fakeRaw, plans)
		assert.NoError(t, err)
		assert.Len(t, chunks, 2)
		assert.Equal(t, fakeRaw[:5], chunks[0].Packet)
		assert.Equal(t, fakeRaw[5:], chunks[1].Packet)
		assert.False(t, chunks[0].Lazy)
		assert.False(t, chunks[1].Lazy)
	})

	t.Run("cut head lazy", func(t *testing.T) {
		plans := []config.SegmentPlan{
			{
				From: config.SegmentFromHead,
				At:   5,
				Lazy: true,
			},
		}

		chunks, err := customSegments(fakeRaw, plans)
		assert.NoError(t, err)
		assert.Len(t, chunks, 2)
		assert.Equal(t, fakeRaw[:5], chunks[0].Packet)
		assert.True(t, chunks[0].Lazy)
		assert.Equal(t, fakeRaw[5:], chunks[1].Packet)
		assert.False(t, chunks[1].Lazy) // Remainder is not lazy by default
	})

	t.Run("cut head multiple", func(t *testing.T) {
		plans := []config.SegmentPlan{
			{
				From: config.SegmentFromHead,
				At:   5,
			},
			{
				From: config.SegmentFromHead,
				At:   10,
			},
		}

		chunks, err := customSegments(fakeRaw, plans)
		assert.NoError(t, err)
		assert.Len(t, chunks, 3)
		assert.Equal(t, fakeRaw[:5], chunks[0].Packet)
		assert.Equal(t, fakeRaw[5:10], chunks[1].Packet)
		assert.Equal(t, fakeRaw[10:], chunks[2].Packet)
	})

	t.Run("cut sni", func(t *testing.T) {
		if sniStart == 0 {
			t.Skip("SNI not found in fake packet")
		}

		// Split at SNI start
		plans := []config.SegmentPlan{
			{
				From: config.SegmentFromSNI,
				At:   0,
			},
		}

		chunks, err := customSegments(fakeRaw, plans)
		assert.NoError(t, err)

		// Should be [0...sniStart], [sniStart...]
		assert.Len(t, chunks, 2)
		assert.Equal(t, fakeRaw[:sniStart], chunks[0].Packet)
		assert.Equal(t, fakeRaw[sniStart:], chunks[1].Packet)
	})

	t.Run("cut sni offset", func(t *testing.T) {
		if sniStart == 0 {
			t.Skip("SNI not found in fake packet")
		}

		offset := 5
		target := sniStart + offset
		plans := []config.SegmentPlan{
			{
				From: config.SegmentFromSNI,
				At:   offset,
			},
		}

		chunks, err := customSegments(fakeRaw, plans)
		assert.NoError(t, err)
		assert.Len(t, chunks, 2)
		assert.Equal(t, fakeRaw[:target], chunks[0].Packet)
		assert.Equal(t, fakeRaw[target:], chunks[1].Packet)
	})

	t.Run("cut mixed head and sni", func(t *testing.T) {
		if sniStart == 0 {
			t.Skip("SNI not found in fake packet")
		}

		// Split at 5 (head) and then at SNI start
		plans := []config.SegmentPlan{
			{
				From: config.SegmentFromHead,
				At:   5,
			},
			{
				From: config.SegmentFromSNI,
				At:   0,
			},
		}

		chunks, err := customSegments(fakeRaw, plans)
		assert.NoError(t, err)
		assert.Len(t, chunks, 3)
		assert.Equal(t, fakeRaw[:5], chunks[0].Packet)
		assert.Equal(t, fakeRaw[5:sniStart], chunks[1].Packet)
		assert.Equal(t, fakeRaw[sniStart:], chunks[2].Packet)
	})

	t.Run("out of order plans sorted", func(t *testing.T) {
		// Plans are out of order: split at 10 first, then 5.
		// After sorting, split points become [5, 10], producing correct segments.
		plans := []config.SegmentPlan{
			{
				From: config.SegmentFromHead,
				At:   10,
			},
			{
				From: config.SegmentFromHead,
				At:   5,
			},
		}

		chunks, err := customSegments(fakeRaw, plans)
		assert.NoError(t, err)
		assert.Len(t, chunks, 3)
		assert.Equal(t, fakeRaw[:5], chunks[0].Packet)
		assert.Equal(t, fakeRaw[5:10], chunks[1].Packet)
		assert.Equal(t, fakeRaw[10:], chunks[2].Packet)
	})

	t.Run("noise", func(t *testing.T) {
		// We can't strictly test random values, but we can check if it runs without panic

		plans := []config.SegmentPlan{
			{
				From:  config.SegmentFromHead,
				At:    10,
				Noise: 5,
			},
		}

		for i := 0; i < 50; i++ {
			chunks, err := customSegments(fakeRaw, plans)
			assert.NoError(t, err)
			assert.Len(t, chunks, 2)
			// Split point should be between 10-5=5 and 10+5=15
			splitLen := len(chunks[0].Packet)
			assert.GreaterOrEqual(t, splitLen, 5)
			assert.LessOrEqual(t, splitLen, 15)
		}
	})
}

func TestSendPreflight_SegmentsAndCopies(t *testing.T) {
	w := &recordingWriter{}
	opts := tlsOpts(2, 100)
	f := newFakeSender(w, newStubConn("203.0.113.1"), 8, fallbackMSS, false)
	cuts, _ := split(zerolog.Nop(), fakeMsg().Raw(), opts)

	d := &TLSDesyncer{}
	_, err := d.sendPreflight(
		context.Background(), f, cuts, SeqAck{Seq: 1000, Ack: 5000}, opts)
	require.NoError(t, err)

	// The 658-byte fake is cut where the 517-byte real record is cut, and
	// sent whole: 5 pieces of 100 bytes, then the remaining 158.
	wantLens := []int{100, 100, 100, 100, 100, 158}
	require.Len(t, w.packets, 2*len(wantLens))
	for c := range 2 {
		want := uint32(1000)
		for i, wantLen := range wantLens {
			p := w.packets[c*len(wantLens)+i]
			assert.Equal(t, want, p.seq.Seq, "copy %d segment %d", c, i)
			assert.Equal(t, uint32(5000), p.seq.Ack)
			assert.Len(t, p.payload, wantLen, "copy %d segment %d", c, i)
			want += uint32(len(p.payload))
		}
	}
}

// registeringHops records the registrations for hop-count learning.
type registeringHops struct {
	HopReader
	protos []Proto
	addrs  [][]netip.Addr
}

func (h *registeringHops) Register(p Proto, addrs []netip.Addr) {
	h.protos = append(h.protos, p)
	h.addrs = append(h.addrs, addrs)
}

func TestTLSDesyncer_RegisterHopTrack(t *testing.T) {
	addrs := []netip.Addr{
		netip.MustParseAddr("203.0.113.7"),
		netip.MustParseAddr("2001:db8::1"),
	}

	t.Run("registers whatever the config", func(t *testing.T) {
		hops := &registeringHops{}
		d := NewTLSDesyncer(zerolog.Nop(), nil, hops, nil, FakeCapability{})

		d.RegisterHopTrack(addrs)

		assert.Equal(t, []Proto{ProtoTCP}, hops.protos)
		assert.Equal(t, [][]netip.Addr{addrs}, hops.addrs)
	})

	t.Run("no hop store", func(t *testing.T) {
		d := NewTLSDesyncer(zerolog.Nop(), nil, nil, nil, FakeCapability{})
		assert.NotPanics(t, func() { d.RegisterHopTrack(addrs) })
	})

	t.Run("nil desyncer", func(t *testing.T) {
		var d *TLSDesyncer
		assert.NotPanics(t, func() { d.RegisterHopTrack(addrs) })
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
			resetCannotFakeWarning(t)

			w := &recordingWriter{}
			d := NewTLSDesyncer(zerolog.Nop(), w, stubHops{}, nil, testCaps)
			conn := &writeRecordingConn{stubConn: stubConn{
				local:  &net.TCPAddr{IP: net.ParseIP(tc.local), Port: 50000},
				remote: &net.TCPAddr{IP: net.ParseIP(tc.remote), Port: 443},
			}}
			opts := tlsOpts(1, 100)
			opts.SynAckTimeout = 0
			msg := fakeMsg()

			n, err := d.Desync(context.Background(), conn, msg, opts, baseConnOpts())
			require.NoError(t, err)

			if tc.wantFakes {
				assert.NotEmpty(t, w.packets)
			} else {
				assert.Empty(t, w.packets, "the writer is not called")
			}

			// The ClientHello is split either way.
			assert.Equal(t, len(msg.Raw()), n)
			assert.Greater(t, len(conn.writes), 1)
			assert.Equal(t, msg.Raw(), bytes.Join(conn.writes, nil))
		})
	}
}

// cannotFakeLevels returns the level of each log entry in log that says
// fake packets were skipped for a server they cannot be sent to.
func cannotFakeLevels(t *testing.T, log *bytes.Buffer) []string {
	t.Helper()

	var levels []string
	lines := bufio.NewScanner(bytes.NewReader(log.Bytes()))
	for lines.Scan() {
		var entry struct {
			Level   string `json:"level"`
			Message string `json:"message"`
		}
		require.NoError(t, json.Unmarshal(lines.Bytes(), &entry))
		if entry.Message == "skipping fake packets" {
			levels = append(levels, entry.Level)
		}
	}
	require.NoError(t, lines.Err())
	return levels
}

// The first skipped fake for a reason is a warning, whichever desyncer
// skips it; every later one for the same reason is logged at debug level.
func TestDesync_CannotFakeWarnsOncePerProcess(t *testing.T) {
	resetCannotFakeWarning(t)

	var log bytes.Buffer
	logger := zerolog.New(&log).Level(zerolog.DebugLevel)
	tlsD := NewTLSDesyncer(
		logger,
		&recordingWriter{},
		stubHops{},
		nil,
		testCaps,
	)
	udpD := NewUDPDesyncer(logger, &udpWriter{}, stubHops{}, testCaps)

	assert.Zero(t, desyncTLS(t, tlsD, "2001:db8::1"))
	assert.Zero(t, desyncUDP(t, udpD, "2001:db8::1"))
	assert.Zero(t, desyncTLS(t, tlsD, "2001:db8::3"))

	assert.Equal(t, []string{"warn", "debug", "debug"}, cannotFakeLevels(t, &log))
}

// A skipped fake logs its destination and reason, and a new reason warns
// again.
func TestDesync_CannotFakeLogsReasons(t *testing.T) {
	resetCannotFakeWarning(t)

	var log bytes.Buffer
	logger := zerolog.New(&log).Level(zerolog.DebugLevel)
	other := NewFakeCapability(nil, errors.New("no route"))
	udpA := NewUDPDesyncer(logger, &udpWriter{}, stubHops{}, testCaps)
	udpB := NewUDPDesyncer(logger, &udpWriter{}, stubHops{}, other)

	assert.Zero(t, desyncUDP(t, udpA, "2001:db8::1"))
	assert.Zero(t, desyncUDP(t, udpB, "2001:db8::1"))
	assert.Zero(t, desyncUDP(t, udpA, "2001:db8::2"))

	var entries []map[string]any
	lines := bufio.NewScanner(&log)
	for lines.Scan() {
		var e map[string]any
		require.NoError(t, json.Unmarshal(lines.Bytes(), &e))
		entries = append(entries, e)
	}
	require.Len(t, entries, 3)
	assert.Equal(t, "warn", entries[0]["level"])
	assert.Equal(t, "2001:db8::1", entries[0]["dst"])
	assert.Equal(t, "ipv6", entries[0]["family"])
	assert.Equal(t, "the IPv6 sender did not open", entries[0]["reason"])
	assert.Equal(t, "warn", entries[1]["level"])
	assert.Equal(t, "no route", entries[1]["reason"])
	assert.NotContains(t, entries[1], "family")
	assert.Equal(t, "debug", entries[2]["level"])
}

// Skipped fakes to many servers warn once per kind of cause, though each
// reason names its server, and the warned causes do not grow with the
// servers.
func TestLogCannotFake_WarnsOncePerKind(t *testing.T) {
	resetCannotFakeWarning(t)

	var log bytes.Buffer
	logger := zerolog.New(&log).Level(zerolog.DebugLevel)

	const servers = 200
	for i := range servers {
		v4 := net.ParseIP(fmt.Sprintf("203.0.%d.%d", i/250, i%250+1))
		v6 := net.ParseIP(fmt.Sprintf("2001:db8::%x", i+1))
		logCannotFake(logger, v4, &FakesOffError{
			Family: netutil.FamilyV4,
			Kind:   "test-off",
			Reason: fmt.Sprintf("fakes to %s are off", v4),
		})
		logCannotFake(logger, v6, &FakesOffError{
			Family: netutil.FamilyV6,
			Kind:   FakesOffIPv6NoSender,
			Reason: fmt.Sprintf("fakes to %s are off", v6),
		})
	}

	warns := map[string]int{}
	var debugs int
	lines := bufio.NewScanner(&log)
	for lines.Scan() {
		var e map[string]any
		require.NoError(t, json.Unmarshal(lines.Bytes(), &e))
		if e["message"] != "skipping fake packets" {
			continue
		}
		switch e["level"] {
		case "warn":
			warns[e["family"].(string)]++
		case "debug":
			debugs++
		}
	}
	require.NoError(t, lines.Err())
	assert.Equal(t, map[string]int{"ipv4": 1, "ipv6": 1}, warns)
	assert.Equal(t, 2*servers-2, debugs)

	var keys []any
	cannotFakeWarned.Range(func(k, _ any) bool {
		keys = append(keys, k)
		return true
	})
	assert.ElementsMatch(
		t,
		[]any{"ipv4/test-off", "ipv6/ipv6-no-sender"},
		keys,
	)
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

			hops := newTestHopStore()
			seqs := NewTCPSeqStore(time.Minute)
			sniffer := &TCPSniffer{logger: zerolog.Nop(), hops: hops, seqs: seqs}
			senders, v4, v6 := testSenders()
			d := NewTLSDesyncer(
				zerolog.Nop(),
				NewTCPWriter(zerolog.Nop(), senders),
				hops,
				seqSource(seqs, bothFams),
				NewFakeCapability(nil, nil),
			)
			opts := tlsOpts(1, 100)

			d.PrepareHopTrack(addrsOf(remote.IP), opts)
			sniffer.processPacket(
				context.Background(),
				synAck(t, remote, local, 52, 7000, 1001),
			)

			n, err := d.Desync(
				context.Background(),
				&stubConn{local: local, remote: remote},
				fakeMsg(),
				opts,
				baseConnOpts(),
			)
			require.NoError(t, err)
			assert.Equal(t, fakeMsg().Len(), n)

			used, unused := familySenders(remote.IP, v4, v6)
			assert.Empty(t, unused.Packets())
			sent := used.Packets()
			require.NotEmpty(t, sent)
			p := sent[0]
			assert.Equal(t, netip.MustParseAddr(addrs[0]), p.Src)
			assert.Equal(t, netip.MustParseAddr(addrs[1]), p.Dst)
			assert.Equal(t, uint8(11), p.HopLimit,
				"12 hops learned from 52 left of 64, plus hop-count-offset -1")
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
// count is learned for it, and that the skip logs at debug level only.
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
				zerolog.New(&logs), w, stubHops{}, nil, NewFakeCapability(nil, nil),
			)
			opts := tlsOpts(1, 100)
			opts.SynAckTimeout = 0
			conn := &stubConn{
				local:  &net.TCPAddr{IP: net.ParseIP(tc.local), Port: 50000},
				remote: &net.TCPAddr{IP: net.ParseIP(tc.remote), Port: 443},
			}

			n, err := d.Desync(context.Background(), conn, fakeMsg(), opts, baseConnOpts())
			require.NoError(t, err)
			assert.Equal(t, fakeMsg().Len(), n, "the real Client Hello is sent")
			assert.Equal(t, tc.wantFakes, len(w.packets) > 0)
			assert.NotContains(t, logs.String(), `"level":"warn"`)
		})

		t.Run("udp/"+tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			w := &udpWriter{}
			d := NewUDPDesyncer(
				zerolog.New(&logs),
				w,
				stubHops{},
				NewFakeCapability(nil, nil),
			)
			conn := udpConn{
				local:  &net.UDPAddr{IP: net.ParseIP(tc.local), Port: 50000},
				remote: &net.UDPAddr{IP: net.ParseIP(tc.remote), Port: 443},
			}

			_, err := d.Desync(
				context.Background(),
				conn,
				&config.UDPOptions{FakePreflight: 2, FakePacket: make([]byte, 8)},
				baseConnOpts(),
			)
			require.NoError(t, err)
			assert.Equal(t, tc.wantFakes, w.n > 0)
			assert.NotContains(t, logs.String(), `"level":"warn"`)
		})
	}
}

func TestDesync_FakeTTLFromConnOptions(t *testing.T) {
	for _, tc := range fakeTTLCases {
		t.Run(tc.name, func(t *testing.T) {
			w := &recordingWriter{}
			d := NewTLSDesyncer(zerolog.Nop(), w, tc.hops, nil, FakeCapability{})
			opts := tlsOpts(1, 100)
			opts.SynAckTimeout = 0

			_, err := d.Desync(
				context.Background(),
				newStubConn("203.0.113.1"),
				fakeMsg(),
				opts,
				tc.conn,
			)
			require.NoError(t, err)

			require.NotEmpty(t, w.packets)
			for _, p := range w.packets {
				assert.Equal(t, tc.want, p.ttl)
			}
		})
	}
}

// localLinkWarnings returns the dst of each warning in log that fake
// packets were skipped for a server on the local link.
func localLinkWarnings(t *testing.T, log *bytes.Buffer) []string {
	t.Helper()

	var dsts []string
	lines := bufio.NewScanner(bytes.NewReader(log.Bytes()))
	for lines.Scan() {
		var entry struct {
			Level   string `json:"level"`
			Message string `json:"message"`
			Dst     string `json:"dst"`
		}
		require.NoError(t, json.Unmarshal(lines.Bytes(), &entry))
		if entry.Level == "warn" &&
			entry.Message == "server is on the local link, skipping fake packets" {
			dsts = append(dsts, entry.Dst)
		}
	}
	require.NoError(t, lines.Err())
	return dsts
}

// hopStoreWith returns a store that learned hops for each server over p.
func hopStoreWith(p Proto, hops uint8, servers ...string) *HopStore {
	store := NewHopStore()
	for _, s := range servers {
		ip := net.ParseIP(s)
		store.Register(p, addrsOf(ip))
		store.Learn(p, ip, hops)
	}
	return store
}

// desyncTLS runs a TLS desync with one fake to server, and returns the
// number of fake packets sent.
func desyncTLS(t *testing.T, d *TLSDesyncer, server string) int {
	t.Helper()

	w := d.writer.(*recordingWriter)
	before := len(w.packets)
	opts := tlsOpts(1, 100)
	opts.SynAckTimeout = 0
	_, err := d.Desync(
		context.Background(),
		newStubConn(server),
		fakeMsg(),
		opts,
		baseConnOpts(),
	)
	require.NoError(t, err)
	return len(w.packets) - before
}

// desyncUDP runs a UDP desync with one fake to server, and returns the
// number of fake packets sent.
func desyncUDP(t *testing.T, d *UDPDesyncer, server string) int {
	t.Helper()

	w := d.writer.(*udpWriter)
	before := w.n
	conn := udpConn{
		local:  &net.UDPAddr{IP: net.ParseIP("192.168.1.11"), Port: 50000},
		remote: &net.UDPAddr{IP: net.ParseIP(server), Port: 443},
	}
	_, err := d.Desync(
		context.Background(),
		conn,
		&config.UDPOptions{FakePreflight: 1, FakePacket: make([]byte, 8)},
		baseConnOpts(),
	)
	require.NoError(t, err)
	return w.n - before
}

func TestDesync_WarnsOncePerLocalLinkDestination(t *testing.T) {
	const serverA, serverB = "192.168.1.20", "192.168.1.21"

	t.Run("tls", func(t *testing.T) {
		var log bytes.Buffer
		d := NewTLSDesyncer(
			zerolog.New(&log),
			&recordingWriter{},
			hopStoreWith(ProtoTCP, 0, serverA, serverB),
			nil,
			FakeCapability{},
		)

		for _, server := range []string{serverA, serverA, serverB, serverA, serverB} {
			assert.Zero(t, desyncTLS(t, d, server), "fakes are skipped")
		}
		assert.Equal(t, []string{serverA, serverB}, localLinkWarnings(t, &log))
	})

	t.Run("udp", func(t *testing.T) {
		var log bytes.Buffer
		d := NewUDPDesyncer(
			zerolog.New(&log),
			&udpWriter{},
			hopStoreWith(ProtoUDP, 0, serverA, serverB),
			FakeCapability{},
		)

		for _, server := range []string{serverA, serverA, serverB, serverA, serverB} {
			assert.Zero(t, desyncUDP(t, d, server), "fakes are skipped")
		}
		assert.Equal(t, []string{serverA, serverB}, localLinkWarnings(t, &log))
	})
}

func TestDesync_NoLocalLinkWarningWhenFakesAreSent(t *testing.T) {
	const server = "203.0.113.1"

	for _, tc := range []struct {
		name  string
		store func(p Proto) *HopStore
	}{
		{"learned one hop away", func(p Proto) *HopStore {
			return hopStoreWith(p, 1, server)
		}},
		{"registered, not learned", func(p Proto) *HopStore {
			store := NewHopStore()
			store.Register(p, addrsOf(net.ParseIP(server)))
			return store
		}},
		{"not in the store", func(Proto) *HopStore {
			return NewHopStore()
		}},
	} {
		t.Run(tc.name+"/tls", func(t *testing.T) {
			var log bytes.Buffer
			d := NewTLSDesyncer(
				zerolog.New(&log),
				&recordingWriter{},
				tc.store(ProtoTCP),
				nil,
				FakeCapability{},
			)
			assert.NotZero(t, desyncTLS(t, d, server))
			assert.Empty(t, localLinkWarnings(t, &log))
		})

		t.Run(tc.name+"/udp", func(t *testing.T) {
			var log bytes.Buffer
			d := NewUDPDesyncer(
				zerolog.New(&log),
				&udpWriter{},
				tc.store(ProtoUDP),
				FakeCapability{},
			)
			assert.NotZero(t, desyncUDP(t, d, server))
			assert.Empty(t, localLinkWarnings(t, &log))
		})
	}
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
	raw := tlsRecord([]byte("client hello"))
	conn := &writeRecorder{}

	assert.NotPanics(t, func() { d.PrepareHopTrack(addrs, &config.HTTPSOptions{}) })
	n, err := d.Desync(
		context.Background(),
		conn,
		mustReadTLS(raw),
		&config.HTTPSOptions{},
		baseConnOpts(),
	)
	require.NoError(t, err)
	assert.Equal(t, len(raw), n)
	assert.Equal(t, raw, conn.written)
}

// skipHTTPSOptions returns options that would split, disorder and send fakes
// if Skip did not override them.
func skipHTTPSOptions() *config.HTTPSOptions {
	return &config.HTTPSOptions{
		Skip:          true,
		Disorder:      true,
		FakePreflight: 2,
		FakePacket:    []byte(config.FakeClientHello),
		SplitMode:     config.HTTPSSplitModeChunk,
		ChunkSize:     3,
	}
}

func TestTLSDesyncer_Skip(t *testing.T) {
	raw := tlsRecord([]byte("client hello bytes"))

	t.Run("sends the raw message in one write without fakes", func(t *testing.T) {
		w := &recordingWriter{}
		d := NewTLSDesyncer(zerolog.Nop(), w, stubHops{}, nil, FakeCapability{})
		conn := &writeRecorder{}

		n, err := d.Desync(
			context.Background(),
			conn,
			mustReadTLS(raw),
			skipHTTPSOptions(),
			baseConnOpts(),
		)

		require.NoError(t, err)
		assert.Equal(t, len(raw), n)
		assert.Equal(t, 1, conn.writes)
		assert.Equal(t, raw, conn.written)
		assert.Empty(t, w.packets)
	})

	t.Run("nil desyncer", func(t *testing.T) {
		var d *TLSDesyncer
		conn := &writeRecorder{}

		n, err := d.Desync(
			context.Background(),
			conn,
			mustReadTLS(raw),
			skipHTTPSOptions(),
			baseConnOpts(),
		)

		require.NoError(t, err)
		assert.Equal(t, len(raw), n)
		assert.Equal(t, 1, conn.writes)
		assert.Equal(t, raw, conn.written)
	})
}

func TestTLSDesync_LogsCarrySNI(t *testing.T) {
	msg := fakeMsg()
	start, end, err := msg.ExtractSNIOffset()
	require.NoError(t, err)
	want := string(msg.Raw()[start:end])

	var log bytes.Buffer
	const server = "203.0.113.7"
	d := NewTLSDesyncer(
		zerolog.New(&log).Level(zerolog.DebugLevel),
		&recordingWriter{},
		hopStoreWith(ProtoTCP, 12, server),
		nil,
		FakeCapability{},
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

// tlsRecord returns a handshake record carrying payload.
func tlsRecord(payload []byte) []byte {
	return append([]byte{0x16, 0x03, 0x01, byte(len(payload) >> 8), byte(len(payload))},
		payload...)
}

func TestFakeSeqAck(t *testing.T) {
	tcs := []struct {
		name     string
		seq, ack int64
		real     SeqAck
		want     SeqAck
	}{
		{
			"offset 0 keeps the real numbers",
			0,
			0,
			SeqAck{Seq: 5000, Ack: 7000},
			SeqAck{Seq: 5000, Ack: 7000},
		},
		{
			"negative offsets",
			-10000,
			-1000,
			SeqAck{Seq: 20000, Ack: 30000},
			SeqAck{Seq: 10000, Ack: 29000},
		},
		{
			"negative offset wraps",
			-10000,
			0,
			SeqAck{Seq: 5000, Ack: 1},
			SeqAck{Seq: 1<<32 - 5000, Ack: 1},
		},
		{
			"positive offset",
			66000,
			66000,
			SeqAck{Seq: 5000, Ack: 5000},
			SeqAck{Seq: 71000, Ack: 71000},
		},
		{
			"positive offset wraps",
			1 << 31,
			0,
			SeqAck{Seq: 1 << 31, Ack: 1},
			SeqAck{Seq: 0, Ack: 1},
		},
		{
			"largest offsets",
			1<<32 - 1,
			-(1<<32 - 1),
			SeqAck{Seq: 5, Ack: 5},
			SeqAck{Seq: 4, Ack: 6},
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			opts := &config.HTTPSOptions{FakeSeqOffset: tc.seq, FakeAckOffset: tc.ack}
			assert.Equal(t, tc.want, fakeSeqAck(tc.real, opts))
		})
	}
}

func TestSendSegments_AdvancesSeq(t *testing.T) {
	d := NewTLSDesyncer(zerolog.Nop(), nil, nil, nil, FakeCapability{})
	seq := &SeqAck{Seq: 1000, Ack: 5000}

	n, err := d.sendSegments(
		context.Background(),
		newStubConn("203.0.113.1"),
		zerolog.Nop(),
		[]Segment{{Packet: []byte("abc")}, {Packet: []byte("defgh")}},
		seq,
		nil,
		&config.HTTPSOptions{},
	)
	require.NoError(t, err)
	assert.Equal(t, 8, n)
	assert.Equal(t, SeqAck{Seq: 1008, Ack: 5000}, *seq)
}

func TestDesync_UsesLearnedSeqAckWithOffsets(t *testing.T) {
	w := &recordingWriter{}
	seqs := NewTCPSeqStore(time.Minute)
	d := NewTLSDesyncer(
		zerolog.Nop(),
		w,
		stubHops{},
		seqSource(seqs, ipv4Only),
		FakeCapability{},
	)
	conn := newStubConn("203.0.113.1")
	seqs.Put(
		SeqKey(conn.local, conn.remote),
		SeqAck{Seq: 20000, Ack: 30000},
	)

	opts := tlsOpts(1, 100)
	opts.FakeSeqOffset = -10000
	opts.FakeAckOffset = 66000

	_, err := d.Desync(context.Background(), conn, fakeMsg(), opts, baseConnOpts())
	require.NoError(t, err)

	require.NotEmpty(t, w.packets)
	assert.Equal(t, SeqAck{Seq: 10000, Ack: 96000}, w.packets[0].seq)
}

func TestDesync_UnlearnedFakeSegmentsLineUp(t *testing.T) {
	w := &recordingWriter{}
	d := NewTLSDesyncer(
		zerolog.Nop(),
		w,
		stubHops{},
		seqSource(NewTCPSeqStore(time.Minute), ipv4Only),
		FakeCapability{},
	)
	opts := tlsOpts(1, 100)
	opts.SynAckTimeout = 0

	_, err := d.Desync(
		context.Background(), newStubConn("203.0.113.1"), fakeMsg(), opts, baseConnOpts(),
	)
	require.NoError(t, err)

	require.Greater(t, len(w.packets), 1)
	for i := 1; i < len(w.packets); i++ {
		prev, cur := w.packets[i-1], w.packets[i]
		assert.Equal(t, prev.seq.Seq+uint32(len(prev.payload)), cur.seq.Seq,
			"segments of one fake are contiguous even with random numbers")
		assert.Equal(t, prev.seq.Ack, cur.seq.Ack)
	}
}

// TestDesync_WaitRules checks when Desync waits for the SYN/ACK. Nothing is
// ever learned here, so a wait always runs until SynAckTimeout.
func TestDesync_WaitRules(t *testing.T) {
	const timeout = 200 * time.Millisecond

	tcs := []struct {
		name       string
		remote     string
		learns     netutil.FamilySet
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
				seqSource(NewTCPSeqStore(time.Minute), tc.learns),
				FakeCapability{},
			)
			opts := tlsOpts(tc.fakeCount, 100)
			opts.SynAckTimeout = tc.timeout

			start := time.Now()
			_, err := d.Desync(
				context.Background(), newStubConn(tc.remote), fakeMsg(), opts, baseConnOpts(),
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
			d := NewTLSDesyncer(zerolog.Nop(), w, tc.hops, nil, FakeCapability{})
			opts := tlsOpts(1, 100)
			opts.SynAckTimeout = 0

			n, err := d.Desync(
				context.Background(),
				newStubConn("192.168.1.20"),
				fakeMsg(),
				opts,
				baseConnOpts(),
			)
			require.NoError(t, err)
			assert.Equal(
				t,
				fakeMsg().Len(),
				n,
				"the real Client Hello is still sent",
			)
			assert.Equal(t, tc.wantFakes, len(w.packets) > 0)
		})
	}
}

func TestOnLocalLink(t *testing.T) {
	tcs := []struct {
		est  HopEstimate
		want bool
	}{
		{HopEstimate{Hops: 0, Source: HopSourceLearned}, true},
		{HopEstimate{Hops: 0, Source: HopSourceLearnedOther}, true},
		{HopEstimate{Hops: 1, Source: HopSourceLearned}, false},
		{HopEstimate{Hops: 0, Source: HopSourceDefault}, false},
	}

	for _, tc := range tcs {
		t.Run(tc.est.Source.String(), func(t *testing.T) {
			assert.Equal(t, tc.want, onLocalLink(tc.est))
		})
	}
}
