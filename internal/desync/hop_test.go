package desync

import (
	"bytes"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/cache"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/netutil"
)

func TestHopEstimator_LookupPerProtocol(t *testing.T) {
	server := net.ParseIP("203.0.113.1")

	s := newTestHopEstimator()
	assert.Equal(t, HopEstimate{Source: HopSourceDefault}, s.Lookup(ProtoTCP, server),
		"a server not in the store gets the default, like an unlearned one")

	s.Register(ProtoTCP, addrsOf(server))
	assert.Equal(t, HopEstimate{Source: HopSourceDefault}, s.Lookup(ProtoTCP, server),
		"registered server has no hop count until learned")
	assert.Equal(t, HopEstimate{Source: HopSourceDefault}, s.Lookup(ProtoUDP, server),
		"not learned over either protocol")

	prev, _, registered := s.Learn(ProtoTCP, server, ttlOf(12))
	assert.True(t, registered)
	assert.Equal(t, HopEntry{Hops: hopsUnknown}, prev, "registered without samples")
	assert.False(t, prev.Learned())
	assert.Equal(t, HopEstimate{Hops: 12, Source: HopSourceLearned},
		s.Lookup(ProtoTCP, server))

	s.Register(ProtoTCP, addrsOf(server))
	assert.Equal(t, HopEstimate{Hops: 12, Source: HopSourceLearned},
		s.Lookup(ProtoTCP, server), "registering again keeps the learned value")

	prev, _, registered = s.Learn(ProtoTCP, server, ttlOf(13))
	assert.True(t, registered)
	assert.True(t, prev.Learned())
	assert.Equal(t, uint8(12), prev.Hops)
}

func TestHopEstimator_LearnKeepsMinOfWindow(t *testing.T) {
	server := net.ParseIP("203.0.113.1")

	s := newTestHopEstimator()
	s.Register(ProtoTCP, addrsOf(server))

	learn := func(hops uint8) uint8 {
		t.Helper()
		_, cur, registered := s.Learn(ProtoTCP, server, ttlOf(hops))
		require.True(t, registered)
		got := s.Lookup(ProtoTCP, server)
		assert.Equal(t, HopSourceLearned, got.Source)
		assert.Equal(t, cur.Hops, got.Hops, "Lookup returns the entry Learn stored")
		return got.Hops
	}

	assert.Equal(t, uint8(10), learn(10))
	assert.Equal(t, uint8(10), learn(12), "a larger sample does not raise it")
	assert.Equal(t, uint8(8), learn(8), "a smaller sample lowers it")
	for range hopWindowSize - 1 {
		assert.Equal(t, uint8(8), learn(11), "8 is still in the window")
	}
	assert.Equal(
		t,
		uint8(11),
		learn(11),
		"8 is pushed out after hopWindowSize newer samples",
	)
	assert.Equal(t, uint8(9), learn(9))
}

func TestHopEstimator_LearnSamplesUDPOncePerInterval(t *testing.T) {
	server := net.ParseIP("203.0.113.1")

	s := newTestHopEstimator()
	var clock time.Duration
	s.now = func() time.Duration { return clock }
	s.Register(ProtoUDP, addrsOf(server))

	learn := func(hops uint8) (prev, cur HopEntry) {
		t.Helper()
		prev, cur, registered := s.Learn(ProtoUDP, server, ttlOf(hops))
		require.True(t, registered)
		return prev, cur
	}

	_, cur := learn(10)
	assert.Equal(t, uint8(10), cur.Hops, "the first sample is added at once")

	clock += hopSampleInterval - time.Millisecond
	prev, cur := learn(5)
	assert.Equal(t, prev, cur, "a sample within the interval is not added")
	assert.Equal(t, uint8(10), s.Lookup(ProtoUDP, server).Hops)

	clock += time.Millisecond
	_, cur = learn(5)
	assert.Equal(t, uint8(5), cur.Hops, "a sample once the interval passed is added")
	assert.Equal(t, uint8(5), s.Lookup(ProtoUDP, server).Hops)

	prev, cur = learn(3)
	assert.Equal(t, prev, cur, "the interval restarts with each sample")
}

func TestHopEstimator_LearnSamplesEveryTCPSynAck(t *testing.T) {
	server := net.ParseIP("203.0.113.1")

	s := newTestHopEstimator()
	s.now = func() time.Duration { return 0 }
	s.Register(ProtoTCP, addrsOf(server))

	s.Learn(ProtoTCP, server, ttlOf(10))
	_, cur, registered := s.Learn(ProtoTCP, server, ttlOf(5))
	require.True(t, registered)
	assert.Equal(t, uint8(5), cur.Hops, "a SYN/ACK is a sample however soon it comes")
}

func TestHopEstimator_LearnConcurrently(t *testing.T) {
	server := net.ParseIP("203.0.113.1")

	s := newTestHopEstimator()
	s.Register(ProtoTCP, addrsOf(server))

	var wg sync.WaitGroup
	for i := range uint8(hopWindowSize) {
		wg.Go(func() { s.Learn(ProtoTCP, server, ttlOf(10+i)) })
	}
	wg.Wait()

	e, ok := s.entries.Get(HopKey{Proto: ProtoTCP, IP: netutil.NewIPKey(server)})
	require.True(t, ok)
	assert.Equal(t, uint8(hopWindowSize), e.count, "no sample is lost")
	assert.Equal(t, uint8(10), e.Hops)
}

func TestHopEstimator_ProtocolsDoNotOverwriteEachOther(t *testing.T) {
	server := net.ParseIP("203.0.113.1")

	s := newTestHopEstimator()
	s.Register(ProtoTCP, addrsOf(server))
	s.Register(ProtoUDP, addrsOf(server))
	_, _, registered := s.Learn(ProtoTCP, server, ttlOf(12))
	assert.True(t, registered)
	_, _, registered = s.Learn(ProtoUDP, server, ttlOf(5))
	assert.True(t, registered)

	assert.Equal(t, HopEstimate{Hops: 12, Source: HopSourceLearned},
		s.Lookup(ProtoTCP, server), "a UDP reply does not overwrite the TCP hop count")
	assert.Equal(t, HopEstimate{Hops: 5, Source: HopSourceLearned},
		s.Lookup(ProtoUDP, server))
}

func TestHopEstimator_FallsBackToOtherProtocol(t *testing.T) {
	server := net.ParseIP("203.0.113.1")

	for _, p := range []Proto{ProtoTCP, ProtoUDP} {
		t.Run(p.String(), func(t *testing.T) {
			s := newTestHopEstimator()
			s.Register(p, addrsOf(server))
			s.Register(p.other(), addrsOf(server))
			s.Learn(p.other(), server, ttlOf(9))

			assert.Equal(t, HopEstimate{Hops: 9, Source: HopSourceLearnedOther},
				s.Lookup(p, server), "registered over p, learned over the other")

			s.Learn(p, server, ttlOf(11))
			assert.Equal(t, HopEstimate{Hops: 11, Source: HopSourceLearned},
				s.Lookup(p, server), "a hop count learned over p wins")
		})
	}

	t.Run("not registered over the protocol", func(t *testing.T) {
		s := newTestHopEstimator()
		s.Register(ProtoTCP, addrsOf(server))
		s.Learn(ProtoTCP, server, ttlOf(9))

		assert.Equal(t, HopEstimate{Hops: 9, Source: HopSourceLearnedOther},
			s.Lookup(ProtoUDP, server))
	})
}

func TestHopEstimator_LearnIgnoresUnregistered(t *testing.T) {
	server := net.ParseIP("203.0.113.1")

	s := newTestHopEstimator()
	_, _, registered := s.Learn(ProtoTCP, server, ttlOf(12))
	assert.False(t, registered)
	assert.Equal(t, HopEstimate{Source: HopSourceDefault}, s.Lookup(ProtoTCP, server))

	s.Register(ProtoUDP, addrsOf(server))
	_, _, registered = s.Learn(ProtoTCP, server, ttlOf(12))
	assert.False(t, registered, "registered over the other protocol only")
	assert.False(t, s.entries.Has(HopKey{Proto: ProtoTCP, IP: netutil.NewIPKey(server)}))
	assert.Equal(t, HopEstimate{Source: HopSourceDefault}, s.Lookup(ProtoUDP, server))
}

func TestHopEstimator_LearnDoesNotReinsertEvicted(t *testing.T) {
	server := net.ParseIP("203.0.113.1")
	key := HopKey{Proto: ProtoTCP, IP: netutil.NewIPKey(server)}

	entries := evictOnGetCache{cache.NewLRUCache[HopKey, HopEntry](1, 16, nil)}
	s := newHopEstimator(entries)
	s.Register(ProtoTCP, addrsOf(server))

	_, _, registered := s.Learn(ProtoTCP, server, ttlOf(12))
	assert.False(t, registered)
	assert.False(t, entries.Has(key))
}

func TestHopKey_ProtocolsShareShard(t *testing.T) {
	ip := netutil.NewIPKey(net.ParseIP("203.0.113.1"))
	assert.Equal(t,
		HopKey{Proto: ProtoTCP, IP: ip}.Bytes(),
		HopKey{Proto: ProtoUDP, IP: ip}.Bytes())
}

func TestHopSource_String(t *testing.T) {
	assert.Equal(t, "learned", HopSourceLearned.String())
	assert.Equal(t, "learned-other", HopSourceLearnedOther.String())
	assert.Equal(t, "default", HopSourceDefault.String())
}

func TestHopEstimator_RegisterAddrKeyMatchesLearnedIP(t *testing.T) {
	for name, ip := range map[string]net.IP{
		"4-byte":  net.IPv4(203, 0, 113, 1).To4(),
		"16-byte": net.IPv4(203, 0, 113, 1).To16(),
	} {
		t.Run(name, func(t *testing.T) {
			s := newTestHopEstimator()
			s.Register(ProtoTCP, []netip.Addr{netip.MustParseAddr("203.0.113.1")})

			_, _, registered := s.Learn(ProtoTCP, ip, ttlOf(9))

			assert.True(t, registered)
			assert.Equal(t, HopEstimate{Hops: 9, Source: HopSourceLearned},
				s.Lookup(ProtoTCP, ip))
		})
	}
}

// addrsOf returns ips as unmapped netip.Addr values, in the same order.
func addrsOf(ips ...net.IP) []netip.Addr {
	addrs := make([]netip.Addr, len(ips))
	for i, ip := range ips {
		a, _ := netip.AddrFromSlice(ip)
		addrs[i] = a.Unmap()
	}
	return addrs
}

func TestFakeTTL(t *testing.T) {
	defaults := config.DesyncOptions{
		FakeTTLDefault: 8,
		FakeTTLOffset:  0,
		FakeTTLMin:     1,
		FakeTTLMax:     255,
	}
	other := func(hops uint8) HopEstimate {
		return HopEstimate{Hops: hops, Source: HopSourceLearnedOther}
	}

	tcs := []struct {
		name string
		opts config.DesyncOptions
		est  HopEstimate
		want uint8
	}{
		{"learned hop count minus 1", defaults, learned(19), 18},
		{"hop count learned over the other protocol", defaults, other(19), 18},
		{"unknown hop count uses the default", defaults, HopEstimate{}, 8},
		{
			"default comes from the options",
			config.DesyncOptions{FakeTTLDefault: 11, FakeTTLMin: 1, FakeTTLMax: 255},
			HopEstimate{},
			11,
		},
		{
			"offset is not applied to the default",
			config.DesyncOptions{
				FakeTTLDefault: 11,
				FakeTTLOffset:  -5,
				FakeTTLMin:     1,
				FakeTTLMax:     255,
			},
			HopEstimate{},
			11,
		},
		{
			"offset applies to learned counts",
			config.DesyncOptions{
				FakeTTLDefault: 7,
				FakeTTLOffset:  -5,
				FakeTTLMin:     1,
				FakeTTLMax:     255,
			},
			learned(16),
			10,
		},
		{
			"offset applies to the other protocol's count",
			config.DesyncOptions{
				FakeTTLDefault: 7,
				FakeTTLOffset:  -5,
				FakeTTLMin:     1,
				FakeTTLMax:     255,
			},
			other(16),
			10,
		},
		{
			"offset 1 sends fakes with the hop count",
			config.DesyncOptions{
				FakeTTLDefault: 7,
				FakeTTLOffset:  1,
				FakeTTLMin:     1,
				FakeTTLMax:     255,
			},
			learned(16),
			16,
		},
		{
			"positive offset",
			config.DesyncOptions{
				FakeTTLDefault: 7,
				FakeTTLOffset:  2,
				FakeTTLMin:     1,
				FakeTTLMax:     255,
			},
			learned(16),
			17,
		},
		{
			"max caps an overestimate",
			config.DesyncOptions{FakeTTLDefault: 7, FakeTTLMin: 1, FakeTTLMax: 20},
			learned(43),
			20,
		},
		{
			"min raises a small count",
			config.DesyncOptions{FakeTTLDefault: 7, FakeTTLMin: 10, FakeTTLMax: 255},
			learned(5),
			10,
		},
		{
			"min and max bound the TTL after the offset",
			config.DesyncOptions{
				FakeTTLDefault: 7,
				FakeTTLOffset:  -5,
				FakeTTLMin:     3,
				FakeTTLMax:     10,
			},
			learned(20),
			10,
		},
		{
			"min applies after a large negative offset",
			config.DesyncOptions{
				FakeTTLDefault: 7,
				FakeTTLOffset:  -100,
				FakeTTLMin:     3,
				FakeTTLMax:     255,
			},
			learned(16),
			3,
		},
		{
			"max applies after a positive offset",
			config.DesyncOptions{
				FakeTTLDefault: 7,
				FakeTTLOffset:  10,
				FakeTTLMin:     1,
				FakeTTLMax:     200,
			},
			learned(250),
			200,
		},
		{
			"default is clamped too",
			config.DesyncOptions{FakeTTLDefault: 7, FakeTTLMin: 10, FakeTTLMax: 255},
			HopEstimate{},
			10,
		},
		{
			"default is capped too",
			config.DesyncOptions{FakeTTLDefault: 50, FakeTTLMin: 1, FakeTTLMax: 30},
			HopEstimate{},
			30,
		},
		{"hop count 1 gives at least 1", defaults, learned(1), 1},
		{"hop count 0 gives at least 1", defaults, learned(0), 1},
		{
			"hop count 0 does not wrap around without bounds",
			config.DesyncOptions{FakeTTLDefault: 7, FakeTTLMax: 255},
			learned(0),
			1,
		},
		{
			"hop count 0 with a positive offset",
			config.DesyncOptions{FakeTTLDefault: 7, FakeTTLOffset: 3, FakeTTLMax: 255},
			learned(0),
			2,
		},
		{
			"never 0 without a lower bound",
			config.DesyncOptions{FakeTTLDefault: 7, FakeTTLOffset: -100, FakeTTLMax: 255},
			learned(16),
			1,
		},
		{
			"never 0 for zero options",
			config.DesyncOptions{},
			HopEstimate{},
			1,
		},
		{
			"min above max gives max",
			config.DesyncOptions{FakeTTLDefault: 7, FakeTTLMin: 20, FakeTTLMax: 10},
			learned(5),
			10,
		},
		{
			"at most 255 after a positive offset",
			config.DesyncOptions{
				FakeTTLDefault: 7,
				FakeTTLOffset:  10,
				FakeTTLMin:     1,
				FakeTTLMax:     255,
			},
			learned(250),
			255,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, FakeTTL(&tc.opts, tc.est))
		})
	}
}

// TestFakeTTL_DefaultOffsetIsHopCountMinusOne checks that the default
// offset, 0, gives the learned hop count minus 1, at least 1, for every
// learned hop count.
func TestFakeTTL_DefaultOffsetIsHopCountMinusOne(t *testing.T) {
	opts := &config.DesyncOptions{
		FakeTTLDefault: 8,
		FakeTTLOffset:  0,
		FakeTTLMin:     1,
		FakeTTLMax:     255,
	}

	for hops := range 256 {
		want := uint8(max(hops-1, 1))
		assert.Equal(t, want, FakeTTL(opts, learned(uint8(hops))), "learned %d", hops)
		assert.Equal(t, want, FakeTTL(opts, HopEstimate{
			Hops: uint8(hops), Source: HopSourceLearnedOther,
		}), "learned over the other protocol %d", hops)
	}
}

func TestHopEstimateMarshalZerologObject(t *testing.T) {
	logOf := func(est HopEstimate) string {
		var buf bytes.Buffer
		logger := zerolog.New(&buf)
		logger.Info().EmbedObject(est).Msg("")
		return buf.String()
	}

	assert.JSONEq(t,
		`{"level":"info","hop_source":"learned","hops":12}`,
		logOf(learned(12)),
	)
	assert.JSONEq(t,
		`{"level":"info","hop_source":"learned-other","hops":0}`,
		logOf(HopEstimate{Source: HopSourceLearnedOther}),
	)
	assert.JSONEq(t,
		`{"level":"info","hop_source":"default"}`,
		logOf(HopEstimate{}),
	)
}

func TestEstimateHops(t *testing.T) {
	tcs := []struct {
		ttlLeft uint8
		want    uint8
	}{
		{0, 64},
		{1, 63},
		{64, 0},
		{65, 63},
		{128, 0},
		{129, 126},
		{255, 0},
	}
	for _, tc := range tcs {
		assert.Equal(t, tc.want, EstimateHops(tc.ttlLeft), "ttlLeft=%d", tc.ttlLeft)
	}
}

func TestEstimateHops_NeverHopsUnknown(t *testing.T) {
	for ttlLeft := range 256 {
		assert.NotEqual(t, uint8(hopsUnknown), EstimateHops(uint8(ttlLeft)),
			"ttlLeft=%d", ttlLeft)
	}
}

// ttlOf returns the TTL that a packet sent with an initial TTL of 64
// arrives with after hops hops, for hops below 64.
func ttlOf(hops uint8) uint8 { return 64 - hops }

func TestHopEntry_Learned(t *testing.T) {
	assert.False(t, HopEntry{}.Learned(), "zero value")
	assert.False(t, HopEntry{Hops: hopsUnknown}.Learned(), "registered only")
	assert.True(t, HopEntry{Hops: hopsUnknown}.withSample(0, 0).Learned(),
		"a sample of 0 hops is learned")
}

func TestHopEstimator_RegisterInsertsUnknownHops(t *testing.T) {
	server := net.ParseIP("203.0.113.1")
	key := HopKey{Proto: ProtoTCP, IP: netutil.NewIPKey(server)}

	s := newTestHopEstimator()
	s.Register(ProtoTCP, addrsOf(server))

	e, ok := s.entries.Get(key)
	require.True(t, ok)
	assert.Equal(t, uint8(hopsUnknown), e.Hops)
	assert.False(t, e.Learned())

	_, cur, registered := s.Learn(ProtoTCP, server, ttlOf(0))
	require.True(t, registered)
	assert.Equal(t, uint8(0), cur.Hops, "the first sample replaces hopsUnknown")
}

func TestHopEstimator_LookupMissingEntries(t *testing.T) {
	server := net.ParseIP("203.0.113.1")

	tcs := []struct {
		name  string
		setup func(s *HopEstimator)
		want  HopEstimate
	}{
		{
			name:  "neither protocol in the store",
			setup: func(s *HopEstimator) {},
			want:  HopEstimate{Source: HopSourceDefault},
		},
		{
			name: "own registered without samples, other missing",
			setup: func(s *HopEstimator) {
				s.Register(ProtoTCP, addrsOf(server))
			},
			want: HopEstimate{Source: HopSourceDefault},
		},
		{
			name: "own missing, other registered without samples",
			setup: func(s *HopEstimator) {
				s.Register(ProtoUDP, addrsOf(server))
			},
			want: HopEstimate{Source: HopSourceDefault},
		},
		{
			name: "own missing, other learned",
			setup: func(s *HopEstimator) {
				s.Register(ProtoUDP, addrsOf(server))
				s.Learn(ProtoUDP, server, ttlOf(7))
			},
			want: HopEstimate{Hops: 7, Source: HopSourceLearnedOther},
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestHopEstimator()
			tc.setup(s)
			assert.Equal(t, tc.want, s.Lookup(ProtoTCP, server))
		})
	}
}

func TestHopEntry_Latest(t *testing.T) {
	var e HopEntry
	assert.Zero(t, e.Latest(), "no sample")

	for i := range uint8(hopWindowSize + 3) {
		e = e.withSample(20+i, 0)
		assert.Equal(t, 20+i, e.Latest())
	}
	assert.Equal(t, uint8(23), e.Hops, "the least sample in the window")
}

func TestHopEstimate_OnLocalLink(t *testing.T) {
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
			assert.Equal(t, tc.want, tc.est.OnLocalLink())
		})
	}
}
