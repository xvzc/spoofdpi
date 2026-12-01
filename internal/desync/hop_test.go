package desync

import (
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/cache"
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
	assert.Equal(t, HopEntry{}, prev)
	assert.Equal(t, HopEstimate{Hops: 12, Source: HopSourceLearned},
		s.Lookup(ProtoTCP, server))

	s.Register(ProtoTCP, addrsOf(server))
	assert.Equal(t, HopEstimate{Hops: 12, Source: HopSourceLearned},
		s.Lookup(ProtoTCP, server), "registering again keeps the learned value")

	prev, _, registered = s.Learn(ProtoTCP, server, ttlOf(13))
	assert.True(t, registered)
	assert.True(t, prev.Learned)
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

func TestHopEstimator_MarkWarned(t *testing.T) {
	server := net.ParseIP("203.0.113.1")

	s := newTestHopEstimator()
	s.Register(ProtoTCP, addrsOf(server))
	s.Register(ProtoUDP, addrsOf(server))
	s.Learn(ProtoTCP, server, ttlOf(0))

	assert.True(t, s.MarkWarned(ProtoTCP, server), "first warning")
	assert.False(t, s.MarkWarned(ProtoTCP, server), "already warned")

	s.Learn(ProtoTCP, server, ttlOf(0))
	s.Register(ProtoTCP, addrsOf(server))
	assert.False(t, s.MarkWarned(ProtoTCP, server),
		"learning and registering again keep the mark")
	assert.Equal(t, HopEstimate{Hops: 0, Source: HopSourceLearned},
		s.Lookup(ProtoTCP, server), "the mark does not change the hop count")

	assert.True(t, s.MarkWarned(ProtoUDP, server), "each protocol has its own mark")

	other := net.ParseIP("203.0.113.2")
	assert.True(t, s.MarkWarned(ProtoTCP, other), "a missing destination keeps no mark")
	assert.True(t, s.MarkWarned(ProtoTCP, other))
	assert.False(t, s.entries.Has(HopKey{Proto: ProtoTCP, IP: netutil.NewIPKey(other)}),
		"marking does not insert")
}

func TestHopEstimator_MarkWarnedOnceConcurrently(t *testing.T) {
	server := net.ParseIP("203.0.113.1")

	s := newTestHopEstimator()
	s.Register(ProtoTCP, addrsOf(server))

	var firsts atomic.Int32
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Add(2)
		go func() {
			defer wg.Done()
			if s.MarkWarned(ProtoTCP, server) {
				firsts.Add(1)
			}
		}()
		go func() {
			defer wg.Done()
			s.Learn(ProtoTCP, server, ttlOf(uint8(i)))
		}()
	}
	wg.Wait()

	assert.Equal(t, int32(1), firsts.Load())
	assert.False(t, s.MarkWarned(ProtoTCP, server), "no Learn dropped the mark")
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

func TestHopPolicyTTL(t *testing.T) {
	none := HopPolicy{Default: 8, Max: 255, Offset: -1}

	tcs := []struct {
		name   string
		policy HopPolicy
		est    HopEstimate
		want   uint8
	}{
		{"learned hop count plus the default offset", none, learned(19), 18},
		{
			"hop count learned over the other protocol",
			none,
			HopEstimate{Hops: 19, Source: HopSourceLearnedOther},
			18,
		},
		{"registered default", none, HopEstimate{}, 7},
		{
			"registered default comes from the policy",
			HopPolicy{Default: 12, Max: 255, Offset: -1},
			HopEstimate{},
			11,
		},
		{"at least 1", none, learned(0), 1},
		{
			"offset applies to learned counts",
			HopPolicy{Default: 8, Max: 255, Offset: -5},
			learned(16),
			11,
		},
		{
			"offset applies to the other protocol's count",
			HopPolicy{Default: 8, Max: 255, Offset: -5},
			HopEstimate{Hops: 16, Source: HopSourceLearnedOther},
			11,
		},
		{
			"offset applies to the default",
			HopPolicy{Default: 8, Max: 255, Offset: -5},
			HopEstimate{},
			3,
		},
		{
			"zero offset sends fakes with the hop count",
			HopPolicy{Default: 8, Max: 255},
			learned(16),
			16,
		},
		{
			"positive offset",
			HopPolicy{Default: 8, Max: 255, Offset: 2},
			learned(16),
			18,
		},
		{
			"max caps an overestimate",
			HopPolicy{Default: 8, Max: 20, Offset: -1},
			learned(43),
			19,
		},
		{
			"min raises a small count",
			HopPolicy{Default: 8, Min: 10, Max: 255, Offset: -1},
			learned(5),
			9,
		},
		{
			"default is clamped too",
			HopPolicy{Default: 8, Min: 10, Max: 255, Offset: -1},
			HopEstimate{},
			9,
		},
		{
			"bounds apply before the offset",
			HopPolicy{Default: 8, Min: 3, Max: 10, Offset: -5},
			learned(16),
			5,
		},
		{
			"at least 1 after a large negative offset",
			HopPolicy{Default: 8, Min: 3, Max: 255, Offset: -100},
			learned(16),
			1,
		},
		{
			"at most 255 after a positive offset",
			HopPolicy{Default: 8, Max: 255, Offset: 10},
			learned(250),
			255,
		},
		{
			"zero max means no bound",
			HopPolicy{Default: 8, Offset: -1},
			learned(43),
			42,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, tc.policy.TTL(tc.est))
		})
	}
}

// TestHopPolicyTTL_DefaultOffsetKeepsTTL checks that the default offset of
// -1 gives the TTLs the default offset of 0 gave before, for every hop
// count, learned or not, and every hop count default and bounds.
func TestHopPolicyTTL_DefaultOffsetKeepsTTL(t *testing.T) {
	for _, bounds := range [][2]uint8{
		{0, 255}, // the defaults
		{0, 0},
		{0, 1},
		{0, 20},
		{1, 1},
		{3, 255},
		{10, 15},
		{11, 15},
		{254, 255},
		{255, 255},
	} {
		for _, def := range []uint8{1, 2, 8, 64, 255} {
			before := HopPolicy{Default: def, Min: bounds[0], Max: bounds[1], Offset: 0}
			after := before
			after.Offset = -1

			ests := []HopEstimate{{Source: HopSourceDefault}}
			for hops := range 256 {
				ests = append(ests,
					HopEstimate{Hops: uint8(hops), Source: HopSourceLearned},
					HopEstimate{Hops: uint8(hops), Source: HopSourceLearnedOther},
				)
			}
			for _, est := range ests {
				if !assert.Equal(t,
					ttlBeforeOffsetChange(before, est), after.TTL(est),
					"policy %+v, estimate %+v", after, est,
				) {
					return
				}
			}
		}
	}
}

func TestHopPolicyHops(t *testing.T) {
	p := HopPolicy{Default: 8, Max: 255, Offset: -5}

	assert.Equal(t, uint8(16), p.Hops(learned(16)), "before the offset")
	assert.Equal(
		t,
		uint8(16),
		p.Hops(HopEstimate{Hops: 16, Source: HopSourceLearnedOther}),
	)
	assert.Equal(t, uint8(8), p.Hops(HopEstimate{}))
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

// ttlOf returns the TTL that a packet sent with an initial TTL of 64
// arrives with after hops hops, for hops below 64.
func ttlOf(hops uint8) uint8 { return 64 - hops }

func TestHopEntry_Latest(t *testing.T) {
	var e HopEntry
	assert.Zero(t, e.Latest(), "no sample")

	for i := range uint8(hopWindowSize + 3) {
		e = e.withSample(20 + i)
		assert.Equal(t, 20+i, e.Latest())
	}
	assert.Equal(t, uint8(23), e.Hops, "the least sample in the window")
}
