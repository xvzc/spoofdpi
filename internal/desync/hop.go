package desync

import (
	"net"
	"net/netip"
	"sync"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/cache"
	"github.com/xvzc/spoofdpi/internal/netutil"
)

// hopEstimatorCapacity is the number of destinations a HopEstimator keeps.
// An IP takes one entry per protocol.
const hopEstimatorCapacity = 16384

// hopWindowSize is the number of recent hop count samples a HopEntry keeps
// in its window. The hop count measured to one IP varies between
// connections, for example 8, 10 and 12 to the same anycast address, since
// each can take a different return path. An overestimate lets the fake
// packets reach the server, so the least sample in the window is used.
//
// TCP adds one sample per SYN/ACK, so the window spans recent connections.
// UDP adds one per captured packet, so it spans recent packets, mostly of
// the latest flow.
const hopWindowSize = 8

// Proto is the transport protocol a hop count is learned over.
type Proto uint8

const (
	ProtoTCP Proto = iota
	ProtoUDP
)

func (p Proto) String() string {
	if p == ProtoUDP {
		return "udp"
	}
	return "tcp"
}

// other returns the protocol that is not p.
func (p Proto) other() Proto {
	if p == ProtoUDP {
		return ProtoTCP
	}
	return ProtoUDP
}

// HopKey is the key of a destination in a HopEstimator.
type HopKey struct {
	Proto Proto
	IP    netutil.IPKey
}

// Bytes returns the IP's bytes only, so that both protocols of an IP share
// a cache shard.
func (k HopKey) Bytes() []byte { return k.IP.Bytes() }

// HopEntry is a HopEstimator entry.
type HopEntry struct {
	Hops    uint8 // the least sample in the window; 0 until Learned
	Learned bool  // learned from a captured packet, not only registered

	window [hopWindowSize]uint8 // the most recent samples, a ring
	count  uint8                // number of samples filled, up to hopWindowSize
	next   uint8                // index in window the next sample goes to
}

// Latest returns the newest sample of e, 0 if it has none.
func (e HopEntry) Latest() uint8 {
	if e.count == 0 {
		return 0
	}
	return e.window[(e.next+hopWindowSize-1)%hopWindowSize]
}

// withSample returns e with hops added as its newest sample, replacing the
// oldest one when full, and Hops set to the least sample.
func (e HopEntry) withSample(hops uint8) HopEntry {
	e.window[e.next] = hops
	e.next = (e.next + 1) % hopWindowSize
	e.count = min(e.count+1, hopWindowSize)
	e.Hops = e.window[0]
	for _, h := range e.window[1:e.count] {
		e.Hops = min(e.Hops, h)
	}
	e.Learned = true
	return e
}

// HopSource is where the hop count of a HopEstimate comes from.
type HopSource uint8

const (
	// HopSourceDefault: no hop count was learned for the IP, or it is not
	// in the store, so the configured default applies.
	HopSourceDefault HopSource = iota
	// HopSourceLearned: learned over the protocol it was looked up for.
	HopSourceLearned
	// HopSourceLearnedOther: learned over the other protocol only.
	HopSourceLearnedOther
)

func (s HopSource) String() string {
	switch s {
	case HopSourceLearned:
		return "learned"
	case HopSourceLearnedOther:
		return "learned-other"
	default:
		return "default"
	}
}

// HopEstimate is the hop count to a destination, and where it comes from.
type HopEstimate struct {
	Hops   uint8 // the learned hop count; 0 unless Learned
	Source HopSource
}

// MarshalZerologObject logs the source of e, and its hop count only when it
// is learned: a default has none.
func (e HopEstimate) MarshalZerologObject(ev *zerolog.Event) {
	ev.Stringer("hop_source", e.Source)
	if e.Learned() {
		ev.Uint8("hops", e.Hops)
	}
}

// Learned reports whether Hops was learned, over either protocol.
func (e HopEstimate) Learned() bool {
	return e.Source == HopSourceLearned || e.Source == HopSourceLearnedOther
}

// OnLocalLink reports whether e puts the server on the local link: a learned
// hop count of 0.
func (e HopEstimate) OnLocalLink() bool {
	return e.Learned() && e.Hops == 0
}

// HopRegistry is where the desyncers register the destinations whose hop
// count is to be learned, and get the hop counts learned. *HopEstimator
// implements it. The interface exists so that a caller can change what the
// desyncers are told: the probe wraps a HopEstimator so that Lookup reports
// no hop count, and fakes are sent whatever hop count is learned, while
// registering still lets the sniffers learn. Tests use stubs with fixed hop
// counts.
type HopRegistry interface {
	// Register registers addrs for hop-count learning over p.
	Register(p Proto, addrs []netip.Addr)
	// Lookup returns the hop count to ip over p.
	Lookup(p Proto, ip net.IP) HopEstimate
}

var _ HopRegistry = (*HopEstimator)(nil)

// HopEstimator estimates the hop count to each destination, a protocol and
// an IP, from the TTLs of the packets the sniffers capture from it, and keeps
// the estimates in an LRU cache. Only registered destinations are learned.
// The estimate is the least hop count of the recent packets (see
// hopWindowSize), and a destination not learned over one protocol gets the
// one learned over the other (see Lookup).
type HopEstimator struct {
	entries cache.Cache[HopKey, HopEntry]
	// mu makes each read-modify-write of an entry atomic, so that
	// concurrent Learns do not lose each other's samples. Register only
	// inserts, and Lookup only reads.
	mu sync.Mutex
}

// NewHopEstimator returns an empty HopEstimator.
func NewHopEstimator() *HopEstimator {
	return newHopEstimator(
		cache.NewLRUCache[HopKey, HopEntry](16, hopEstimatorCapacity, nil),
	)
}

func newHopEstimator(entries cache.Cache[HopKey, HopEntry]) *HopEstimator {
	return &HopEstimator{entries: entries}
}

// Register registers addrs for hop-count learning over p. Destinations
// that are already registered keep their entry.
func (s *HopEstimator) Register(p Proto, addrs []netip.Addr) {
	for _, addr := range addrs {
		s.entries.Set(
			HopKey{Proto: p, IP: netutil.IPKeyFromAddr(addr)},
			HopEntry{},
			cache.Options().WithSkipExisting(true),
		)
	}
}

// Learn adds the hop count estimated from ttlLeft, the TTL or hop limit a
// packet from ip arrived with (see EstimateHops), as a sample of the hop
// count to ip over p if that destination is registered, and reports
// whether it is. prev and cur are its entry before and after. When it is
// not registered, cur is the zero HopEntry and prev is not to be used.
func (s *HopEstimator) Learn(
	p Proto,
	ip net.IP,
	ttlLeft uint8,
) (prev, cur HopEntry, registered bool) {
	key := HopKey{Proto: p, IP: netutil.NewIPKey(ip)}
	s.mu.Lock()
	defer s.mu.Unlock()
	// The update-only Set decides whether key is registered, so a key
	// evicted after this Get is not re-inserted.
	prev, _ = s.entries.Get(key)
	cur = prev.withSample(EstimateHops(ttlLeft))
	registered = s.entries.Set(
		key,
		cur,
		cache.Options().WithUpdateExistingOnly(true),
	)
	if !registered {
		return prev, HopEntry{}, false
	}
	return prev, cur, true
}

// Lookup returns the hop count to ip over p, the least sample in its
// window: the one learned over p, or else the one learned over the other
// protocol, or else HopSourceDefault, whether ip is in the store or not.
func (s *HopEstimator) Lookup(p Proto, ip net.IP) HopEstimate {
	ipKey := netutil.NewIPKey(ip)
	if own, _ := s.entries.Get(HopKey{Proto: p, IP: ipKey}); own.Learned {
		return HopEstimate{Hops: own.Hops, Source: HopSourceLearned}
	}
	if other, _ := s.entries.Get(HopKey{Proto: p.other(), IP: ipKey}); other.Learned {
		return HopEstimate{Hops: other.Hops, Source: HopSourceLearnedOther}
	}
	return HopEstimate{Source: HopSourceDefault}
}

// FakeTTLPolicy turns a hop count estimate into the TTL of fake packets.
//
// It is in TTL units: Default is a TTL, and Offset is added to a learned hop
// count to get one. Min and Max bound the TTL that results either way.
type FakeTTLPolicy struct {
	Default uint8 // TTL while no hop count is learned
	Offset  int8  // added to a learned hop count, not to Default
	Min     uint8 // lower bound of the TTL
	Max     uint8 // upper bound of the TTL
}

// TTL returns the TTL for fake packets to a server whose hop count
// estimate is est: the learned hop count plus Offset, or Default if none was
// learned, clamped to [Min, Max]. The result is between 1 and 255 whatever
// the policy, since a TTL of 0 would never leave the host.
func (p FakeTTLPolicy) TTL(est HopEstimate) uint8 {
	ttl := int(p.Default)
	if est.Learned() {
		ttl = int(est.Hops) + int(p.Offset)
	}
	ttl = min(max(ttl, int(p.Min)), int(p.Max))

	return uint8(min(max(ttl, 1), 255))
}

// EstimateHops estimates the number of hops a packet took from the TTL or
// hop limit it arrived with, assuming the sender started from the nearest
// common initial TTL (64, 128 or 255). This logic is based on the hop
// counting mechanism from GoodbyeDPI. It returns 0 when the TTL is
// unchanged, i.e. the sender is on the local link.
func EstimateHops(ttlLeft uint8) uint8 {
	var initial uint8
	switch {
	case ttlLeft <= 64:
		initial = 64
	case ttlLeft <= 128:
		initial = 128
	default:
		initial = 255
	}
	return initial - ttlLeft
}
