package desync

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math/bits"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/logging"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/proto"
)

type Segment struct {
	Packet []byte
	Lazy   bool
}

// TLSDesyncer splits the data into chunks and optionally
// disorders packets by manipulating TTL.
type TLSDesyncer struct {
	logger zerolog.Logger
	writer TCPSeqWriter
	hops   HopReader
	seqs   SeqSource
	caps   FakeCapability

	// realPosition returns where, among the n sends of a stuttered
	// segment, the real one goes: a number in [0, n).
	realPosition func(n int) int
}

// NewTLSDesyncer returns a desyncer that sends fake packets with writer,
// to the destinations caps allows; a nil caps allows every destination.
func NewTLSDesyncer(
	logger zerolog.Logger,
	writer TCPSeqWriter,
	hops HopReader,
	seqs SeqSource,
	caps FakeCapability,
) *TLSDesyncer {
	return &TLSDesyncer{
		logger: logger,
		writer: writer,
		hops:   hops,
		seqs:   seqs,
		caps:   caps,

		realPosition: rand.IntN,
	}
}

// PrepareHopTrack registers addrs for TCP hop-count learning, guarded by
// the config so the LRU isn't touched when fakes won't be sent. It does
// nothing when d or its hop store is nil.
func (d *TLSDesyncer) PrepareHopTrack(addrs []netip.Addr, cfg *config.HTTPSOptions) {
	if d == nil || d.hops == nil || cfg.Skip || !cfg.UsesFakes() {
		return
	}
	d.hops.Register(ProtoTCP, addrs)
}

// RegisterHopTrack registers addrs for TCP hop-count and sequence-number
// learning whatever the config, for a caller that dials before it knows
// the config that applies. It does nothing when d or its hop store is nil.
func (d *TLSDesyncer) RegisterHopTrack(addrs []netip.Addr) {
	if d == nil || d.hops == nil {
		return
	}
	d.hops.Register(ProtoTCP, addrs)
}

// Desync sends msg on conn, desynchronized as httpsOpts says. A nil d sends
// msg as is.
func (d *TLSDesyncer) Desync(
	ctx context.Context,
	conn net.Conn,
	msg *proto.TLSMessage,
	httpsOpts *config.HTTPSOptions,
	connOpts *config.ConnOptions,
) (int, error) {
	if d == nil {
		return conn.Write(msg.Raw())
	}

	logger := logging.WithLocalScope(ctx, d.logger, "tls_desync")

	if httpsOpts.Skip {
		logger.Trace().Msg("skip desync for this request")
		return d.sendSegments(ctx, conn, logger, []Segment{{Packet: msg.Raw()}}, nil, nil)
	}

	// Every desync log of this connection carries the SNI it is sent with.
	if start, end, err := msg.ExtractSNIOffset(); err == nil {
		logger = logger.With().Str("sni", string(msg.Raw()[start:end])).Logger()
	}

	// The fakes sent before the Client Hello are cut where it is, so it is
	// split once, before them.
	segments := split(logger, msg.Raw(), httpsOpts)

	// seq tracks the connection's next sequence number while segments are
	// sent; fakes sends the fake packets. Both are nil when no fake packets
	// are sent.
	var seq *SeqAck
	var fakes *fakeSender
	if httpsOpts.UsesFakes() && d.hops != nil && d.writer != nil {
		dstIP := conn.RemoteAddr().(*net.TCPAddr).IP
		if linkScoped(dstIP) {
			logLinkScoped(logger, dstIP)
			return d.sendSegments(ctx, conn, logger, segments, nil, nil)
		}
		if err := checkFake(d.caps, dstIP); err != nil {
			logCannotFake(logger, dstIP, err)
			return d.sendSegments(ctx, conn, logger, segments, nil, nil)
		}

		// Wait for the SYN/ACK first: the sniffer learns the hop count from
		// it too, so the TTL read after it is fresher.
		real := d.learnSeqAck(ctx, logger, conn, httpsOpts)
		est := d.hops.Lookup(ProtoTCP, dstIP)
		if onLocalLink(est) {
			if d.hops.MarkWarned(ProtoTCP, dstIP) {
				warnLocalLink(logger, dstIP)
			} else {
				logger.Debug().Msg("server is on the local link, skipping fake packets")
			}
			return d.sendSegments(ctx, conn, logger, segments, nil, nil)
		}
		seq = &real
		policy := hopPolicy(connOpts)
		oTTL := policy.TTL(est)
		fakes = newFakeSender(d.writer, conn, oTTL, httpsOpts, real)
		logger.Trace().
			Uint32("seq", fakes.fakeStart.Seq).
			Uint32("ack", fakes.fakeStart.Ack).
			Int64("seq_offset", httpsOpts.FakeSeqOffset).
			Int64("ack_offset", httpsOpts.FakeAckOffset).
			Msg("fake sequence numbers")
		if httpsOpts.FakePreflight > 0 {
			n, err := fakes.preflight(ctx, segments)
			if err != nil {
				logger.Warn().Err(err).Msg("failed to send fake packets")
			} else {
				logger.Debug().
					Int("len", n).
					Stringer("hop_source", est.Source).
					Uint8("hops", policy.Hops(est)).
					Uint8("ttl", oTTL).
					Msg("sent fake packets")
			}
		}
	}

	return d.sendSegments(ctx, conn, logger, segments, seq, fakes)
}

// learnSeqAck returns the connection's next sequence numbers, learned
// from its SYN/ACK. If they are not learned, it returns random ones chosen
// once for the connection, so that the segments of each fake still line up.
//
// For a server whose sequence numbers the seq source learns, it waits up
// to opts.SynAckTimeout for the sniffer to process the SYN/ACK. For any
// other, it does not wait.
func (d *TLSDesyncer) learnSeqAck(
	ctx context.Context,
	logger zerolog.Logger,
	conn net.Conn,
	opts *config.HTTPSOptions,
) SeqAck {
	random := SeqAck{Seq: rand.Uint32(), Ack: rand.Uint32()}

	local, lok := conn.LocalAddr().(*net.TCPAddr)
	remote, rok := conn.RemoteAddr().(*net.TCPAddr)
	if d.seqs == nil || !lok || !rok || !d.seqs.LearnsSeq(remote.IP) {
		return random
	}

	start := time.Now()
	sa, ok := d.seqs.Wait(ctx, SeqKey(local, remote), opts.SynAckTimeout)
	logger.Trace().
		Bool("learned", ok).
		Dur("waited", time.Since(start)).
		Msg("waited for syn/ack")
	if !ok {
		return random
	}

	return sa
}

// onLocalLink reports whether est puts the server on the local link (a
// learned 0 hops). No TTL can stop a fake packet before such a server, and
// no DPI can sit in between, so fakes are pointless and only risk the
// connection.
func onLocalLink(est HopEstimate) bool {
	return est.Learned() && est.Hops == 0
}

// linkScoped reports whether ip is a link-local unicast or a multicast
// address, of either family. Such a destination is on the local link, or
// reached without a router in between, so no DPI can sit before it and
// fakes are pointless, whatever hop count is learned.
func linkScoped(ip net.IP) bool {
	return ip.IsLinkLocalUnicast() || ip.IsMulticast()
}

// logLinkScoped logs, at debug level only as such destinations are
// expected, that the fake packets to ip are skipped because it is
// link-scoped.
func logLinkScoped(logger zerolog.Logger, ip net.IP) {
	logger.Debug().
		Str("dst", ip.String()).
		Msg("link-local or multicast destination, skipping fake packets")
}

// warnLocalLink warns that the fake packets to the server at ip are
// skipped because it is on the local link, which also reveals a wrong hop
// count when the server is not meant to be local. Desyncers warn once per
// destination.
func warnLocalLink(logger zerolog.Logger, ip net.IP) {
	logger.Warn().
		Str("dst", ip.String()).
		Msg("server is on the local link, skipping fake packets")
}

// cannotFakeWarned holds the keys of the causes desyncers have already
// warned about when skipping fake packets. See cannotFakeKey.
var cannotFakeWarned sync.Map

// checkFake returns why fake packets cannot be sent to dst, or nil when
// they can. A nil caps lets them be sent anywhere.
func checkFake(caps FakeCapability, dst net.IP) error {
	if caps == nil {
		return nil
	}
	return caps.CanFake(dst)
}

// logCannotFake logs that the fake packets to the server at ip are skipped
// for the reason in err. Desyncers warn the first time per cause in the
// process, and log at debug level after that.
func logCannotFake(logger zerolog.Logger, ip net.IP, err error) {
	event := logger.Debug()
	if _, seen := cannotFakeWarned.LoadOrStore(cannotFakeKey(err), struct{}{}); !seen {
		event = logger.Warn()
	}
	event = event.Str("dst", ip.String())

	reason := err.Error()
	var off *FakesOffError
	if errors.As(err, &off) {
		reason = off.Reason
		event = event.Str("family", off.Family.String())
	}
	event.Str("reason", reason).Msg("skipping fake packets")
}

// cannotFakeKey returns the key of the cause of err for warning once per
// cause. The reason of a FakesOffError may name the destination, so its
// key is its family and kind instead, and the keys stay few. Other errors
// are fixed texts.
func cannotFakeKey(err error) string {
	var off *FakesOffError
	if errors.As(err, &off) {
		return off.Family.String() + "/" + off.Kind
	}
	return err.Error()
}

// hopPolicy returns the policy that turns a hop count estimate into the
// TTL of fake packets, from the hop-count options of the connection, which
// a matched rule may override.
func hopPolicy(o *config.ConnOptions) HopPolicy {
	return HopPolicy{
		Default: o.HopCountDefault,
		Min:     o.HopCountMin,
		Max:     o.HopCountMax,
		Offset:  o.HopCountOffset,
	}
}

// fakeSeqAck adds opts.FakeSeqOffset and opts.FakeAckOffset to the
// connection's real sequence numbers. The uint32 conversion of a negative
// offset wraps, which is what we want (mod 2^32).
func fakeSeqAck(real SeqAck, opts *config.HTTPSOptions) SeqAck {
	return SeqAck{
		Seq: real.Seq + uint32(opts.FakeSeqOffset),
		Ack: real.Ack + uint32(opts.FakeAckOffset),
	}
}

// sendSegments sends the segmented Client Hello sequentially. If seq is not
// nil, it is advanced by every byte written so that it always holds the
// connection's next sequence number. If fakes is not nil and stutter is
// enabled, each segment goes out with opts.FakeStutter fake copies of it,
// at a random position among them.
func (d *TLSDesyncer) sendSegments(
	ctx context.Context,
	conn net.Conn,
	logger zerolog.Logger,
	segments []Segment,
	seq *SeqAck,
	fakes *fakeSender,
) (int, error) {
	var isIPv4 bool
	if tcpAddr, ok := conn.LocalAddr().(*net.TCPAddr); ok {
		isIPv4 = netutil.FamilyOfIP(tcpAddr.IP) == netutil.FamilyV4
	}

	var ttlErrored bool
	setTTLWrap := func(ttl uint8) {
		if err := netutil.SetTTL(conn, isIPv4, ttl); err != nil {
			logger.Warn().Err(err).Msg("failed to set TTL, continuing without modifying ttl")
			ttlErrored = true
		}
	}

	defaultTTL := getDefaultTTL()
	stuttering := fakes != nil && seq != nil && fakes.opts.FakeStutter > 0

	total, stuttered := 0, 0
	var stutterErr error
	// stutter sends count copies of chunk, which starts at real, until a
	// copy fails; after that, no more copies are sent.
	stutter := func(chunk []byte, real SeqAck, count int) {
		if stutterErr != nil || count == 0 {
			return
		}
		n, err := fakes.stutter(ctx, chunk, real, count)
		stuttered += n
		stutterErr = err
	}
	for _, chunk := range segments {
		var before, after int
		if stuttering {
			copies := int(fakes.opts.FakeStutter)
			before = d.realPosition(copies + 1)
			after = copies - before
		}
		var start SeqAck
		if seq != nil {
			start = *seq
		}
		stutter(chunk.Packet, start, before)

		if !ttlErrored && chunk.Lazy {
			setTTLWrap(1)
		}

		n, err := conn.Write(chunk.Packet)
		total += n
		if seq != nil {
			seq.Seq += uint32(n)
		}
		if err != nil {
			return total, err
		}

		if !ttlErrored && chunk.Lazy {
			setTTLWrap(defaultTTL)
		}

		stutter(chunk.Packet, start, after)
	}

	if stutterErr != nil {
		logger.Warn().Err(stutterErr).Msg("failed to send stutter fakes")
	} else if stuttering {
		logger.Debug().
			Int("len", stuttered).
			Int("segments", len(segments)).
			Msg("sent stutter fakes")
	}

	return total, nil
}

// split cuts the real Client Hello raw as opts.SplitMode says.
func split(
	logger zerolog.Logger,
	raw []byte,
	opts *config.HTTPSOptions,
) []Segment {
	mode := opts.SplitMode
	var segments []Segment
	var err error
	switch mode {
	case config.HTTPSSplitModeSNI:
		var start, end int
		start, end, err = proto.SNIOffset(raw)
		if err != nil {
			break
		}
		segments, err = splitSNI(raw, start, end, opts.Disorder)
	case config.HTTPSSplitModeRandom:
		mask := genPatternMask()
		segments, err = splitMask(raw, mask, opts.Disorder)
	case config.HTTPSSplitModeChunk:
		segments, err = splitChunks(raw, int(opts.ChunkSize), opts.Disorder)
	case config.HTTPSSplitModeFirstByte:
		segments, err = splitFirstByte(raw, opts.Disorder)
	case config.HTTPSSplitModeCustom:
		segments, err = applySegmentPlans(raw, opts.CustomSplit)
	case config.HTTPSSplitModeNone:
		segments = []Segment{{Packet: raw}}
	default:
		logger.Debug().Msgf("unsupprted split mode '%s'. proceed without split", mode)
		segments = []Segment{{Packet: raw}}
	}

	logger.Debug().
		Int("len", len(segments)).
		Str("mode", mode.String()).
		Str("kind", "real").
		Bool("disorder", opts.Disorder).
		Msg("segments ready")

	if err != nil {
		logger.Debug().Err(err).
			Str("kind", "real").
			Msgf("error processing split mode '%s', fallback to 'none'", mode)
		segments = []Segment{{Packet: raw}}
	}

	return segments
}

func splitChunks(raw []byte, size int, disorder bool) ([]Segment, error) {
	lenRaw := len(raw)

	if lenRaw == 0 {
		return nil, fmt.Errorf("empty data")
	}

	if size == 0 {
		return nil, fmt.Errorf("size == 0")
	}

	capacity := (lenRaw + size - 1) / size
	chunks := make([]Segment, 0, capacity)

	curDisorder := true
	for len(raw) > 0 {
		n := min(len(raw), size)
		chunks = append(chunks, Segment{Packet: raw[:n], Lazy: curDisorder && disorder})
		raw = raw[n:]
		curDisorder = !curDisorder
	}

	return chunks, nil
}

func splitFirstByte(raw []byte, disorder bool) ([]Segment, error) {
	if len(raw) < 2 {
		return nil, fmt.Errorf("len(raw) is less than 2")
	}

	return []Segment{
		{Packet: raw[:1], Lazy: disorder && true},
		{Packet: raw[1:], Lazy: false},
	}, nil
}

func splitSNI(raw []byte, start, end int, disorder bool) ([]Segment, error) {
	lenRaw := len(raw)

	if lenRaw == 0 {
		return nil, fmt.Errorf("empty data")
	}

	if start > end {
		return nil, fmt.Errorf("invalid start, end pos (start > end)")
	}

	if start < 0 || lenRaw <= start || end < 0 || lenRaw <= end {
		return nil, fmt.Errorf("invalid start, end pos (out of range)")
	}

	curDisorder := true
	segments := make([]Segment, 0, lenRaw)
	segments = append(segments, Segment{Packet: raw[:start]})
	for i := range end - start {
		segments = append(segments, Segment{
			Packet: []byte{raw[start+i]},
			Lazy:   curDisorder && disorder,
		})
		curDisorder = !curDisorder
	}

	segments = append(segments, Segment{
		Packet: raw[end:],
		Lazy:   curDisorder && disorder,
	})

	return segments, nil
}

func splitMask(raw []byte, mask uint64, disorder bool) ([]Segment, error) {
	lenRaw := len(raw)

	if lenRaw == 0 {
		return nil, fmt.Errorf("empty data")
	}

	curDisorder := true
	segments := make([]Segment, 0, lenRaw)
	start := 0
	curBit := uint64(1)
	for i := range lenRaw {
		if mask&curBit == curBit {
			if i > start {
				segments = append(segments, Segment{
					Packet: raw[start:i],
					Lazy:   curDisorder && disorder,
				})
				curDisorder = !curDisorder
			}

			segments = append(segments, Segment{
				Packet: raw[i : i+1],
				Lazy:   curDisorder && disorder,
			})

			start = i + 1
			curDisorder = !curDisorder
		}

		curBit = bits.RotateLeft64(curBit, 1)
	}

	if lenRaw > start {
		segments = append(segments, Segment{
			Packet: raw[start:lenRaw],
			Lazy:   curDisorder && disorder,
		})
	}

	return segments, nil
}

func (d *TLSDesyncer) String() string {
	return "split"
}

func applySegmentPlans(
	raw []byte,
	plans []config.SegmentPlan,
) ([]Segment, error) {
	sniStart, _, err := proto.SNIOffset(raw)
	if err != nil {
		return nil, err
	}

	type splitPoint struct {
		at   int
		lazy bool
	}

	points := make([]splitPoint, 0, len(plans))
	for _, s := range plans {
		base := 0
		if s.From == config.SegmentFromSNI {
			base = sniStart
		}

		at := base + s.At
		if s.Noise > 0 {
			at += rand.IntN(s.Noise*2+1) - s.Noise
		}
		at = max(0, min(at, len(raw)))

		points = append(points, splitPoint{at: at, lazy: s.Lazy})
	}

	slices.SortFunc(points, func(a, b splitPoint) int {
		return cmp.Compare(a.at, b.at)
	})

	var segments []Segment
	prvAt := 0
	for _, p := range points {
		if p.at == prvAt {
			continue
		}
		segments = append(segments, Segment{
			Packet: raw[prvAt:p.at],
			Lazy:   p.lazy,
		})
		prvAt = p.at
	}

	if prvAt < len(raw) {
		segments = append(segments, Segment{Packet: raw[prvAt:]})
	}

	return segments, nil
}

func getDefaultTTL() uint8 {
	return 64
}

// --- Helper Functions (Low-level Syscall) ---

// genPatternMask generates a pseudo-random 64-bit mask used for determining
// split points or disorder indices in the packet fragmentation process.
//
// Instead of relying on slow modulo operations or heavy PRNG calls,
// it utilizes a lightweight Xorshift algorithm to mutate the seed for each byte.
// This ensures a high-performance, non-deterministic pattern distribution
// where at least one bit is set in every 8-bit block.
func genPatternMask() uint64 {
	// Initialize the seed using the default PRNG.
	// This is called once per generation, so the cost is negligible.
	seed := rand.Uint()

	var ret uint64 = 0

	// Block 0 [0-7 bits]:
	// Ensure LSB is always 1 to guarantee at least one operation at the start.
	// The second bit is placed randomly within the remaining 7 bits.
	ret |= uint64(0b10101001)

	// Block 1 [8-15 bits]:
	// Place 2 bits randomly within this byte using the mutated seed.
	seed ^= (seed >> 13)
	ret |= uint64(bits.RotateLeft8(0b10000000, int(seed))) << 8
	seed ^= (seed << 11)
	ret |= uint64(bits.RotateLeft8(0b10000000, -int(seed%7)+1)) << 8

	// Block 2 [16-23 bits]:
	seed ^= (seed >> 17)
	ret |= uint64(bits.RotateLeft8(0b00000001, int(seed))) << 16
	// ret |= uint64(0b00000001) << 16
	// ret |= uint64(bits.RotateLeft8(0b00000001, int(seed%3)+2)) << 16
	// ret |= uint64(bits.RotateLeft8(0b00000001, int(seed%4)+4)) << 16

	// Block 3 [24-31 bits]:
	seed ^= (seed << 5)
	ret |= uint64(bits.RotateLeft8(0b00000001, int(seed))) << 24

	// Block 4 [32-39 bits]:
	seed ^= (seed >> 12)
	// ret |= uint64(bits.RotateLeft8(0b00000001, int(seed))) << 32
	ret |= uint64(bits.RotateLeft8(0b00000001, int(seed%2))) << 32
	ret |= uint64(bits.RotateLeft8(0b00000001, int(seed%3)+2)) << 32
	ret |= uint64(bits.RotateLeft8(0b00000001, int(seed%3)+5)) << 32

	// Block 5 [40-47 bits]:
	seed ^= (seed << 25)
	ret |= uint64(bits.RotateLeft8(0b00000001, int(seed))) << 40

	// Block 6 [48-55 bits]:
	seed ^= (seed >> 27)
	ret |= uint64(bits.RotateLeft8(0b00000001, int(seed))) << 48

	// Block 7 [56-63 bits]:
	seed ^= (seed << 13)
	ret |= uint64(bits.RotateLeft8(0b00000001, int(seed))) << 56

	return ret
}
