package desync

import (
	"context"
	"fmt"
	"math/bits"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/logging"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/proto"
)

// TCPFlowCursorSource gives the cursors learned for TCP connections.
// *TCPStack implements it in production. The interface exists so that tests
// outside desync, which cannot make a TCPStack learn without opening a
// capture handle, can give the desyncer a *TCPFlowCursorStore that they fill
// themselves, or a stub.
type TCPFlowCursorSource interface {
	// Wait returns the cursor learned for key, as TCPFlowCursorStore.Wait
	// does. ok is false when none is learned; a source that does not capture
	// the SYN/ACKs of the destination of key returns at once.
	Wait(
		ctx context.Context,
		key netutil.NATKey,
		timeout time.Duration,
	) (TCPFlowCursor, bool)
}

// SegmentConn is a connection whose owner sends the TCP segments of the
// Client Hello itself, as intercept mode does.
type SegmentConn interface {
	net.Conn
	// MSS returns the largest payload of one segment of the connection.
	MSS() int
	// DelayWrites makes the writes that follow delayed (on) or not: a
	// delayed piece is held back, and the owner sends it after Desync
	// returns, not on DelayWrites(false). A failed call leaves the
	// previous mode in place.
	DelayWrites(on bool) error
}

// TLSDesyncer splits the data into chunks and optionally
// disorders packets by manipulating TTL.
type TLSDesyncer struct {
	logger  zerolog.Logger
	writer  TCPFakeWriter
	hops    HopRegistry
	cursors TCPFlowCursorSource
	caps    FakeCapability

	// newRand returns the source of the random choices of one Client Hello.
	// A *rand.Rand is not safe for concurrent use and a desyncer is shared
	// by all connections, so each Desync makes its own; tests replace it to
	// fix the choices.
	newRand func() *rand.Rand
}

// NewTLSDesyncer returns a desyncer that sends fake packets with writer,
// to the destinations caps allows; a nil caps allows every destination.
func NewTLSDesyncer(
	logger zerolog.Logger,
	writer TCPFakeWriter,
	hops HopRegistry,
	cursors TCPFlowCursorSource,
	caps FakeCapability,
) *TLSDesyncer {
	return &TLSDesyncer{
		logger:  logger,
		writer:  writer,
		hops:    hops,
		cursors: cursors,
		caps:    caps,

		newRand: func() *rand.Rand {
			return rand.New(rand.NewPCG(rand.Uint64(), rand.Uint64()))
		},
	}
}

// PreparePassiveLearning registers addrs, the addresses a connection is
// about to dial, so that the sniffers learn the hop count and the sequence
// numbers of the connection from its SYN/ACK; they learn nothing for an
// address that is not registered. The caller decides whether the
// connection may send fakes. It does nothing when d or its hop registry is
// nil.
func (d *TLSDesyncer) PreparePassiveLearning(addrs []netip.Addr) {
	if d == nil || d.hops == nil {
		return
	}
	d.hops.Register(ProtoTCP, addrs)
}

// TLSDesyncResult is what Desync did with a Client Hello.
type TLSDesyncResult struct {
	Written int   // bytes of the real Client Hello written
	Pieces  int   // pieces it was sent in
	Delayed []int // 0-based indices of the pieces sent delayed; nil when none were
}

// Desync sends hello on conn, desynchronized as the tls-* options of opts
// say, with fake packets at the TTL its fake-ttl options give, and returns
// what it did. Without opts.TLSFakePreflightData, the preflight fakes are a
// Client Hello for opts.SafeSNI. A nil d sends hello as is.
func (d *TLSDesyncer) Desync(
	ctx context.Context,
	conn net.Conn,
	hello *proto.TLSClientHello,
	opts *config.DesyncOptions,
) (TLSDesyncResult, error) {
	if d == nil {
		n, err := conn.Write(hello.Raw())
		return TLSDesyncResult{Written: n, Pieces: 1, Delayed: nil}, err
	}

	logger := logging.WithLocalScope(ctx, d.logger, "tls_desync")
	rng := d.newRand()

	if opts.TLSSkip {
		logger.Trace().Msg("skip desync for this request")
		return d.sendSegments(
			ctx, logger, conn, [][]byte{hello.Raw()}, nil, nil, nil, nil, opts,
		)
	}

	// Every desync log of this connection carries the SNI it is sent with.
	if sni := hello.SNI(); sni != "" {
		logger = logger.With().Str("sni", sni).Logger()
	}

	// The fakes sent before the Client Hello are cut where it is, so its
	// cuts are planned once, before them.
	cuts, pieces, delayed := split(logger, hello, rng, opts)

	// cursor tracks the connection's next sequence numbers while segments
	// are sent; fakes sends the fake packets. Both are nil when no fake
	// packets are sent.
	var cursor *TCPFlowCursor
	var fakes *tcpFakeSender
	if opts.TLSUsesFakes() && d.hops != nil && d.writer != nil {
		dstIP := conn.RemoteAddr().(*net.TCPAddr).IP
		// A link-scoped destination is reached without a router, so no
		// DPI can sit before it and fakes are pointless.
		if netutil.IsLinkScoped(dstIP) {
			logger.Debug().
				Str("dst", dstIP.String()).
				Msg("link-local or multicast destination, skipping fake packets")
			return d.sendSegments(
				ctx, logger, conn, pieces, delayed, nil, nil, nil, opts,
			)
		}
		if d.caps != nil {
			if err := d.caps.Check(dstIP); err != nil {
				logger.Debug().
					Str("dst", dstIP.String()).
					Err(err).
					Msg("skipping fake packets")
				return d.sendSegments(
					ctx, logger, conn, pieces, delayed, nil, nil, nil, opts,
				)
			}
		}

		// Wait for the SYN/ACK first: the sniffer learns the hop count from
		// it too, so the TTL read after it is fresher.
		real := d.learnCursor(ctx, logger, conn, opts)
		est := d.hops.Lookup(ProtoTCP, dstIP)
		// No TTL can stop a fake packet before a server on the local link,
		// and no DPI can sit in between, so fakes are pointless and only
		// risk the connection. It also reveals a wrong hop count when the
		// server is not meant to be local.
		if est.OnLocalLink() {
			logger.Debug().
				Str("dst", dstIP.String()).
				Msg("server is on the local link, skipping fake packets")
			return d.sendSegments(
				ctx, logger, conn, pieces, delayed, nil, nil, nil, opts,
			)
		}
		cursor = &real
		oTTL := FakeTTL(opts, est)
		fakes = newTCPFakeSender(
			d.writer,
			conn,
			oTTL,
			fakeMSS(conn, opts.TLSFakeBadMD5Sig),
			opts.TLSFakeBadMD5Sig,
		)
		fakeStart := real.Offset(opts.TLSFakeSeqOffset, opts.TLSFakeAckOffset)
		logger.Trace().
			Uint32("seq", fakeStart.Seq).
			Uint32("ack", fakeStart.Ack).
			Int64("seq_offset", opts.TLSFakeSeqOffset).
			Int64("ack_offset", opts.TLSFakeAckOffset).
			Msg("fake sequence numbers")
		if opts.TLSFakePreflight > 0 {
			fake, fakeSNI, err := preflightData(hello, opts)
			var n int
			if err == nil {
				n, err = d.sendPreflight(ctx, fake, cuts, fakes, fakeStart, opts)
			}
			if err != nil {
				logger.Warn().Err(err).Msg("failed to send fake packets")
			} else {
				logger.Debug().
					Int("len", n).
					Str("fake_sni", fakeSNI).
					Int("fake_len", len(fake)).
					EmbedObject(est).
					Uint8("ttl", oTTL).
					Msg("sent fake packets")
			}
		}
	}

	var realPos []int
	if fakes != nil && cursor != nil && opts.TLSFakeStutter > 0 {
		realPos = planStutter(len(pieces), int(opts.TLSFakeStutter), rng)
	}

	return d.sendSegments(
		ctx, logger, conn, pieces, delayed, realPos, cursor, fakes, opts,
	)
}

// learnCursor returns the connection's next cursor, learned from its
// SYN/ACK. If it is not learned, it returns a random one chosen
// once for the connection, so that the segments of each fake still line up.
//
// It waits up to opts.TLSSynAckTimeout for the sniffer to process the
// SYN/ACK, or not at all when the TCPFlowCursorSource does not capture the
// SYN/ACKs of the server.
func (d *TLSDesyncer) learnCursor(
	ctx context.Context,
	logger zerolog.Logger,
	conn net.Conn,
	opts *config.DesyncOptions,
) TCPFlowCursor {
	local, lok := conn.LocalAddr().(*net.TCPAddr)
	remote, rok := conn.RemoteAddr().(*net.TCPAddr)
	if d.cursors == nil || !lok || !rok {
		return randomCursor()
	}

	start := time.Now()
	cursor, ok := d.cursors.Wait(
		ctx,
		TCPFlowCursorKey(local, remote),
		opts.TLSSynAckTimeout,
	)
	logger.Trace().
		Bool("learned", ok).
		Dur("waited", time.Since(start)).
		Msg("waited for syn/ack")
	if !ok {
		return randomCursor()
	}
	return cursor
}

// planStutter returns, for each of n pieces, the position of the real
// piece among its copies fake copies, in the order they are sent: 0 sends
// it first, copies sends it last.
func planStutter(n, copies int, rng *rand.Rand) (realPos []int) {
	realPos = make([]int, n)
	for i := range realPos {
		realPos[i] = rng.IntN(copies + 1)
	}
	return realPos
}

// sendSegments sends the pieces of the Client Hello sequentially, each one
// that delayed marks with TTL 1, after which the socket goes back to the
// TTL it had before the first such piece; delayed is nil when none is. A
// SegmentConn delays those pieces with DelayWrites instead, and its TTL is
// left alone. If cursor is not nil, it is advanced by every byte written so
// that it always holds the connection's next sequence numbers. If realPos
// is not nil, each piece goes out with opts.TLSFakeStutter fake copies of
// it, sent with fakes from cursor, which must then not be nil; realPos[i]
// is the position, among the copies in send order, of piece i, not a byte
// position.
//
// The result lists as Delayed only the pieces written delayed.
func (d *TLSDesyncer) sendSegments(
	ctx context.Context,
	logger zerolog.Logger,
	conn net.Conn,
	pieces [][]byte,
	delayed []bool,
	realPos []int,
	cursor *TCPFlowCursor,
	fakes *tcpFakeSender,
	opts *config.DesyncOptions,
) (TLSDesyncResult, error) {
	var isIPv4 bool
	if tcpAddr, ok := conn.LocalAddr().(*net.TCPAddr); ok {
		isIPv4 = netutil.FamilyOfIP(tcpAddr.IP) == netutil.FamilyV4
	}

	// lowTTL reports whether the socket's TTL is 1, or a SegmentConn delays
	// its writes: a piece written then is delayed, even after a failed
	// restore.
	var ttlErrored, lowTTL bool
	// setTTLWrap sets the TTL with set, which lowers it to 1 when low is
	// true and restores it otherwise.
	setTTLWrap := func(set func() error, low bool) {
		if err := set(); err != nil {
			logger.Warn().Err(err).Msg("failed to set TTL, continuing without modifying ttl")
			ttlErrored = true
			return
		}
		lowTTL = low
	}
	var lowerTTL, restoreOriginalTTL func() error
	if sc, ok := conn.(SegmentConn); ok {
		lowerTTL = func() error { return sc.DelayWrites(true) }
		restoreOriginalTTL = func() error { return sc.DelayWrites(false) }
	} else {
		lowerTTL = func() error { return netutil.SetTTL(conn, isIPv4, 1) }
		var restoreTTL int
		if slices.Contains(delayed, true) {
			restoreTTL = originalTTL(logger, conn, isIPv4)
		}
		restoreOriginalTTL = func() error {
			return netutil.RestoreTTL(conn, isIPv4, restoreTTL)
		}
	}
	stuttering := realPos != nil

	res := TLSDesyncResult{Written: 0, Pieces: len(pieces), Delayed: nil}
	stuttered := 0
	var stutterErr error
	// stutter sends count copies of chunk, which starts at real, at its
	// sequence numbers plus fake-seq-offset and fake-ack-offset, until a
	// copy fails; after that, no more copies are sent.
	stutter := func(chunk []byte, real TCPFlowCursor, count int) {
		if !stuttering || stutterErr != nil || count == 0 {
			return
		}
		fakeSeq := real.Offset(opts.TLSFakeSeqOffset, opts.TLSFakeAckOffset)
		for range count {
			n, err := fakes.write(chunk, fakeSeq)
			if err != nil {
				stutterErr = err
				return
			}
			stuttered += n
		}
	}
	for i, chunk := range pieces {
		lazy := delayed != nil && delayed[i]
		var pos int
		if stuttering {
			pos = realPos[i]
		}
		var start TCPFlowCursor
		if cursor != nil {
			start = *cursor
		}
		stutter(chunk, start, pos)

		if !ttlErrored && lazy {
			setTTLWrap(lowerTTL, true)
		}

		n, err := conn.Write(chunk)
		res.Written += n
		if cursor != nil {
			*cursor = cursor.Advance(n)
		}
		if lowTTL && n > 0 {
			res.Delayed = append(res.Delayed, i)
		}
		if err != nil {
			return res, err
		}

		if !ttlErrored && lazy {
			setTTLWrap(restoreOriginalTTL, false)
		}

		stutter(chunk, start, int(opts.TLSFakeStutter)-pos)
	}

	if stutterErr != nil {
		logger.Warn().Err(stutterErr).Msg("failed to send stutter fakes")
	} else if stuttering {
		logger.Debug().
			Int("len", stuttered).
			Int("segments", len(pieces)).
			Msg("sent stutter fakes")
	}

	return res, nil
}

// preflightData returns the fake Client Hello sent before hello, and the SNI
// it was built for: opts.TLSFakePreflightData if it is set, with an empty
// SNI, or else a Client Hello for opts.SafeSNI padded to the length of hello.
func preflightData(
	hello *proto.TLSClientHello,
	opts *config.DesyncOptions,
) ([]byte, string, error) {
	if len(opts.TLSFakePreflightData) > 0 {
		return opts.TLSFakePreflightData, "", nil
	}
	fake, err := proto.NewTLSFakeClientHello(opts.SafeSNI, hello.Len())
	if err != nil {
		return nil, "", fmt.Errorf("build fake client hello: %w", err)
	}
	return fake, opts.SafeSNI, nil
}

// sendPreflight sends opts.TLSFakePreflight copies of the fake Client Hello
// fake with fakes, each from cursor and cut by cuts, the cuts of the real
// one. The pieces go out in order, whatever opts.TLSSplitDisorder says.
// Fakes do not consume the connection's sequence space.
func (d *TLSDesyncer) sendPreflight(
	ctx context.Context,
	fake []byte,
	cuts []int,
	fakes *tcpFakeSender,
	cursor TCPFlowCursor,
	opts *config.DesyncOptions,
) (int, error) {
	pieces := cutPieces(fake, cuts)

	var total int
	for range opts.TLSFakePreflight {
		n, err := fakes.writeChunks(pieces, cursor)
		total += n
		if err != nil {
			return total, err
		}
	}

	return total, nil
}

// split plans the cuts of the real Client Hello as opts.TLSSplit says, and
// returns them with the pieces they cut it into and, with
// opts.TLSSplitDisorder, which of the pieces are delayed; delayed is nil
// without it.
func split(
	logger zerolog.Logger,
	hello *proto.TLSClientHello,
	rng *rand.Rand,
	opts *config.DesyncOptions,
) (cuts []int, pieces [][]byte, delayed []bool) {
	cuts = planSplit(hello, &opts.TLSSplit, rng)
	pieces = cutPieces(hello.Raw(), cuts)
	if opts.TLSSplitDisorder {
		delayed = planDisorder(len(pieces), rng)
	}

	logger.Debug().
		Int("len", len(pieces)).
		Str("split", opts.TLSSplit.String()).
		Str("kind", "real").
		Bool("disorder", opts.TLSSplitDisorder).
		Msg("segments ready")

	return cuts, pieces, delayed
}

// planSplit returns the cut offsets of hello: strictly increasing, each in
// (0, hello.Len()). Random choices, such as the mask of the random mode,
// the order of the chunk sizes and the positions drawn from a range, are
// drawn from rng, once per Client Hello.
func planSplit(
	hello *proto.TLSClientHello,
	split *config.TLSSplit,
	rng *rand.Rand,
) []int {
	n := hello.Len()
	sniStart, sniEnd, hasSNI := hello.SNIOffset()

	var cuts []int
	switch split.Mode {
	case config.TLSSplitSNI:
		// One piece per byte of the server name.
		if hasSNI {
			for at := sniStart; at <= sniEnd; at++ {
				cuts = append(cuts, at)
			}
		}
	case config.TLSSplitRandom:
		// Each set bit of the mask is a 1-byte piece; the mask repeats every
		// 64 bytes.
		mask := genPatternMask(rng)
		for i := range n {
			if mask&(1<<(i%64)) != 0 {
				cuts = append(cuts, i, i+1)
			}
		}
	case config.TLSSplitChunk:
		sizes := split.ChunkSizes
		if len(sizes) == 0 || slices.Min(sizes) < 1 {
			// ParseTLSSplit never builds these; a literal that does would
			// panic or loop forever below.
			break
		}
		if len(sizes) > 1 {
			// ChunkSizes is shared by every connection: shuffle a copy.
			sizes = slices.Clone(sizes)
			rng.Shuffle(
				len(sizes),
				func(i, j int) { sizes[i], sizes[j] = sizes[j], sizes[i] },
			)
		}
		for i, at := 0, sizes[0]; at < n; i++ {
			cuts = append(cuts, at)
			at += sizes[(i+1)%len(sizes)]
		}
	case config.TLSSplitCustom:
		for _, p := range split.Positions {
			var base int
			switch p.Anchor {
			case config.SegmentAnchorStart:
				base = 0
			case config.SegmentAnchorSNI:
				base = sniStart
			case config.SegmentAnchorMidSNI:
				base = sniStart + (sniEnd-sniStart)/2
			case config.SegmentAnchorEndSNI:
				base = sniEnd
			case config.SegmentAnchorEnd:
				base = n
			}
			// Without a server name, its anchors have nothing to count from.
			if p.Anchor != config.SegmentAnchorStart && p.Anchor != config.SegmentAnchorEnd &&
				!hasSNI {
				continue
			}
			cuts = append(cuts, base+p.Min+rng.IntN(p.Max-p.Min+1))
		}
	case config.TLSSplitNone:
	}

	cuts = slices.DeleteFunc(cuts, func(at int) bool { return at <= 0 || at >= n })
	slices.Sort(cuts)
	return slices.Compact(cuts)
}

// disorderOrderedPieces is the number of the first pieces that planDisorder
// delays every other one of; after them, it delays 1 in
// disorderLaterOdds at random.
const (
	disorderOrderedPieces = 10
	disorderLaterOdds     = 10
)

// planDisorder reports for each of n pieces whether it is sent with TTL 1:
// every other piece of the first disorderOrderedPieces, from the first, and
// about 1 in disorderLaterOdds after them. A single piece is not delayed,
// as nothing would arrive before it.
func planDisorder(n int, rng *rand.Rand) []bool {
	delayed := make([]bool, n)
	if n < 2 {
		return delayed
	}
	for i := range delayed {
		if i < disorderOrderedPieces {
			delayed[i] = i%2 == 0
		} else {
			delayed[i] = rng.IntN(disorderLaterOdds) == 0
		}
	}
	return delayed
}

// cutPieces cuts data at cuts, which are strictly increasing and positive.
// Cuts at or beyond the end of data are dropped, so that data shorter than
// the one the cuts were planned for keeps the cuts inside it; data without
// cuts is one piece, and empty data has none.
func cutPieces(data []byte, cuts []int) [][]byte {
	pieces := make([][]byte, 0, len(cuts)+1)
	start := 0
	for _, at := range cuts {
		if at >= len(data) {
			break
		}
		pieces = append(pieces, data[start:at])
		start = at
	}
	if start < len(data) {
		pieces = append(pieces, data[start:])
	}
	return pieces
}

func (d *TLSDesyncer) String() string {
	return "split"
}

// fallbackTTL is the TTL a delayed piece restores when the socket's own
// TTL cannot be read.
const fallbackTTL = 64

// originalTTL returns the TTL or hop limit of conn's socket, which the
// socket goes back to after a delayed piece, or fallbackTTL when it cannot
// be read. It may be -1, as netutil.TTL returns it.
func originalTTL(logger zerolog.Logger, conn net.Conn, isIPv4 bool) int {
	ttl, err := netutil.TTL(conn, isIPv4)
	if err != nil {
		logger.Debug().
			Err(err).
			Int("fallback", fallbackTTL).
			Msg("failed to read TTL, restoring the fallback")
		return fallbackTTL
	}
	return ttl
}

// --- Helper Functions (Low-level Syscall) ---

// genPatternMask generates a pseudo-random 64-bit mask used for determining
// split points or disorder indices in the packet fragmentation process.
//
// Instead of relying on slow modulo operations or heavy PRNG calls,
// it utilizes a lightweight Xorshift algorithm to mutate the seed for each byte.
// This ensures a high-performance, non-deterministic pattern distribution
// where at least one bit is set in every 8-bit block.
func genPatternMask(rng *rand.Rand) uint64 {
	// This is called once per generation, so the cost is negligible.
	seed := rng.Uint64()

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
