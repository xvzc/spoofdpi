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

// Desync sends hello on conn, desynchronized as httpsOpts says. Without
// httpsOpts.FakePreflightData, the preflight fakes are a Client Hello for
// safeSNI. A nil d sends hello as is.
func (d *TLSDesyncer) Desync(
	ctx context.Context,
	conn net.Conn,
	hello *proto.TLSClientHello,
	httpsOpts *config.HTTPSOptions,
	safeSNI string,
	fakeTTL *config.FakeTTLOptions,
) (int, error) {
	if d == nil {
		return conn.Write(hello.Raw())
	}

	logger := logging.WithLocalScope(ctx, d.logger, "tls_desync")
	rng := d.newRand()

	if httpsOpts.Skip {
		logger.Trace().Msg("skip desync for this request")
		return d.sendSegments(
			ctx,
			conn,
			logger,
			[]Segment{{Packet: hello.Raw()}},
			nil,
			nil,
			httpsOpts,
			rng,
		)
	}

	// Every desync log of this connection carries the SNI it is sent with.
	if sni := hello.SNI(); sni != "" {
		logger = logger.With().Str("sni", sni).Logger()
	}

	// The fakes sent before the Client Hello are cut where it is, so its
	// cuts are planned once, before them.
	cuts, segments := split(logger, hello, httpsOpts, rng)

	// cursor tracks the connection's next sequence numbers while segments
	// are sent; fakes sends the fake packets. Both are nil when no fake
	// packets are sent.
	var cursor *TCPFlowCursor
	var fakes *tcpFakeSender
	if httpsOpts.UsesFakes() && d.hops != nil && d.writer != nil {
		dstIP := conn.RemoteAddr().(*net.TCPAddr).IP
		// A link-scoped destination is reached without a router, so no
		// DPI can sit before it and fakes are pointless.
		if netutil.IsLinkScoped(dstIP) {
			logger.Debug().
				Str("dst", dstIP.String()).
				Msg("link-local or multicast destination, skipping fake packets")
			return d.sendSegments(ctx, conn, logger, segments, nil, nil, httpsOpts, rng)
		}
		if d.caps != nil {
			if err := d.caps.Check(dstIP); err != nil {
				logger.Debug().
					Str("dst", dstIP.String()).
					Err(err).
					Msg("skipping fake packets")
				return d.sendSegments(ctx, conn, logger, segments, nil, nil, httpsOpts, rng)
			}
		}

		// Wait for the SYN/ACK first: the sniffer learns the hop count from
		// it too, so the TTL read after it is fresher.
		real := d.learnCursor(ctx, logger, conn, httpsOpts)
		est := d.hops.Lookup(ProtoTCP, dstIP)
		// No TTL can stop a fake packet before a server on the local link,
		// and no DPI can sit in between, so fakes are pointless and only
		// risk the connection. It also reveals a wrong hop count when the
		// server is not meant to be local.
		if est.OnLocalLink() {
			logger.Debug().
				Str("dst", dstIP.String()).
				Msg("server is on the local link, skipping fake packets")
			return d.sendSegments(ctx, conn, logger, segments, nil, nil, httpsOpts, rng)
		}
		cursor = &real
		policy := FakeTTLPolicy{ //exhaustruct:enforce
			Default: fakeTTL.Default,
			Offset:  fakeTTL.Offset,
			Min:     fakeTTL.Min,
			Max:     fakeTTL.Max,
		}
		oTTL := policy.CalcFakeTTL(est)
		fakes = newTCPFakeSender(
			d.writer,
			conn,
			oTTL,
			fakeMSS(conn, httpsOpts.FakeBadMD5Sig),
			httpsOpts.FakeBadMD5Sig,
		)
		fakeStart := real.Offset(httpsOpts.FakeSeqOffset, httpsOpts.FakeAckOffset)
		logger.Trace().
			Uint32("seq", fakeStart.Seq).
			Uint32("ack", fakeStart.Ack).
			Int64("seq_offset", httpsOpts.FakeSeqOffset).
			Int64("ack_offset", httpsOpts.FakeAckOffset).
			Msg("fake sequence numbers")
		if httpsOpts.FakePreflight > 0 {
			fake, fakeSNI, err := preflightData(hello, httpsOpts, safeSNI)
			var n int
			if err == nil {
				n, err = d.sendPreflight(ctx, fakes, fake, cuts, fakeStart, httpsOpts)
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

	return d.sendSegments(ctx, conn, logger, segments, cursor, fakes, httpsOpts, rng)
}

// learnCursor returns the connection's next cursor, learned from its
// SYN/ACK. If it is not learned, it returns a random one chosen
// once for the connection, so that the segments of each fake still line up.
//
// It waits up to opts.SynAckTimeout for the sniffer to process the
// SYN/ACK, or not at all when the TCPFlowCursorSource does not capture the
// SYN/ACKs of the server.
func (d *TLSDesyncer) learnCursor(
	ctx context.Context,
	logger zerolog.Logger,
	conn net.Conn,
	opts *config.HTTPSOptions,
) TCPFlowCursor {
	local, lok := conn.LocalAddr().(*net.TCPAddr)
	remote, rok := conn.RemoteAddr().(*net.TCPAddr)
	if d.cursors == nil || !lok || !rok {
		return randomCursor()
	}

	start := time.Now()
	cursor, ok := d.cursors.Wait(ctx, TCPFlowCursorKey(local, remote), opts.SynAckTimeout)
	logger.Trace().
		Bool("learned", ok).
		Dur("waited", time.Since(start)).
		Msg("waited for syn/ack")
	if !ok {
		return randomCursor()
	}
	return cursor
}

// sendSegments sends the segmented Client Hello sequentially. If cursor is
// not nil, it is advanced by every byte written so that it always holds the
// connection's next sequence numbers. If fakes is not nil and stutter is
// enabled in opts, each segment goes out with opts.FakeStutter fake copies
// of it, at a random position among them.
func (d *TLSDesyncer) sendSegments(
	ctx context.Context,
	conn net.Conn,
	logger zerolog.Logger,
	segments []Segment,
	cursor *TCPFlowCursor,
	fakes *tcpFakeSender,
	opts *config.HTTPSOptions,
	rng *rand.Rand,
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
	stuttering := fakes != nil && cursor != nil && opts.FakeStutter > 0

	total, stuttered := 0, 0
	var stutterErr error
	// stutter sends count copies of chunk, which starts at real, at its
	// sequence numbers plus fake-seq-offset and fake-ack-offset, until a
	// copy fails; after that, no more copies are sent.
	stutter := func(chunk []byte, real TCPFlowCursor, count int) {
		if stutterErr != nil || count == 0 {
			return
		}
		fakeSeq := real.Offset(opts.FakeSeqOffset, opts.FakeAckOffset)
		for range count {
			n, err := fakes.write(chunk, fakeSeq)
			if err != nil {
				stutterErr = err
				return
			}
			stuttered += n
		}
	}
	for _, chunk := range segments {
		var before, after int
		if stuttering {
			copies := int(opts.FakeStutter)
			before = rng.IntN(copies + 1)
			after = copies - before
		}
		var start TCPFlowCursor
		if cursor != nil {
			start = *cursor
		}
		stutter(chunk.Packet, start, before)

		if !ttlErrored && chunk.Lazy {
			setTTLWrap(1)
		}

		n, err := conn.Write(chunk.Packet)
		total += n
		if cursor != nil {
			*cursor = cursor.Advance(n)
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

// preflightData returns the fake Client Hello sent before hello, and the SNI
// it was built for: opts.FakePreflightData if it is set, with an empty SNI,
// or else a Client Hello for safeSNI padded to the length of hello.
func preflightData(
	hello *proto.TLSClientHello,
	opts *config.HTTPSOptions,
	safeSNI string,
) ([]byte, string, error) {
	if len(opts.FakePreflightData) > 0 {
		return opts.FakePreflightData, "", nil
	}
	fake, err := proto.NewTLSFakeClientHello(safeSNI, hello.Len())
	if err != nil {
		return nil, "", fmt.Errorf("build fake client hello: %w", err)
	}
	return fake, safeSNI, nil
}

// sendPreflight sends opts.FakePreflight copies of the fake Client Hello
// fake with fakes, each from cursor and cut by cuts, the cuts of the real
// one. The pieces go out in order, whatever opts.Disorder says. Fakes do not
// consume the connection's sequence space.
func (d *TLSDesyncer) sendPreflight(
	ctx context.Context,
	fakes *tcpFakeSender,
	fake []byte,
	cuts []cut,
	cursor TCPFlowCursor,
	opts *config.HTTPSOptions,
) (int, error) {
	segments := applyCuts(fake, cuts)
	pieces := make([][]byte, 0, len(segments))
	for _, s := range segments {
		pieces = append(pieces, s.Packet)
	}

	var total int
	for range opts.FakePreflight {
		n, err := fakes.writeChunks(pieces, cursor)
		total += n
		if err != nil {
			return total, err
		}
	}

	return total, nil
}

// cut is where a segment starts in the data a plan of cuts applies to, and
// whether that segment is lazy. The data before the first cut is a segment
// that is not lazy. A plan lists its cuts in increasing order of at.
//
// A cut flags the segment it starts, not the one it ends, so that the last
// segment of the data can be lazy too.
type cut struct {
	at   int
	lazy bool
}

// errUnsupportedSplitMode is returned by planCuts for a split mode it does
// not know.
var errUnsupportedSplitMode = errors.New("unsupported split mode")

// split plans the cuts of the real Client Hello as opts.SplitMode says, and
// returns them with the segments they cut it into. If the cuts cannot be
// planned, the Client Hello is one segment and there are no cuts.
func split(
	logger zerolog.Logger,
	hello *proto.TLSClientHello,
	opts *config.HTTPSOptions,
	rng *rand.Rand,
) ([]cut, []Segment) {
	raw := hello.Raw()
	mode := opts.SplitMode
	cuts, err := planCuts(hello, opts, rng)
	if errors.Is(err, errUnsupportedSplitMode) {
		logger.Debug().Msgf("unsupprted split mode '%s'. proceed without split", mode)
		err = nil
	}

	var segments []Segment
	if err == nil {
		segments = applyCuts(raw, cuts)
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
		return nil, []Segment{{Packet: raw}}
	}

	return cuts, segments
}

// errNoSNI is returned by planCuts and customCuts for a Client Hello without
// an SNI, which the sni and custom split modes need.
var errNoSNI = errors.New("client hello has no sni")

// planCuts returns where the real Client Hello is cut as opts.SplitMode
// says. The cuts depend on hello only: random choices, such as the mask of
// the random mode and the noise of the custom one, are drawn here, once.
func planCuts(
	hello *proto.TLSClientHello,
	opts *config.HTTPSOptions,
	rng *rand.Rand,
) ([]cut, error) {
	switch opts.SplitMode {
	case config.HTTPSSplitModeSNI:
		start, end, ok := hello.SNIOffset()
		if !ok {
			return nil, errNoSNI
		}
		return sniCuts(hello.Len(), start, end, opts.Disorder)
	case config.HTTPSSplitModeRandom:
		return maskCuts(hello.Len(), genPatternMask(rng), opts.Disorder)
	case config.HTTPSSplitModeChunk:
		return chunkCuts(hello.Len(), int(opts.ChunkSize), opts.Disorder)
	case config.HTTPSSplitModeFirstByte:
		return firstByteCuts(hello.Len(), opts.Disorder)
	case config.HTTPSSplitModeCustom:
		return customCuts(hello, opts.CustomSplit, rng)
	case config.HTTPSSplitModeNone:
		return nil, nil
	default:
		return nil, errUnsupportedSplitMode
	}
}

// applyCuts cuts data into segments at cuts. Cuts at or beyond the end of
// data are dropped, and empty segments are skipped; data without cuts is
// one segment, and empty data has none.
func applyCuts(data []byte, cuts []cut) []Segment {
	var segments []Segment
	start, lazy := 0, false
	for _, c := range cuts {
		if c.at >= len(data) {
			break
		}
		if c.at > start {
			segments = append(segments, Segment{Packet: data[start:c.at], Lazy: lazy})
		}
		start, lazy = c.at, c.lazy
	}
	if start < len(data) {
		segments = append(segments, Segment{Packet: data[start:], Lazy: lazy})
	}

	return segments
}

func chunkCuts(n, size int, disorder bool) ([]cut, error) {
	if n == 0 {
		return nil, fmt.Errorf("empty data")
	}

	if size == 0 {
		return nil, fmt.Errorf("size == 0")
	}

	cuts := make([]cut, 0, (n+size-1)/size)

	curDisorder := true
	for at := 0; at < n; at += size {
		cuts = append(cuts, cut{at: at, lazy: curDisorder && disorder})
		curDisorder = !curDisorder
	}

	return cuts, nil
}

func firstByteCuts(n int, disorder bool) ([]cut, error) {
	if n < 2 {
		return nil, fmt.Errorf("len(raw) is less than 2")
	}

	return []cut{
		{at: 0, lazy: disorder && true},
		{at: 1, lazy: false},
	}, nil
}

func sniCuts(n, start, end int, disorder bool) ([]cut, error) {
	if n == 0 {
		return nil, fmt.Errorf("empty data")
	}

	if start > end {
		return nil, fmt.Errorf("invalid start, end pos (start > end)")
	}

	if start < 0 || n <= start || end < 0 || n <= end {
		return nil, fmt.Errorf("invalid start, end pos (out of range)")
	}

	// The data before start is the first segment, which is not lazy.
	curDisorder := true
	cuts := make([]cut, 0, end-start+1)
	for i := range end - start {
		cuts = append(cuts, cut{at: start + i, lazy: curDisorder && disorder})
		curDisorder = !curDisorder
	}

	cuts = append(cuts, cut{at: end, lazy: curDisorder && disorder})

	return cuts, nil
}

func maskCuts(n int, mask uint64, disorder bool) ([]cut, error) {
	if n == 0 {
		return nil, fmt.Errorf("empty data")
	}

	curDisorder := true
	cuts := make([]cut, 0, n)
	start := 0
	curBit := uint64(1)
	for i := range n {
		if mask&curBit == curBit {
			if i > start {
				cuts = append(cuts, cut{at: start, lazy: curDisorder && disorder})
				curDisorder = !curDisorder
			}

			cuts = append(cuts, cut{at: i, lazy: curDisorder && disorder})

			start = i + 1
			curDisorder = !curDisorder
		}

		curBit = bits.RotateLeft64(curBit, 1)
	}

	if n > start {
		cuts = append(cuts, cut{at: start, lazy: curDisorder && disorder})
	}

	return cuts, nil
}

func (d *TLSDesyncer) String() string {
	return "split"
}

func customCuts(
	hello *proto.TLSClientHello,
	plans []config.SegmentPlan,
	rng *rand.Rand,
) ([]cut, error) {
	sniStart, _, ok := hello.SNIOffset()
	if !ok {
		return nil, errNoSNI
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
			at += rng.IntN(s.Noise*2+1) - s.Noise
		}
		at = max(0, min(at, hello.Len()))

		points = append(points, splitPoint{at: at, lazy: s.Lazy})
	}

	slices.SortFunc(points, func(a, b splitPoint) int {
		return cmp.Compare(a.at, b.at)
	})

	// A split point ends a segment and says whether it is lazy; the
	// segment after the last point is not.
	var cuts []cut
	prvAt := 0
	for _, p := range points {
		if p.at == prvAt {
			continue
		}
		cuts = append(cuts, cut{at: prvAt, lazy: p.lazy})
		prvAt = p.at
	}

	if prvAt < hello.Len() {
		cuts = append(cuts, cut{at: prvAt})
	}

	return cuts, nil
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
