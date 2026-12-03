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
	"github.com/xvzc/spoofdpi/internal/packetio/inject"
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

	// realPosition returns where, among the n sends of a stuttered
	// segment, the real one goes: a number in [0, n).
	realPosition func(n int) int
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

		realPosition: rand.IntN,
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
		return d.sendSegments(
			ctx,
			conn,
			logger,
			[]Segment{{Packet: msg.Raw()}},
			nil,
			nil,
			httpsOpts,
		)
	}

	// Every desync log of this connection carries the SNI it is sent with.
	if start, end, err := msg.ExtractSNIOffset(); err == nil {
		logger = logger.With().Str("sni", string(msg.Raw()[start:end])).Logger()
	}

	// The fakes sent before the Client Hello are cut where it is, so its
	// cuts are planned once, before them.
	cuts, segments := split(logger, msg.Raw(), httpsOpts)

	// cursor tracks the connection's next sequence numbers while segments
	// are sent; fakes sends the fake packets. Both are nil when no fake
	// packets are sent.
	var cursor *TCPFlowCursor
	var fakes *fakeSender
	if httpsOpts.UsesFakes() && d.hops != nil && d.writer != nil {
		dstIP := conn.RemoteAddr().(*net.TCPAddr).IP
		// A link-scoped destination is reached without a router, so no
		// DPI can sit before it and fakes are pointless.
		if netutil.IsLinkScoped(dstIP) {
			logger.Debug().
				Str("dst", dstIP.String()).
				Msg("link-local or multicast destination, skipping fake packets")
			return d.sendSegments(ctx, conn, logger, segments, nil, nil, httpsOpts)
		}
		if d.caps != nil {
			if err := d.caps.Check(dstIP); err != nil {
				logger.Debug().
					Str("dst", dstIP.String()).
					Err(err).
					Msg("skipping fake packets")
				return d.sendSegments(ctx, conn, logger, segments, nil, nil, httpsOpts)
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
			return d.sendSegments(ctx, conn, logger, segments, nil, nil, httpsOpts)
		}
		cursor = &real
		policy := HopPolicy{ //exhaustruct:enforce
			Default: connOpts.HopCountDefault,
			Min:     connOpts.HopCountMin,
			Max:     connOpts.HopCountMax,
			Offset:  connOpts.HopCountOffset,
		}
		oTTL := policy.TTL(est)
		fakes = newFakeSender(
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
			n, err := d.sendPreflight(ctx, fakes, cuts, fakeStart, httpsOpts)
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

	return d.sendSegments(ctx, conn, logger, segments, cursor, fakes, httpsOpts)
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
	fakes *fakeSender,
	opts *config.HTTPSOptions,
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
			before = d.realPosition(copies + 1)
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

// sendPreflight sends opts.FakePreflight copies of the fake Client Hello
// with fakes, each from cursor and cut by cuts, the cuts of the real one.
// The pieces go out in order, whatever opts.Disorder says. Fakes do not
// consume the connection's sequence space.
func (d *TLSDesyncer) sendPreflight(
	ctx context.Context,
	fakes *fakeSender,
	cuts []cut,
	cursor TCPFlowCursor,
	opts *config.HTTPSOptions,
) (int, error) {
	segments := applyCuts(opts.FakePacket, cuts)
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

// split plans the cuts of the real Client Hello raw as opts.SplitMode says,
// and returns them with the segments they cut raw into. If the cuts cannot
// be planned, raw is one segment and there are no cuts.
func split(
	logger zerolog.Logger,
	raw []byte,
	opts *config.HTTPSOptions,
) ([]cut, []Segment) {
	mode := opts.SplitMode
	cuts, err := planCuts(raw, opts)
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

// planCuts returns where the real Client Hello raw is cut as opts.SplitMode
// says. The cuts depend on raw only: random choices, such as the mask of
// the random mode and the noise of the custom one, are drawn here, once.
func planCuts(raw []byte, opts *config.HTTPSOptions) ([]cut, error) {
	switch opts.SplitMode {
	case config.HTTPSSplitModeSNI:
		start, end, err := proto.SNIOffset(raw)
		if err != nil {
			return nil, err
		}
		return sniCuts(len(raw), start, end, opts.Disorder)
	case config.HTTPSSplitModeRandom:
		return maskCuts(len(raw), genPatternMask(), opts.Disorder)
	case config.HTTPSSplitModeChunk:
		return chunkCuts(len(raw), int(opts.ChunkSize), opts.Disorder)
	case config.HTTPSSplitModeFirstByte:
		return firstByteCuts(len(raw), opts.Disorder)
	case config.HTTPSSplitModeCustom:
		return customCuts(raw, opts.CustomSplit)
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
	raw []byte,
	plans []config.SegmentPlan,
) ([]cut, error) {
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

	if prvAt < len(raw) {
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

// TCPFakeWriter sends the fake TCP segments desyncers build. inject.Senders
// implements it in production. The interface exists so that a caller can
// wrap the senders: the probe replaces the TTL the desyncer picks with the
// one it tries, and records the fakes sent. Tests record the segments
// instead of sending them.
type TCPFakeWriter interface {
	WriteTCP(seg inject.TCPSegment) error
}

var _ TCPFakeWriter = inject.Senders{}

// fakeSender writes the fake packets of one connection, at the sequence
// numbers it is given: with the fake TTL, split to fit the path MTU, and
// with a bad MD5 signature if asked for.
type fakeSender struct {
	writer TCPFakeWriter
	conn   net.Conn
	ttl    uint8

	// mss is the largest payload of one fake packet: the connection's MSS,
	// less the room for the options fakes carry, so that no fake exceeds
	// the path MTU. Without options, fakes are split where the kernel
	// splits the real data. See fakeMSS.
	mss int

	// badMD5Sig adds a TCP MD5 signature option with a random digest to
	// every fake.
	badMD5Sig bool
}

// fallbackMSS is used when the connection's MSS cannot be read. It is low
// enough for paths with a reduced MTU, such as VPNs and PPPoE.
const fallbackMSS = 1200

// minFakeMSS is the smallest payload of one fake packet.
const minFakeMSS = 64

// fakeMSS returns the largest payload of one fake packet on conn: its MSS,
// less the room for the MD5 signature option if fakes carry one.
func fakeMSS(conn net.Conn, badMD5Sig bool) int {
	mss := connMSS(conn)
	if badMD5Sig {
		mss -= inject.MD5SigOptionLen
	}
	// Real kernels report MSS values far above this, but write must always
	// make progress.
	return max(mss, minFakeMSS)
}

// connMSS returns conn's MSS, or fallbackMSS if it cannot be read.
func connMSS(conn net.Conn) int {
	mss, err := netutil.MSS(conn)
	if err != nil || mss <= 0 {
		return fallbackMSS
	}
	return mss
}

// md5Digest returns a random digest for the MD5 signature option of one
// fake packet.
func md5Digest() *[inject.MD5SigDigestLen]byte {
	var digest [inject.MD5SigDigestLen]byte
	for i := range digest {
		digest[i] = byte(rand.Uint32())
	}
	return &digest
}

func newFakeSender(
	writer TCPFakeWriter,
	conn net.Conn,
	ttl uint8,
	mss int,
	badMD5Sig bool,
) *fakeSender {
	return &fakeSender{
		writer:    writer,
		conn:      conn,
		ttl:       ttl,
		mss:       mss,
		badMD5Sig: badMD5Sig,
	}
}

// write sends payload as fake packets starting at cursor, split into pieces
// of at most f.mss bytes with consecutive sequence numbers.
func (f *fakeSender) write(
	payload []byte,
	cursor TCPFlowCursor,
) (int, error) {
	var total int
	for len(payload) > 0 {
		piece := payload[:min(len(payload), f.mss)]
		if err := f.writePiece(piece, cursor); err != nil {
			return total, err
		}
		total += len(piece)
		cursor = cursor.Advance(len(piece))
		payload = payload[len(piece):]
	}

	return total, nil
}

// writePiece sends piece as one fake packet at cursor.
func (f *fakeSender) writePiece(piece []byte, cursor TCPFlowCursor) error {
	src, dst, err := tcpEndpoints(f.conn.LocalAddr(), f.conn.RemoteAddr())
	if err != nil {
		return err
	}
	seg := inject.TCPSegment{
		Src:      src,
		Dst:      dst,
		Seq:      cursor.Seq,
		Ack:      cursor.Ack,
		HopLimit: f.ttl,
		Payload:  piece,
	}
	if f.badMD5Sig {
		seg.MD5Sig = md5Digest()
	}
	return f.writer.WriteTCP(seg)
}

// writeChunks writes chunks one after another from cursor, advancing it by
// the length of each chunk. It stops at the first chunk that fails, and
// returns the bytes written until then.
func (f *fakeSender) writeChunks(
	chunks [][]byte,
	cursor TCPFlowCursor,
) (int, error) {
	var total int
	for _, chunk := range chunks {
		n, err := f.write(chunk, cursor)
		total += n
		if err != nil {
			return total, err
		}
		cursor = cursor.Advance(len(chunk))
	}

	return total, nil
}
