package probe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/gopacket"
	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/desync"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/packetio/capture"
	"github.com/xvzc/spoofdpi/internal/packetio/inject"
	"github.com/xvzc/spoofdpi/internal/sysnet/route"
)

// fakeVariant is a way of crafting the fake ClientHello, as spoofdpi's
// fake-seq-offset, fake-ack-offset and fake-bad-md5sig options do.
type fakeVariant struct {
	name                 string
	seqOffset, ackOffset int64
	badMD5               bool
}

// The fakes of the fake check besides those of the offset searches. The
// ttl variant, with the connection's own sequence numbers, comes first:
// the others are tried only when it gets through. The server check tries
// bad_md5, not ttl.
var (
	ttlVariant    = fakeVariant{name: "ttl"}
	badMD5Variant = fakeVariant{name: "bad_md5", badMD5: true}
)

// seqVariant is the fake of the offset searches with fake-seq-offset -m.
func seqVariant(m int64) fakeVariant {
	return fakeVariant{name: fmt.Sprintf("seq_offset %d", -m), seqOffset: -m}
}

// ackVariant is the fake of the offset searches with fake-ack-offset -m.
func ackVariant(m int64) fakeVariant {
	return fakeVariant{name: fmt.Sprintf("ack_offset %d", -m), ackOffset: -m}
}

// fakeOpts sends the ClientHello in one write, after one fake ClientHello
// crafted as v says: spoofdpi's default fake, for www.google.com.
func fakeOpts(v fakeVariant) *config.HTTPSOptions {
	return &config.HTTPSOptions{
		SplitMode:         config.HTTPSSplitModeNone,
		FakePreflight:     1,
		FakePreflightData: []byte(config.FakeClientHello),
		FakeSeqOffset:     v.seqOffset,
		FakeAckOffset:     v.ackOffset,
		FakeBadMD5Sig:     v.badMD5,
		// The fake's sequence numbers are checked against the capture, so
		// the wait can be longer than spoofdpi's.
		SynAckTimeout: defaultLearnWait,
	}
}

// fake runs the fake check of a censored site, given the position check's
// result. attempted is set when it sent ClientHellos.
func (r *dpiRunner) fake(
	ctx context.Context,
	pos PositionResult,
) (f FakeResult, attempted bool) {
	ttl, reason := r.fakeTTL(pos)
	if reason == "" {
		r.progress.phase("preparing fake packets")
		reason = r.fakesUsable()
	}
	if reason != "" {
		return FakeResult{State: StepDone, Reason: reason}, false
	}

	f = FakeResult{State: StepDone}
	var ok bool
	if f.TTL, ok = r.fakeVariant(ctx, ttl, ttlVariant); !ok {
		return FakeResult{}, true
	}
	// The other fakes are worth trying only if a fake that differs from
	// the real ClientHello in its TTL alone fools the DPI.
	if !f.TTL.Pass {
		return f, true
	}
	if f.SeqOffset, ok = r.fakeOffsets(ctx, ttl, seqVariant); !ok {
		return FakeResult{}, true
	}
	if f.AckOffset, ok = r.fakeOffsets(ctx, ttl, ackVariant); !ok {
		return FakeResult{}, true
	}
	if f.BadMD5, ok = r.fakeVariant(ctx, ttl, badMD5Variant); !ok {
		return FakeResult{}, true
	}
	return f, true
}

// fakeVariant makes the attempt of the fake v, with TTL ttl. ok is false
// when ctx ended.
func (r *dpiRunner) fakeVariant(
	ctx context.Context,
	ttl int,
	v fakeVariant,
) (res FakeVariantResult, ok bool) {
	r.progress.phase("dpi fake " + v.name)
	o, ok := r.once(ctx, attempt{step: stepFake, ttl: ttl, variant: v, wait: r.timeout})
	if !ok {
		return FakeVariantResult{}, false
	}
	return fakeVariantResult(o), true
}

// fakeOffsets searches for the largest power of two m up to which the
// fakes variant(m), with TTL ttl, fool the DPI. ok is false when ctx
// ended.
func (r *dpiRunner) fakeOffsets(
	ctx context.Context,
	ttl int,
	variant func(m int64) fakeVariant,
) (res FakeOffsetResult, ok bool) {
	s, ok := searchOffset(func(m int64) (searchPoint, bool) {
		v, ok := r.fakeVariant(ctx, ttl, variant(m))
		return fakePoint(v), ok
	})
	if !ok {
		return FakeOffsetResult{}, false
	}
	switch {
	case s.unstable:
		return FakeOffsetResult{State: StepUnstable}, true
	case s.reason != "":
		return FakeOffsetResult{State: StepDone, Reason: s.reason}, true
	}
	return FakeOffsetResult{
		State: StepDone, MaxPass: s.lastBefore, MinFail: s.firstAfter,
	}, true
}

// fakePoint is the point of an offset search for the result of its fake:
// a fake that fools the DPI is before the boundary.
func fakePoint(v FakeVariantResult) searchPoint {
	switch {
	case v.Reason != "":
		return searchPoint{side: sideUnknown, detail: v.Reason}
	case v.Pass:
		return searchPoint{side: sideBefore}
	}
	return searchPoint{side: sideAfter}
}

// fakeTTL returns the TTL of the fakes of the fake check: the hop of the
// DPI, or else the hop count minus 1, at least 1, as spoofdpi's. Both die
// before the server only when the hop count was measured, since the
// position check then tries no TTL above it. reason says why there is
// none.
func (r *dpiRunner) fakeTTL(pos PositionResult) (ttl int, reason string) {
	switch {
	case !r.hopsMeasured:
		return 0, "hop count unknown"
	case pos.State == StepDone && pos.Hop > 0:
		return pos.Hop, ""
	case r.hops == 0:
		return 0, "server on local link"
	}
	return max(r.hops-1, 1), ""
}

// fakeVariantResult classifies the outcome of a fake of the fake check. A
// server that answered the fake got it although its TTL should have
// stopped it, which says nothing about the DPI.
func fakeVariantResult(o outcome) FakeVariantResult {
	switch {
	case o.answeredFake:
		return FakeVariantResult{State: StepDone, Reason: "fake reached server"}
	case o.kind == outPass:
		return FakeVariantResult{State: StepDone, Pass: true}
	case o.kind == outLocal:
		return FakeVariantResult{State: StepDone, Reason: o.detail}
	}
	return FakeVariantResult{State: StepDone}
}

// errFakeCapture marks the failure to open the capture handle of the fake
// stack, or for lack of root the socket its fake packets are sent through.
var errFakeCapture = errors.New("open capture")

// fakeLog is what the fake packets of one attempt were.
type fakeLog struct {
	// sent is the number of fake packets sent.
	sent int
	// first is the sequence numbers of the first one sent.
	first desync.TCPFlowCursor
	// pieces are the sequence numbers and payload lengths of those sent.
	pieces []fakePiece
	// err is the first error a fake packet failed with.
	err error
}

// fakePiece is the sequence numbers and payload length of a fake packet.
type fakePiece struct {
	desync.TCPFlowCursor
	length int
}

// fakeStack sends the fake packets of the fake and server checks; tests
// replace it.
type fakeStack interface {
	// desyncer returns spoofdpi's desyncer, sending its fake packets with
	// TTL ttl, and the log of the fake packets it sends.
	desyncer(ttl uint8) (helloSender, *fakeLog)
}

// openFakesFunc opens the fake stack, for connections to servers.
type openFakesFunc func(ctx context.Context, servers []netip.Addr) (fakeStack, error)

// desyncFakes is the fake stack of spoofdpi's desync package.
type desyncFakes struct {
	stack *desync.TCPStack
}

func (f desyncFakes) desyncer(ttl uint8) (helloSender, *fakeLog) {
	log := &fakeLog{}
	return desync.NewTLSDesyncer(
		zerolog.Nop(),
		recordingWriter{
			TCPFakeWriter: fixedTTLWriter{TCPFakeWriter: f.stack.Writer, ttl: ttl},
			log:           log,
		},
		unlearnedHops{HopRegistry: f.stack.Hops},
		f.stack,
		nil,
	), log
}

// openFakeStack opens spoofdpi's packet stack on the interface of the
// default route, as spoofdpi does, and registers servers for TCP hop-count
// learning, so that its sniffer learns the sequence numbers of their
// connections. Like spoofdpi's, the stack stays open until the process
// exits.
func openFakeStack(ctx context.Context, servers []netip.Addr) (fakeStack, error) {
	iface, _, err := route.InternetInterface()
	if err != nil {
		return nil, err
	}
	sender, err := inject.Open(netutil.FamilyV4, inject.Options{})
	if errors.Is(err, inject.ErrNeedsRoot) {
		return nil, fmt.Errorf("%w: %w", errFakeCapture, err)
	}
	if err != nil {
		return nil, err
	}
	live, err := capture.OpenLive(iface)
	if err != nil {
		_ = sender.Close()
		return nil, fmt.Errorf("%w: on %s: %w", errFakeCapture, iface.Name, err)
	}
	stack := desync.NewTCPStack(
		"",
		zerolog.Nop(),
		inject.Senders{V4: sender},
		desync.NewHopEstimator(),
	)
	_, err = stack.Capture(
		desync.EgressIface{
			Iface: *iface,
			Fams:  netutil.NewFamilySet(netutil.FamilyV4),
		},
		netutil.FamilyV4,
		live,
	)
	// On a link type the capture filter does not support, the probe runs
	// without learning sequence numbers rather than failing.
	if err != nil && !errors.Is(err, capture.ErrUnsupportedLinkType) {
		_ = sender.Close()
		return nil, fmt.Errorf("%w: on %s: %w", errFakeCapture, iface.Name, err)
	}
	stack.Hops.Register(desync.ProtoTCP, servers)
	return desyncFakes{stack: stack}, nil
}

// unlearnedHops is a hop registry that reports no learned hop count for any
// server, so that the desyncer sends the fake packets to a server whatever
// hop count the sniffer learned, even one on the local link.
type unlearnedHops struct {
	desync.HopRegistry
}

func (unlearnedHops) Lookup(desync.Proto, net.IP) desync.HopEstimate {
	return desync.HopEstimate{Source: desync.HopSourceDefault}
}

// fixedTTLWriter is a writer whose fake packets leave with ttl, the TTL
// the probe chose from the actual hop count, rather than the one the
// desyncer computed from the sniffer's hop count.
type fixedTTLWriter struct {
	desync.TCPFakeWriter
	ttl uint8
}

func (w fixedTTLWriter) WriteTCP(seg inject.TCPSegment) error {
	seg.HopLimit = w.ttl
	return w.TCPFakeWriter.WriteTCP(seg)
}

// recordingWriter is a writer that records the fake packets it sends in
// log: the desyncer goes on with the real ClientHello when they fail.
type recordingWriter struct {
	desync.TCPFakeWriter
	log *fakeLog
}

func (w recordingWriter) WriteTCP(seg inject.TCPSegment) error {
	if err := w.TCPFakeWriter.WriteTCP(seg); err != nil {
		if w.log.err == nil {
			w.log.err = err
		}
		return err
	}
	cursor := desync.TCPFlowCursor{Seq: seg.Seq, Ack: seg.Ack}
	if w.log.sent == 0 {
		w.log.first = cursor
	}
	w.log.sent++
	w.log.pieces = append(
		w.log.pieces,
		fakePiece{TCPFlowCursor: cursor, length: len(seg.Payload)},
	)
	return nil
}

// flowKey names a TCP connection to a probed server.
type flowKey struct {
	server    netip.AddrPort
	localPort uint16
}

// flowSegment is a captured segment of a watched connection.
type flowSegment struct {
	// out is set for a segment this host sent to the server.
	out bool
	capture.TCPSegment
}

// verdict is what a check of the captured segments of a connection
// found.
type verdict int

const (
	// undecided: the segments looked for have not been captured yet.
	undecided verdict = iota
	// matched: they have.
	matched
	// failed: segments were captured that rule them out.
	failed
)

// flowWatch reads TCP segments from a packet source and keeps those of the
// connections it is told to watch, in both directions.
type flowWatch struct {
	src     packetSource
	stopped atomic.Bool
	done    chan struct{}

	mu    sync.Mutex
	flows map[flowKey][]flowSegment
	// added is closed, and replaced, when a segment is kept.
	added chan struct{}
}

// newFlowWatch starts reading from src. Close stops it and closes src.
func newFlowWatch(src packetSource) *flowWatch {
	w := &flowWatch{
		src:   src,
		done:  make(chan struct{}),
		flows: map[flowKey][]flowSegment{},
		added: make(chan struct{}),
	}
	go w.read()
	return w
}

func (w *flowWatch) read() {
	defer close(w.done)
	linkType := w.src.LinkType()
	for !w.stopped.Load() {
		data, _, err := w.src.ReadPacketData()
		if err != nil {
			if capture.IsReadTimeout(err) {
				continue
			}
			// The checks that need the capture then find nothing.
			return
		}
		seg, ok := capture.ParseTCPSegment(
			gopacket.NewPacket(data, linkType, gopacket.Default),
		)
		if !ok {
			continue
		}
		w.keep(seg)
	}
}

// keep keeps seg if it belongs to a watched connection.
func (w *flowWatch) keep(seg capture.TCPSegment) {
	src, srcOK := netip.AddrFromSlice(seg.Src.To4())
	dst, dstOK := netip.AddrFromSlice(seg.Dst.To4())
	if !srcOK || !dstOK {
		return
	}
	in := flowKey{netip.AddrPortFrom(src, seg.SrcPort), seg.DstPort}
	out := flowKey{netip.AddrPortFrom(dst, seg.DstPort), seg.SrcPort}

	w.mu.Lock()
	defer w.mu.Unlock()
	key, isOut := in, false
	if _, ok := w.flows[in]; !ok {
		if _, ok := w.flows[out]; !ok {
			return
		}
		key, isOut = out, true
	}
	w.flows[key] = append(w.flows[key], flowSegment{out: isOut, TCPSegment: seg})
	close(w.added)
	w.added = make(chan struct{})
}

// track starts keeping the segments of flow, and returns the function that
// stops it and forgets them.
func (w *flowWatch) track(flow flowKey) (untrack func()) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.flows[flow] = nil
	return func() {
		w.mu.Lock()
		defer w.mu.Unlock()
		delete(w.flows, flow)
	}
}

// await waits up to wait until check, given the segments of flow kept so
// far, decides. It returns undecided if check does not decide in time, or
// ctx ends.
func (w *flowWatch) await(
	ctx context.Context,
	flow flowKey,
	wait time.Duration,
	check func(segs []flowSegment) verdict,
) verdict {
	timer := time.NewTimer(wait)
	defer timer.Stop()
	for {
		w.mu.Lock()
		v := check(w.flows[flow])
		added := w.added
		w.mu.Unlock()
		if v != undecided {
			return v
		}

		select {
		case <-added:
		case <-timer.C:
			return undecided
		case <-ctx.Done():
			return undecided
		}
	}
}

// Close stops reading and closes the packet source, as learner.Close
// does.
func (w *flowWatch) Close() {
	w.stopped.Store(true)
	<-w.done
	w.src.Close()
}
