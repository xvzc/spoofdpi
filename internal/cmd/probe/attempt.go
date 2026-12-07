package probe

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/desync"
	"github.com/xvzc/spoofdpi/internal/measure"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/packetio/capture"
	"github.com/xvzc/spoofdpi/internal/proto"
)

const (
	// ttlConfirmWait bounds the wait for the ClientHello of a fake try to
	// be captured leaving.
	ttlConfirmWait = 200 * time.Millisecond
	// restoredTTL is the TTL a packet that must reach the server leaves
	// with, as in spoofdpi's disorder.
	restoredTTL = 64
	// fakeTries is the most connections an attempt with a fake makes, when
	// the fake's sequence numbers turn out not to be the connection's.
	fakeTries = 3
)

// localAnswer is the answer of an attempt that failed on this host for
// reason.
func localAnswer(reason string) measure.TLSAnswer {
	return measure.TLSAnswer{Kind: measure.TLSLocal, Detail: reason}
}

// dpiAttempts returns the attempts of the DPI checks of host at server.
func (p *Prober) dpiAttempts(server netip.AddrPort, host string) attemptFunc {
	return func(ctx context.Context, a attempt) measure.TLSAnswer {
		switch a.step {
		case stepFake:
			return p.fakeAttempt(ctx, server, host, uint8(a.ttl), a)
		case stepServerFake:
			return p.fakeAttempt(ctx, server, measure.BenignSNI, restoredTTL, a)
		case stepServerFakeHost:
			return p.fakeAttempt(ctx, server, host, restoredTTL, a)
		}
		h := measure.TLSHello{SNI: host, Wait: a.wait}
		switch a.step {
		case stepBenign:
			h.SNI = measure.BenignSNI
		case stepChunks:
			h.Send = p.helloSend(chunkOpts(a.size))
		case stepDisorder:
			h.Send = p.helloSend(disorderOpts(a.size))
		}
		return measure.SendTLSHello(ctx, p.measureConfig(), server, h)
	}
}

// helloSend returns the TLSHello.Send that sends the ClientHello with opts
// through p's sender.
func (p *Prober) helloSend(
	opts *config.HTTPSOptions,
) func(context.Context, net.Conn, *proto.TLSClientHello) (string, error) {
	return func(ctx context.Context, conn net.Conn, hello *proto.TLSClientHello) (string, error) {
		if err := sendHello(ctx, p.sender, conn, hello, opts); err != nil {
			if errors.Is(err, errCannotSetTTL) || errors.Is(err, errNoPieceDelayed) {
				return err.Error(), nil
			}
			return "", err
		}
		return "", nil
	}
}

// fakeAttempt sends a fake ClientHello for p.safeSNI crafted as a.variant
// with TTL ttl, then a ClientHello for sni in one write, as spoofdpi's
// desyncer does, and reads the answer. The fake must carry the
// connection's sequence numbers plus the variant's offsets, as the capture
// shows them; otherwise the attempt is made again on a new connection, up
// to fakeTries times.
func (p *Prober) fakeAttempt(
	ctx context.Context,
	server netip.AddrPort,
	sni string,
	ttl uint8,
	a attempt,
) measure.TLSAnswer {
	stack, reason := p.fakeStack()
	if stack == nil {
		return localAnswer(reason)
	}
	if p.flows == nil {
		return localAnswer("needs root")
	}
	var o measure.TLSAnswer
	for range fakeTries {
		var again bool
		var fake []byte
		o = measure.SendTLSHello(ctx, p.measureConfig(), server, measure.TLSHello{
			SNI:    sni,
			Wait:   a.wait,
			Send:   p.fakeSend(stack, server, ttl, a.variant, &fake, &again),
			Others: func() [][]byte { return [][]byte{fake} },
			Linger: a.linger,
		})
		if !again || ctx.Err() != nil {
			break
		}
	}
	return o
}

// fakeSend returns the TLSHello.Send of one try of fakeAttempt: it sends
// the fake and the ClientHello with stack's desyncer, and confirms the
// fake's sequence numbers in the capture. The fake is a ClientHello for
// p.safeSNI of the ClientHello's size, as spoofdpi's default one; it sets
// *fake to it once built. It sets *again when the sequence numbers could
// not be confirmed.
func (p *Prober) fakeSend(
	stack fakeStack,
	server netip.AddrPort,
	ttl uint8,
	v fakeVariant,
	fake *[]byte,
	again *bool,
) func(context.Context, net.Conn, *proto.TLSClientHello) (string, error) {
	return func(ctx context.Context, conn net.Conn, hello *proto.TLSClientHello) (string, error) {
		var err error
		if *fake, err = proto.NewTLSFakeClientHello(p.safeSNI, hello.Len()); err != nil {
			return err.Error(), nil
		}
		local, _ := conn.LocalAddr().(*net.TCPAddr)
		if local == nil {
			return "seq not verified", nil
		}
		flow := capture.FlowKey{Server: server, LocalPort: uint16(local.Port)}
		untrack := p.flows.Track(flow)
		defer untrack()

		sender, log := stack.desyncer(ttl)
		// The stack sends the fakes with ttl, whatever the fake-ttl options;
		// they are valid ones, as a config's, only so that the desyncer gets
		// a TTL.
		fakeTTL := config.FakeTTLOptions{Default: 1, Offset: 0, Min: 1, Max: 255}
		// The fake is given as data, so that what was sent is known; the
		// desyncer would build the same kind from p.safeSNI.
		opts := fakeOpts(v)
		opts.FakePreflightData = *fake
		if _, err := sender.Desync(
			ctx,
			conn,
			hello,
			opts,
			p.safeSNI,
			&fakeTTL,
		); err != nil {
			return "", err
		}
		// The desyncer sends the real ClientHello even when the fake fails.
		if log.sent == 0 || log.err != nil {
			return "fake not sent", nil
		}
		var real desync.TCPFlowCursor
		var sent verdict
		p.flows.Await(ctx, flow, ttlConfirmWait, func(segs []capture.FlowSegment) bool {
			real, sent = helloStart(segs, hello.Len(), log.pieces)
			return sent != undecided
		})
		switch {
		case sent != matched:
			*again = true
			return "seq not verified", nil
		case log.first != real.Offset(v.seqOffset, v.ackOffset):
			// The desyncer falls back to random sequence numbers when it
			// does not learn them, and the sniffer may hand it those of an
			// earlier connection from the same port.
			*again = true
			return "seq not learned", nil
		}
		return "", nil
	}
}

// verdict is what a check of the captured segments of a connection
// found.
type verdict int

const (
	// undecided: the segments looked for have not been captured yet.
	undecided verdict = iota
	// matched: they have.
	matched
)

// helloStart returns the sequence numbers of the first segment of the
// size bytes of the ClientHello this host sent: those of the segments
// from the one starting it to the one ending it, both real ones. Each of
// fakes, the fake packets sent before it, marks one captured segment with
// its sequence numbers and length as fake; further identical segments are
// real. A fake of the ClientHello's length can otherwise not be told from
// it: the ttl and bad_md5 fakes carry its very sequence numbers, a fake at
// an ack offset ends just where it does, and a fake whose seq offset is
// minus the length of the ClientHello past its first segment ends size
// bytes later just where that segment does.
func helloStart(
	segs []capture.FlowSegment,
	size int,
	fakes []fakePiece,
) (desync.TCPFlowCursor, verdict) {
	unmarked := slices.Clone(fakes)
	var real []capture.FlowSegment
	for _, s := range segs {
		if !s.Out || s.PayloadLen == 0 {
			continue
		}
		i := slices.IndexFunc(unmarked, func(f fakePiece) bool {
			return s.Seq == f.Seq && s.Ack == f.Ack && s.PayloadLen == f.length
		})
		if i >= 0 {
			unmarked = slices.Delete(unmarked, i, i+1)
			continue
		}
		real = append(real, s)
	}
	for _, start := range real {
		end := start.Seq + uint32(size)
		for _, last := range real {
			if last.Seq+uint32(last.PayloadLen) == end {
				return desync.TCPFlowCursor{Seq: start.Seq, Ack: last.Ack}, matched
			}
		}
	}
	return desync.TCPFlowCursor{}, undecided
}

// helloSender sends a ClientHello the way spoofdpi does, split as the
// options say.
type helloSender interface {
	Desync(
		ctx context.Context,
		conn net.Conn,
		hello *proto.TLSClientHello,
		opts *config.HTTPSOptions,
		safeSNI string,
		fakeTTL *config.FakeTTLOptions,
	) (desync.TLSDesyncResult, error)
}

// newHelloSender returns spoofdpi's own desyncer, without fake packets.
func newHelloSender() helloSender {
	return desync.NewTLSDesyncer(zerolog.Nop(), nil, nil, nil, nil)
}

// chunkOpts sends the ClientHello in writes of size bytes, as spoofdpi's
// split mode chunk does.
func chunkOpts(size int) *config.HTTPSOptions {
	return &config.HTTPSOptions{
		Split: config.TLSSplit{Mode: config.TLSSplitChunk, ChunkSizes: []int{size}},
	}
}

// disorderOpts is chunkOpts with spoofdpi's split disorder: every other
// chunk of the first 10, from the first, and about 1 in 10 of the later
// ones leave with TTL 1 and reach the server only when retransmitted. The
// desyncer reports which chunks it delayed.
func disorderOpts(size int) *config.HTTPSOptions {
	o := chunkOpts(size)
	o.SplitDisorder = true
	return o
}

// errCannotSetTTL is returned when the TTL of a connection cannot be set.
var errCannotSetTTL = errors.New("cannot set TTL")

// errNoPieceDelayed is returned when a disorder attempt delayed no piece,
// so that it would not have tested disorder.
var errNoPieceDelayed = errors.New("no piece delayed")

// sendHello sends hello on conn with opts. For disorder, it first checks
// that conn's TTL can be set: the desyncer ignores a failure to set it and
// sends the chunks in order instead. It also fails when the desyncer
// delayed no piece.
func sendHello(
	ctx context.Context,
	s helloSender,
	conn net.Conn,
	hello *proto.TLSClientHello,
	opts *config.HTTPSOptions,
) error {
	if opts.SplitDisorder {
		// 64 is the TTL the desyncer restores after each disordered chunk.
		if err := netutil.SetTTL(conn, true, 64); err != nil {
			return errCannotSetTTL
		}
	}
	// No fake packets are sent, so neither a safe SNI nor fake-ttl options
	// are needed.
	res, err := s.Desync(ctx, conn, hello, opts, "", &config.FakeTTLOptions{})
	if err != nil {
		return err
	}
	if opts.SplitDisorder && len(res.Delayed) == 0 {
		return errNoPieceDelayed
	}
	return nil
}
