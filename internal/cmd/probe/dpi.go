package probe

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"github.com/xvzc/spoofdpi/internal/measure"
	"github.com/xvzc/spoofdpi/internal/packetio/capture"
)

// The residual block wait: before the DPI checks of a target at the
// address of one checked before, how often the residual check is
// repeated while it is blocked, and for how long.
const (
	defaultResidualRecheck = 5 * time.Second
	defaultResidualLimit   = 60 * time.Second
)

// chunkSizes are the chunk sizes of the chunks check, largest first.
var chunkSizes = []int{35, 32, 29, 26, 23, 20, 17, 14, 11, 8, 5, 2}

// dpiStep is the kind of an attempt of the DPI checks.
type dpiStep int

const (
	// stepBenign sends a ClientHello for the benign name in one write.
	stepBenign dpiStep = iota
	// stepChunks sends the ClientHello in chunks of size bytes.
	stepChunks
	// stepDisorder sends it in chunks of size bytes with disorder.
	stepDisorder
	// stepFake sends a fake ClientHello crafted as variant with TTL ttl,
	// then the ClientHello in one write.
	stepFake
	// stepServerFake sends a fake ClientHello crafted as variant with
	// restoredTTL, then a ClientHello for the benign name in one write.
	stepServerFake
	// stepServerFakeHost is stepServerFake with the ClientHello for the
	// target's host.
	stepServerFakeHost
)

// attempt is one attempt of the DPI checks that follow the block check.
type attempt struct {
	step    dpiStep
	size    int
	ttl     int
	variant fakeVariant
	// wait bounds the wait for the answer.
	wait time.Duration
	// linger is how long stepServerFake and stepServerFakeHost keep
	// reading after a ServerHello that does not tell which ClientHello it
	// answers.
	linger time.Duration
}

// attemptFunc makes one attempt of the DPI checks on a connection of its
// own.
type attemptFunc func(ctx context.Context, a attempt) measure.TLSAnswer

// residualWait is how a target waits for the residual block of the
// target checked before it at the same address.
type residualWait struct {
	recheck, limit time.Duration
}

// dpiRunner runs the DPI checks of one target, host at addr.
type dpiRunner struct {
	// cfg is how the scans of measure connect and wait, and report their
	// steps.
	cfg  measure.Config
	addr netip.AddrPort
	host string
	// hops is the hop count to the server, and hopsMeasured is set when it
	// is the measured one rather than the maximum TTL.
	hops         int
	hopsMeasured bool
	// reachedTCP is set when the hop measurement connected to the server
	// at the default TTL.
	reachedTCP bool
	attempt    attemptFunc
	scanTLS    scanTLSFunc
	locate     locateFunc
	// fakesReady returns why fake packets cannot be sent, or "" when they
	// can; nil means they cannot without root.
	fakesReady func() string
	// canWatch is set when the TCP packets of the connections to the
	// server are captured, by flows.
	canWatch bool
	flows    *capture.FlowWatch
	progress targetProgress
	// baseline is the residual class of the benign ClientHello's answer
	// before any ClientHello of the target was sent, and baselineAnswer
	// that answer.
	baseline       string
	baselineAnswer measure.TLSAnswer
	// answerWait is how long an attempt to the server waits for an answer
	// when it can be shorter than the timeout.
	answerWait time.Duration
	// residualLeft is set when a residual block spoiled the checks.
	residualLeft bool
}

// run runs the DPI checks. prev names the target at the same address
// whose ClientHello was blocked last, if any: it may have left a residual
// block.
func (r *dpiRunner) run(ctx context.Context, prev string) DPIResult {
	res := DPIResult{Measured: true}

	c, ok := r.scanTLS(ctx, r.cfg, r.addr, r.host, prev != "")
	if !ok {
		return res
	}
	switch {
	case c.Connect.Kind == measure.TLSPass:
		r.answerWait = c.AnswerWait
	case c.Connect.Kind == measure.TLSLocal:
		res.Block = BlockResult{
			State: StepDone, Kind: BlockUnknown, Reason: c.Connect.Detail,
		}
		return res
	case r.reachedTCP:
		// The hop measurement connected, so the server is not
		// unreachable.
		res.Block = BlockResult{
			State:  StepDone,
			Kind:   BlockUnknown,
			Reason: "connect failed",
		}
		return res
	default:
		res.Block = BlockResult{State: StepDone, Kind: BlockUnreachable}
		return res
	}

	if !r.takeBaseline(&res, c, prev) {
		return res
	}

	res.Block = blockResult(c.Block)
	if res.Block.Kind == BlockClear || res.Block.Kind == BlockUnknown {
		return res
	}
	// The block line keeps its value: its attempt ran before any residual
	// block of its own.
	if !r.residualCleared(ctx, &res, "block", "chunks") {
		return res
	}

	res.Chunks = r.chunks(ctx)
	if !r.residualCleared(ctx, &res, "chunks", "chunks") {
		return res
	}

	res.Disorder = r.disorder(ctx, res.Chunks)
	if !r.residualCleared(ctx, &res, "disorder", "disorder") {
		return res
	}

	var attempted bool
	res.Position, attempted = r.position(ctx, c, &res.Notes)
	if res.Position.State == StepSkipped {
		r.residualLeft = true
		skipFrom(&res, "fake")
		return res
	}
	if attempted && !r.residualCleared(ctx, &res, "position", "position") {
		return res
	}

	if !censored(res.Block) {
		return res
	}
	res.Fake, attempted = r.fake(ctx, res.Position)
	if attempted {
		r.residualCleared(ctx, &res, "fake", "fake")
	}
	return res
}

// censored reports whether the block check found the site blocked.
func censored(b BlockResult) bool {
	return b.State == StepDone &&
		(b.Kind == BlockRST || b.Kind == BlockSilent || b.Kind == BlockOther)
}

// fakesUsable returns why fake packets cannot be sent, or "" when they
// can.
func (r *dpiRunner) fakesUsable() string {
	if r.fakesReady == nil {
		return noCaptureReason
	}
	return r.fakesReady()
}

// takeBaseline sets the baseline the residual checks compare with, from
// the scan c, taken before any ClientHello of the target was sent.
// Without prev, it is the answer to one benign ClientHello, noted when the
// server does not answer it with TLS. With prev, the target before may
// have left a residual block, so the scan retried the benign ClientHello
// until the server answered it with TLS; if it did not within the residual
// limit, every check is skipped and takeBaseline returns false.
func (r *dpiRunner) takeBaseline(
	res *DPIResult,
	c measure.TLSCensorship,
	prev string,
) bool {
	if prev == "" {
		r.baseline, r.baselineAnswer = c.Baseline.Class(), c.Baseline
		res.Baseline = r.baseline
		if r.baseline != answered {
			res.Notes = append(res.Notes, "benign baseline: "+r.baseline)
		}
		return true
	}

	if c.Residual {
		res.Block.State = StepSkipped
		skipFrom(res, "chunks")
		res.Notes = append(res.Notes, fmt.Sprintf(
			"residual block from %s (not cleared after %s)",
			prev,
			seconds(r.cfg.Limit),
		))
		return false
	}
	r.baseline, r.baselineAnswer = answered, c.Baseline
	res.Baseline = r.baseline
	if c.Waited > 0 {
		res.Notes = append(res.Notes, fmt.Sprintf(
			"waited %s for residual block from %s", seconds(c.Waited), prev))
	}
	return true
}

// laterLines are the lines of the checks after the block check, in order.
var laterLines = []string{"chunks", "disorder", "position", "fake"}

// skipFrom marks the check of line, one of laterLines, and those after it
// as skipped. The fake check is marked only for a censored site, the only
// one it runs for.
func skipFrom(res *DPIResult, line string) {
	skipping := false
	for _, l := range laterLines {
		skipping = skipping || l == line
		if !skipping {
			continue
		}
		switch l {
		case "chunks":
			res.Chunks = ChunksResult{State: StepSkipped}
		case "disorder":
			res.Disorder = DisorderResult{State: StepSkipped}
		case "position":
			res.Position = PositionResult{State: StepSkipped}
		case "fake":
			if censored(res.Block) {
				res.Fake = FakeResult{State: StepSkipped}
			}
		}
	}
}

// residualCleared runs the residual check after the check of line. If a
// residual block is left, the results from skip on are spoiled: it marks
// them skipped, notes why and returns false. It also returns false when
// ctx ends.
func (r *dpiRunner) residualCleared(
	ctx context.Context,
	res *DPIResult,
	line, skip string,
) bool {
	if r.residualOK(ctx) {
		return true
	}
	if ctx.Err() != nil {
		return false
	}
	r.residualLeft = true
	skipFrom(res, skip)
	res.Notes = append(res.Notes, "residual block after the "+line+" check")
	return false
}

// residualOK runs the residual check: the benign ClientHello must be
// answered as it was before the target's first ClientHello. It returns
// false when it is not, or when ctx ends.
func (r *dpiRunner) residualOK(ctx context.Context) bool {
	r.progress.phase("dpi residual check")
	o := r.attempt(ctx, attempt{step: stepBenign, wait: r.cfg.Timeout})
	return ctx.Err() == nil && o.Class() == r.baseline
}

// answered is the residual class of a benign ClientHello the server
// answers with TLS.
var answered = measure.TLSAnswer{Kind: measure.TLSPass}.Class()

// seconds formats d in whole seconds, such as "15s".
func seconds(d time.Duration) string {
	return fmt.Sprintf("%ds", int(d.Round(time.Second)/time.Second))
}

// once makes a. ok is false when ctx ended.
func (r *dpiRunner) once(
	ctx context.Context,
	a attempt,
) (o measure.TLSAnswer, ok bool) {
	o = r.attempt(ctx, a)
	return o, ctx.Err() == nil
}

// blockResult classifies the answer of the block check.
func blockResult(a measure.TLSAnswer) BlockResult {
	b := BlockResult{State: StepDone}
	switch a.Kind {
	case measure.TLSPass:
		b.Kind = BlockClear
	case measure.TLSReset:
		b.Kind = BlockRST
	case measure.TLSSilent:
		b.Kind = BlockSilent
	case measure.TLSLocal:
		b.Kind, b.Reason = BlockUnknown, a.Detail
	default:
		b.Kind, b.Reason = BlockOther, a.Detail
	}
	return b
}

// chunks sends the ClientHello in ever smaller chunks, until they get
// through.
func (r *dpiRunner) chunks(ctx context.Context) ChunksResult {
	c := ChunksResult{State: StepDone, Reassembled: true}
loop:
	for _, n := range chunkSizes {
		r.progress.phase(fmt.Sprintf("dpi chunks %d bytes", n))
		o, ok := r.once(ctx, attempt{step: stepChunks, size: n, wait: r.cfg.Timeout})
		if !ok {
			break
		}
		switch o.Kind {
		case measure.TLSPass:
			c.PassAt = n
			c.Reassembled = n != chunkSizes[0]
			break loop
		case measure.TLSLocal:
			c.Reason = o.Detail
			break loop
		default:
			c.SmallestBlocked = n
		}
	}
	if c.SmallestBlocked == 0 {
		c.SmallestBlocked = chunkSizes[0]
	}
	return c
}

// disorder sends the ClientHello in the smallest chunks that were blocked
// in order, or the largest if none was, with disorder. The disordered
// chunks reach the server only when retransmitted, so it waits twice the
// timeout.
func (r *dpiRunner) disorder(ctx context.Context, c ChunksResult) DisorderResult {
	size := c.SmallestBlocked
	r.progress.phase(fmt.Sprintf("dpi disorder %d bytes", size))
	o, ok := r.once(ctx, attempt{step: stepDisorder, size: size, wait: 2 * r.cfg.Timeout})
	if !ok {
		return DisorderResult{}
	}
	d := DisorderResult{State: StepDone, Size: size}
	switch o.Kind {
	case measure.TLSPass:
		d.Pass = true
	case measure.TLSLocal:
		d.Reason = o.Detail
	}
	return d
}

// position finds the hop the DPI acts at, by how it blocked the scan c. A
// note is added to notes when a residual block cuts the check short.
// attempted is set when it sent ClientHellos.
func (r *dpiRunner) position(
	ctx context.Context,
	c measure.TLSCensorship,
	notes *[]string,
) (p PositionResult, attempted bool) {
	// canWatch, not a nil flows, decides here, so that tests can turn
	// watching on without a FlowWatch; measure guards a nil watch on its
	// own.
	if c.Block.Kind == measure.TLSSilent && !r.canWatch {
		return PositionResult{State: StepDone, Reason: noCaptureReason}, false
	}
	loc, ok := r.locate(ctx, r.cfg, r.addr, r.host, c, r.hops, r.flows)
	switch {
	case !ok:
		return PositionResult{}, r.hops > 0
	case loc.Residual:
		*notes = append(*notes, "residual block during the position check")
		return PositionResult{State: StepSkipped}, loc.Sent
	}
	return PositionResult{State: StepDone, Hop: loc.Hop, Reason: loc.Reason}, loc.Sent
}
