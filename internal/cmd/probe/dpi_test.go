package probe

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/measure"
	"github.com/xvzc/spoofdpi/internal/packetio/capture"
)

// withBlock makes the scan of r find block.
func withBlock(r *dpiRunner, block measure.TLSAnswer) {
	scan := r.scanTLS
	r.scanTLS = func(
		ctx context.Context, cfg measure.Config, server netip.AddrPort, host string,
		residual bool,
	) (measure.TLSCensorship, bool) {
		c, ok := scan(ctx, cfg, server, host, residual)
		c.Block = block
		return c, ok
	}
}

func TestDPI_Clear(t *testing.T) {
	f := &fakeDPI{}
	got := testRunner(f).run(context.Background(), "")
	assert.Equal(t, DPIResult{
		Measured: true,
		Baseline: answered,
		Block:    BlockResult{State: StepDone, Kind: BlockClear},
	}, got)
	assert.Equal(t, []bool{false}, f.scans, "one scan, without a residual wait")
	assert.Empty(t, f.attempts, "no other check")
}

func TestDPI_Unreachable(t *testing.T) {
	f := &fakeDPI{unreachable: true}
	got := testRunner(f).run(context.Background(), "")
	assert.Equal(t, DPIResult{
		Measured: true,
		Block:    BlockResult{State: StepDone, Kind: BlockUnreachable},
	}, got)

	// The hop measurement connected: failed connects are not taken for an
	// unreachable server.
	f = &fakeDPI{unreachable: true}
	r := testRunner(f)
	r.reachedTCP = true
	got = r.run(context.Background(), "")
	assert.Equal(t, DPIResult{
		Measured: true,
		Block: BlockResult{
			State:  StepDone,
			Kind:   BlockUnknown,
			Reason: "connect failed",
		},
	}, got)
	assert.Empty(t, f.attempts)
}

func TestDPI_ConnectLocalError(t *testing.T) {
	r := testRunner(&fakeDPI{})
	r.scanTLS = func(
		context.Context, measure.Config, netip.AddrPort, string, bool,
	) (measure.TLSCensorship, bool) {
		return measure.TLSCensorship{Connect: localAnswer("local error EMFILE")}, true
	}
	got := r.run(context.Background(), "")
	assert.Equal(t, DPIResult{
		Measured: true,
		Block: BlockResult{
			State: StepDone, Kind: BlockUnknown, Reason: "local error EMFILE",
		},
	}, got)
}

func TestDPI_ScanInterrupted(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	f := &fakeDPI{blocked: measure.TLSReset}
	got := testRunner(f).run(ctx, "")
	assert.Equal(t, DPIResult{Measured: true}, got)
	assert.Empty(t, f.attempts)
}

func TestDPI_RSTSite(t *testing.T) {
	f := &fakeDPI{blocked: measure.TLSReset, passChunk: 8, disorderPasses: true, hop: 7}
	got := testRunner(f).run(context.Background(), "")
	assert.Equal(t, DPIResult{
		Measured: true,
		Baseline: answered,
		Block:    BlockResult{State: StepDone, Kind: BlockRST},
		Chunks: ChunksResult{
			State: StepDone, Reassembled: true, PassAt: 8, SmallestBlocked: 11,
		},
		Disorder: DisorderResult{State: StepDone, Pass: true, Size: 11},
		Position: PositionResult{State: StepDone, Hop: 7},
		Fake:     FakeResult{State: StepDone, Reason: noCaptureReason},
	}, got)

	var sizes []int
	for _, a := range f.steps(stepChunks) {
		sizes = append(sizes, a.size)
	}
	assert.Equal(t, []int{35, 32, 29, 26, 23, 20, 17, 14, 11, 8}, sizes,
		"stops at the first size that passes")
	assert.Equal(t, time.Second, f.steps(stepChunks)[0].wait)
	assert.Equal(t, 2*time.Second, f.steps(stepDisorder)[0].wait, "disorder waits twice")
	assert.Len(t, f.steps(stepBenign), 4, "a residual check after each of steps 1-4")
	assert.Equal(t, []int{12}, f.located, "the position scan goes up to the hops")
}

func TestDPI_SilentSite(t *testing.T) {
	f := &fakeDPI{blocked: measure.TLSSilent, hop: 5}
	r := testRunner(f)
	got := r.run(context.Background(), "")
	assert.Equal(t, DPIResult{
		Measured: true,
		Baseline: answered,
		Block:    BlockResult{State: StepDone, Kind: BlockSilent},
		Chunks:   ChunksResult{State: StepDone, Reassembled: true, SmallestBlocked: 2},
		Disorder: DisorderResult{State: StepDone, Size: 2},
		Position: PositionResult{State: StepDone, Reason: noCaptureReason},
		Fake:     FakeResult{State: StepDone, Reason: noCaptureReason},
	}, got, "without capture")
	assert.Empty(t, f.located)

	f = &fakeDPI{blocked: measure.TLSSilent, hop: 5}
	r = testRunner(f)
	r.canWatch = true
	got = r.run(context.Background(), "")
	assert.Equal(t, PositionResult{State: StepDone, Hop: 5}, got.Position, "with capture")
}

func TestDPI_PositionGetsTheCapture(t *testing.T) {
	src := newFakeSource(t)
	flows := capture.NewFlowWatch(src)
	defer flows.Close()
	r := testRunner(&fakeDPI{})
	r.canWatch, r.flows, r.hops = true, flows, 7
	var gotWatch *capture.FlowWatch
	var gotHops int
	r.locate = func(
		_ context.Context, _ measure.Config, _ netip.AddrPort, _ string,
		_ measure.TLSCensorship, hops int, watch *capture.FlowWatch,
	) (measure.DPILocation, bool) {
		gotHops, gotWatch = hops, watch
		return measure.DPILocation{Hop: 3, Sent: true}, true
	}
	p, attempted := r.position(context.Background(),
		measure.TLSCensorship{Block: drop}, new([]string))
	assert.Equal(t, PositionResult{State: StepDone, Hop: 3}, p)
	assert.True(t, attempted)
	assert.Same(t, flows, gotWatch)
	assert.Equal(t, 7, gotHops)
}

func TestDPI_PositionInterrupted(t *testing.T) {
	r := testRunner(&fakeDPI{})
	r.locate = func(
		context.Context, measure.Config, netip.AddrPort, string, measure.TLSCensorship,
		int, *capture.FlowWatch,
	) (measure.DPILocation, bool) {
		return measure.DPILocation{}, false
	}
	p, attempted := r.position(context.Background(),
		measure.TLSCensorship{Block: rst}, new([]string))
	assert.Equal(t, PositionResult{}, p)
	assert.True(t, attempted, "ClientHellos may have been sent")
}

func TestDPI_NotReassembled(t *testing.T) {
	f := &fakeDPI{blocked: measure.TLSReset, passChunk: 35, disorderPasses: true}
	got := testRunner(f).run(context.Background(), "")
	assert.Equal(
		t,
		ChunksResult{State: StepDone, PassAt: 35, SmallestBlocked: 35},
		got.Chunks,
	)
	assert.Equal(t, DisorderResult{State: StepDone, Pass: true, Size: 35}, got.Disorder)
	assert.Equal(t, PositionResult{State: StepDone}, got.Position, "no RST at any TTL")
}

func TestDPI_OtherBlock(t *testing.T) {
	alert := measure.TLSAnswer{
		Kind: measure.TLSOther, Detail: "TLS alert 40", ServerReplied: true,
	}
	r := testRunner(&fakeDPI{blocked: measure.TLSOther})
	withBlock(r, alert)
	got := r.run(context.Background(), "")
	assert.Equal(
		t,
		BlockResult{State: StepDone, Kind: BlockOther, Reason: "TLS alert 40"},
		got.Block,
	)
	assert.Equal(
		t,
		ChunksResult{State: StepDone, Reassembled: true, SmallestBlocked: 2},
		got.Chunks,
	)
	assert.Equal(t,
		PositionResult{State: StepDone, Reason: "block is neither RST nor silent"},
		got.Position)
}

func TestDPI_ResidualBlockAfterSteps(t *testing.T) {
	tcs := []struct {
		name string
		// benignBlockedFrom is the benign ClientHello of the residual
		// checks, from 1 for the one after the block check, that is the
		// first to be blocked.
		benignBlockedFrom int
		want              DPIResult
	}{
		{
			name:              "after block",
			benignBlockedFrom: 1,
			want: DPIResult{
				Measured: true,
				Baseline: answered,
				Block:    BlockResult{State: StepDone, Kind: BlockRST},
				Chunks:   ChunksResult{State: StepSkipped},
				Disorder: DisorderResult{State: StepSkipped},
				Position: PositionResult{State: StepSkipped},
				Fake:     FakeResult{State: StepSkipped},
				Notes:    []string{"residual block after the block check"},
			},
		},
		{
			name:              "after chunks",
			benignBlockedFrom: 2,
			want: DPIResult{
				Measured: true,
				Baseline: answered,
				Block:    BlockResult{State: StepDone, Kind: BlockRST},
				Chunks:   ChunksResult{State: StepSkipped},
				Disorder: DisorderResult{State: StepSkipped},
				Position: PositionResult{State: StepSkipped},
				Fake:     FakeResult{State: StepSkipped},
				Notes:    []string{"residual block after the chunks check"},
			},
		},
		{
			name:              "after disorder",
			benignBlockedFrom: 3,
			want: DPIResult{
				Measured: true,
				Baseline: answered,
				Block:    BlockResult{State: StepDone, Kind: BlockRST},
				Chunks: ChunksResult{
					State: StepDone, Reassembled: true, PassAt: 8, SmallestBlocked: 11,
				},
				Disorder: DisorderResult{State: StepSkipped},
				Position: PositionResult{State: StepSkipped},
				Fake:     FakeResult{State: StepSkipped},
				Notes:    []string{"residual block after the disorder check"},
			},
		},
		{
			name:              "after position",
			benignBlockedFrom: 4,
			want: DPIResult{
				Measured: true,
				Baseline: answered,
				Block:    BlockResult{State: StepDone, Kind: BlockRST},
				Chunks: ChunksResult{
					State: StepDone, Reassembled: true, PassAt: 8, SmallestBlocked: 11,
				},
				Disorder: DisorderResult{State: StepDone, Size: 11},
				Position: PositionResult{State: StepSkipped},
				Fake:     FakeResult{State: StepSkipped},
				Notes:    []string{"residual block after the position check"},
			},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeDPI{
				blocked:        measure.TLSReset,
				passChunk:      8,
				hop:            3,
				dropBenignFrom: tc.benignBlockedFrom,
			}
			assert.Equal(t, tc.want, testRunner(f).run(context.Background(), ""))
		})
	}
}

func TestDPI_ResidualBlockDuringPosition(t *testing.T) {
	f := &fakeDPI{blocked: measure.TLSReset, hop: 3}
	r := testRunner(f)
	r.locate = func(
		context.Context, measure.Config, netip.AddrPort, string, measure.TLSCensorship,
		int, *capture.FlowWatch,
	) (measure.DPILocation, bool) {
		return measure.DPILocation{Residual: true, Sent: true}, true
	}
	got := r.run(context.Background(), "")
	assert.Equal(t, PositionResult{State: StepSkipped}, got.Position)
	assert.Equal(t, []string{"residual block during the position check"}, got.Notes)
	assert.True(t, r.residualLeft)
}

func TestDPI_ServerAlertPassesResidualCheck(t *testing.T) {
	f := &fakeDPI{
		blocked: measure.TLSReset,
		hop:     3,
		baseline: measure.TLSAnswer{
			Kind: measure.TLSOther, Detail: "TLS alert 112", ServerReplied: true,
		},
	}
	got := testRunner(f).run(context.Background(), "")
	assert.Empty(t, got.Notes)
	assert.Equal(t, PositionResult{State: StepDone, Hop: 3}, got.Position)
}

func TestDPI_ResidualWaitBetweenTargets(t *testing.T) {
	t.Run("cleared", func(t *testing.T) {
		f := &fakeDPI{dropsFirstBenign: true}
		r := testRunner(f)
		r.cfg.Recheck = 2 * time.Second
		got := r.run(context.Background(), "a.test")
		assert.Equal(t, []bool{true}, f.scans, "the scan waits for the residual block")
		assert.Equal(t, BlockResult{State: StepDone, Kind: BlockClear}, got.Block)
		assert.Equal(t, answered, got.Baseline)
		assert.Equal(t, []string{"waited 2s for residual block from a.test"}, got.Notes)
	})

	t.Run("clear at once", func(t *testing.T) {
		f := &fakeDPI{}
		got := testRunner(f).run(context.Background(), "a.test")
		assert.Empty(t, got.Notes)
		assert.Equal(t, []bool{true}, f.scans)
	})

	t.Run("not cleared", func(t *testing.T) {
		f := &fakeDPI{blocked: measure.TLSReset, residual: true}
		r := testRunner(f)
		r.cfg.Limit = 2 * time.Second
		got := r.run(context.Background(), "a.test")
		assert.Equal(t, DPIResult{
			Measured: true,
			Block:    BlockResult{State: StepSkipped},
			Chunks:   ChunksResult{State: StepSkipped},
			Disorder: DisorderResult{State: StepSkipped},
			Position: PositionResult{State: StepSkipped},
			Notes:    []string{"residual block from a.test (not cleared after 2s)"},
		}, got)
		assert.Empty(t, f.attempts, "no check runs")
	})
}

func TestDPI_InterruptedStopsAttempts(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	f := &fakeDPI{blocked: measure.TLSReset}
	r := testRunner(f)
	r.attempt = func(c context.Context, a attempt) measure.TLSAnswer {
		if a.step == stepChunks {
			cancel()
		}
		return f.attempt(c, a)
	}
	r.run(ctx, "")
	assert.Len(t, f.steps(stepChunks), 1)
	assert.Empty(t, f.steps(stepDisorder))
}

func TestDPI_ProgressPhases(t *testing.T) {
	f := &fakeDPI{blocked: measure.TLSReset, passChunk: 20, hop: 2}
	r := testRunner(f)
	var phases []string
	r.progress = targetProgress{
		report: func(e progressEvent) { phases = append(phases, e.phase) },
		target: 3,
	}
	r.run(context.Background(), "")
	require.NotEmpty(t, phases)
	assert.Contains(t, phases, "dpi chunks 20 bytes")
	assert.Contains(t, phases, "dpi disorder 23 bytes")
	assert.Contains(t, phases, "dpi residual check")
}

// TestMeasureDPI_Steps checks that the steps of the scans of measure are
// reported as phases of the DPI checks, and their residual waits as
// waits.
func TestMeasureDPI_Steps(t *testing.T) {
	f := &fakeDPI{blocked: measure.TLSReset, hop: 2, dropsFirstBenign: true}
	p := testProber(nil, nil)
	p.scans = scans{scanTLS: f.scanTLS, locate: f.locate}
	p.attempts = func(netip.AddrPort, string) attemptFunc { return f.attempt }
	p.residual = residualWait{
		recheck: 10 * time.Millisecond,
		limit:   50 * time.Millisecond,
	}
	var events []progressEvent
	progress := targetProgress{
		report: func(e progressEvent) { events = append(events, e) },
		target: 1,
	}
	p.measureDPI(context.Background(), target(t, "a.test"), testServer.Addr(),
		TCPResult{Status: TCPMeasured, Hops: 3}, "b.test", progress)

	var phases []string
	for _, e := range events {
		assert.Equal(t, 1, e.target)
		if !e.waitStart.IsZero() {
			assert.Equal(t, 50*time.Millisecond, e.waitLimit)
		}
		phases = append(phases, e.phase)
	}
	require.GreaterOrEqual(t, len(phases), 4)
	assert.Equal(t, []string{
		"dpi connect", "dpi residual check", "waiting for residual block", "dpi block",
	}, phases[:4])
	assert.Contains(t, phases, "dpi position TTL 2")
}

func TestDPI_UnreachableBeforeResidualWait(t *testing.T) {
	f := &fakeDPI{unreachable: true, residual: true}
	got := testRunner(f).run(context.Background(), "a.test")
	assert.Equal(t, DPIResult{
		Measured: true,
		Block:    BlockResult{State: StepDone, Kind: BlockUnreachable},
	}, got)
	assert.Empty(t, f.attempts)
}

func TestDPI_Baseline(t *testing.T) {
	// A front end that closes connections for names it does not serve.
	closed := measure.TLSAnswer{Kind: measure.TLSOther, Detail: "closed"}
	f := &fakeDPI{
		blocked:        measure.TLSReset,
		passChunk:      8,
		disorderPasses: true,
		hop:            3,
		baseline:       closed,
	}
	got := testRunner(f).run(context.Background(), "")
	assert.Equal(t, []string{"benign baseline: closed"}, got.Notes)
	assert.Equal(t, PositionResult{State: StepDone, Hop: 3}, got.Position,
		"residual checks that match the baseline pass")

	// After the block check, the benign ClientHello is reset instead.
	r := testRunner(f)
	r.attempt = func(ctx context.Context, a attempt) measure.TLSAnswer {
		if a.step == stepBenign {
			return rst
		}
		return f.attempt(ctx, a)
	}
	got = r.run(context.Background(), "")
	assert.Equal(t, BlockResult{State: StepDone, Kind: BlockRST}, got.Block,
		"the block line keeps its value")
	assert.Equal(t, StepSkipped, got.Chunks.State)
	assert.Equal(t, "closed", got.Baseline)
	assert.Equal(t,
		[]string{"benign baseline: closed", "residual block after the block check"},
		got.Notes)

	// A TLS alert and a ServerHello are both the server answering.
	f.baseline = measure.TLSAnswer{
		Kind: measure.TLSOther, Detail: "TLS alert 112", ServerReplied: true,
	}
	r = testRunner(f)
	r.attempt = func(ctx context.Context, a attempt) measure.TLSAnswer {
		if a.step == stepBenign {
			return pass
		}
		return f.attempt(ctx, a)
	}
	got = r.run(context.Background(), "")
	assert.Empty(t, got.Notes)
}

func TestDPI_LocalFailures(t *testing.T) {
	cannotBuild := localAnswer("build ClientHello: boom")
	t.Run("block", func(t *testing.T) {
		r := testRunner(&fakeDPI{})
		withBlock(r, cannotBuild)
		got := r.run(context.Background(), "")
		assert.Equal(t, DPIResult{
			Measured: true,
			Baseline: answered,
			Block: BlockResult{
				State: StepDone, Kind: BlockUnknown, Reason: "build ClientHello: boom",
			},
		}, got)
	})
	t.Run("chunks and disorder", func(t *testing.T) {
		f := &fakeDPI{blocked: measure.TLSReset, hop: 2}
		r := testRunner(f)
		r.attempt = func(ctx context.Context, a attempt) measure.TLSAnswer {
			switch {
			case a.step == stepChunks && a.size <= 20:
				return cannotBuild
			case a.step == stepDisorder:
				return localAnswer("cannot set TTL")
			}
			return f.attempt(ctx, a)
		}
		got := r.run(context.Background(), "")
		assert.Equal(t, ChunksResult{
			State: StepDone, Reassembled: true, SmallestBlocked: 23,
			Reason: "build ClientHello: boom",
		}, got.Chunks)
		assert.Equal(t,
			DisorderResult{State: StepDone, Size: 23, Reason: "cannot set TTL"},
			got.Disorder, "not counted as blocked")
		assert.Equal(t, PositionResult{State: StepDone, Hop: 2}, got.Position)
	})
}

func TestBlockResult(t *testing.T) {
	for _, tc := range []struct {
		a    measure.TLSAnswer
		want BlockResult
	}{
		{pass, BlockResult{State: StepDone, Kind: BlockClear}},
		{rst, BlockResult{State: StepDone, Kind: BlockRST}},
		{drop, BlockResult{State: StepDone, Kind: BlockSilent}},
		{
			localAnswer("cannot set TTL"),
			BlockResult{State: StepDone, Kind: BlockUnknown, Reason: "cannot set TTL"},
		},
		{
			measure.TLSAnswer{Kind: measure.TLSOther, Detail: "closed"},
			BlockResult{State: StepDone, Kind: BlockOther, Reason: "closed"},
		},
	} {
		assert.Equal(t, tc.want, blockResult(tc.a))
	}
}
