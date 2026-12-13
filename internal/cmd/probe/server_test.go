package probe

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/xvzc/spoofdpi/internal/measure"
)

// runWithServer runs the DPI checks, then the server check, as
// measureDPI does.
func runWithServer(
	ctx context.Context,
	r *dpiRunner,
	prev string,
) (DPIResult, ServerResult) {
	res := r.run(ctx, prev)
	return res, r.server(ctx, &res)
}

// allDrop is the server check's result for a server that drops every
// fake.
func allDrop(badSNI string) ServerResult {
	return ServerResult{
		Measured:  true,
		State:     StepDone,
		BadSNI:    badSNI,
		SeqOffset: ServerOffsetResult{State: StepDone, DropsFrom: 1},
		AckOffset: ServerOffsetResult{State: StepDone, DropsFrom: 1},
		BadMD5:    ServerVariantResult{State: StepDone, Drops: true},
	}
}

// allDropTries is the number of attempts of the server check of a server
// that drops every fake: the offsets -1 and -2 of each search, and
// bad_md5.
const allDropTries = 2 + 2 + 1

// breaksBelow returns a serverAnswer: the server answers with o after the
// seq offset fakes of magnitudes below seq and the ack offset fakes below
// ack, and drops the other fakes.
func breaksBelow(
	seq, ack int64,
	o measure.TLSAnswer,
) func(fakeVariant) (measure.TLSAnswer, bool) {
	return func(v fakeVariant) (measure.TLSAnswer, bool) {
		m := -(v.seqOffset + v.ackOffset)
		switch {
		case v.seqOffset != 0:
			return o, m < seq
		case v.ackOffset != 0:
			return o, m < ack
		}
		return measure.TLSAnswer{}, false
	}
}

func TestServer_Clear(t *testing.T) {
	f := &fakeDPI{}
	r := fakeRunner(f)
	_, got := runWithServer(context.Background(), r, "")
	assert.Equal(t, allDrop("answers"), got)

	assert.Empty(t, f.steps(stepServerFake))
	tries := f.steps(stepServerFakeHost)
	assert.Len(t, tries, allDropTries, "with the site's own ClientHello")
	want := []fakeVariant{
		seqVariant(1), seqVariant(2), ackVariant(1), ackVariant(2), badMD5Variant,
	}
	for i, a := range tries {
		assert.Equal(t, want[i], a.variant, "once each")
		assert.Equal(t, time.Second, a.wait)
		assert.Equal(t, testAnswerWait, a.linger, "the scan's answer wait")
	}
	assert.Len(t, f.steps(stepBenign), 1, "the residual check")
}

func TestServer_ClearRejectsUnknownSNI(t *testing.T) {
	// The baseline is not used: the site's own ClientHello is answered.
	f := &fakeDPI{
		baseline: measure.TLSAnswer{
			Kind: measure.TLSOther, Detail: "TLS alert 112", ServerReplied: true,
		},
		serverAnswer: func(v fakeVariant) (measure.TLSAnswer, bool) {
			return measure.TLSAnswer{
				Kind:          measure.TLSOther,
				Detail:        "answered other ClientHello",
				ServerReplied: true,
				AnsweredOther: true,
			}, v.badMD5
		},
	}
	r := fakeRunner(f)
	_, got := runWithServer(context.Background(), r, "")
	assert.Equal(t, "alert 112 (unrecognized_name)", got.BadSNI)
	assert.Empty(t, got.Reason)
	assert.Equal(t, ServerOffsetResult{State: StepDone, DropsFrom: 1}, got.SeqOffset)
	assert.Equal(t,
		ServerVariantResult{State: StepDone, Break: "bad sni"},
		got.BadMD5, "the fake's session ID echoed")
	assert.Len(t, f.steps(stepServerFakeHost), allDropTries)
}

func TestServer_Censored(t *testing.T) {
	f := &fakeDPI{blocked: measure.TLSReset, hop: 3, fakePass: allFakesPass()}
	res, got := runWithServer(context.Background(), fakeRunner(f), "")
	assert.Equal(t, allDrop("answers"), got)
	assert.Empty(t, res.Notes)
	assert.Len(t, f.steps(stepServerFake), allDropTries, "with the benign ClientHello")
	assert.Empty(t, f.steps(stepServerFakeHost))
}

func TestServer_CensoredRejectsUnknownSNI(t *testing.T) {
	for _, benign := range []measure.TLSAnswer{
		{Kind: measure.TLSOther, Detail: "TLS alert 112", ServerReplied: true},
		{Kind: measure.TLSOther, Detail: "closed"},
		{Kind: measure.TLSReset},
	} {
		f := &fakeDPI{
			blocked: measure.TLSReset, hop: 3, fakePass: allFakesPass(), baseline: benign,
		}
		_, got := runWithServer(context.Background(), testRunner(f), "")
		assert.Equal(t, ServerResult{
			Measured: true, State: StepDone,
			BadSNI: badSNIValue(benign), Reason: "server rejects unknown SNI",
		}, got, "%s, even without root", benign.Detail)
		assert.Empty(t, f.steps(stepServerFake))
	}
}

func TestServer_OffsetSearch(t *testing.T) {
	closed := measure.TLSAnswer{Kind: measure.TLSOther, Detail: "closed"}
	tcs := []struct {
		name         string
		serverAnswer func(fakeVariant) (measure.TLSAnswer, bool)
		// attempt, if set, answers the fakes it has an answer for.
		attempt func(a attempt) (measure.TLSAnswer, bool)
		wantSeq ServerOffsetResult
		wantAck ServerOffsetResult
	}{
		{
			name:         "drops from a magnitude on",
			serverAnswer: breaksBelow(517, 66000, closed),
			wantSeq: ServerOffsetResult{
				State: StepDone, DropsFrom: 1024, LastBreak: 512, Break: "closed",
			},
			wantAck: ServerOffsetResult{
				State: StepDone, DropsFrom: 131072, LastBreak: 65536, Break: "closed",
			},
		},
		{
			name: "the break nearest the boundary",
			serverAnswer: func(v fakeVariant) (measure.TLSAnswer, bool) {
				switch m := -v.seqOffset; {
				case m == 0:
					return measure.TLSAnswer{}, false
				case m < 100:
					return rst, true
				case m < 10000:
					return measure.TLSAnswer{
						Kind:          measure.TLSOther,
						Detail:        "TLS alert 10",
						ServerReplied: true,
					}, true
				}
				return measure.TLSAnswer{}, false
			},
			wantSeq: ServerOffsetResult{
				State: StepDone, DropsFrom: 16384, LastBreak: 8192, Break: "alert 10",
			},
			wantAck: ServerOffsetResult{State: StepDone, DropsFrom: 1},
		},
		{
			name: "breaks at every offset",
			serverAnswer: breaksBelow(maxOffset+1, 0, measure.TLSAnswer{
				Kind: measure.TLSOther, ServerReplied: true, AnsweredOther: true,
			}),
			wantSeq: ServerOffsetResult{
				State: StepDone, LastBreak: maxOffset, Break: "bad sni",
			},
			wantAck: ServerOffsetResult{State: StepDone, DropsFrom: 1},
		},
		{
			name: "breaks again past a dropped offset",
			serverAnswer: func(v fakeVariant) (measure.TLSAnswer, bool) {
				m := -v.ackOffset
				return rst, m != 0 && (m < 8 || m >= 16)
			},
			wantSeq: ServerOffsetResult{State: StepDone, DropsFrom: 1},
			wantAck: ServerOffsetResult{State: StepUnstable},
		},
		{
			name:         "fails on this host",
			serverAnswer: breaksBelow(1000, 1000, rst),
			attempt: func(a attempt) (measure.TLSAnswer, bool) {
				if a.variant == ackVariant(4) {
					return localAnswer("seq not learned"), true
				}
				return measure.TLSAnswer{}, false
			},
			wantSeq: ServerOffsetResult{
				State: StepDone, DropsFrom: 1024, LastBreak: 512, Break: "reset",
			},
			wantAck: ServerOffsetResult{State: StepDone, Reason: "seq not learned"},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeDPI{serverAnswer: tc.serverAnswer}
			r := fakeRunner(f)
			r.attempt = func(ctx context.Context, a attempt) measure.TLSAnswer {
				if tc.attempt != nil && a.step == stepServerFakeHost {
					if o, ok := tc.attempt(a); ok {
						return o
					}
				}
				return f.attempt(ctx, a)
			}
			_, got := runWithServer(context.Background(), r, "")
			assert.Equal(t, tc.wantSeq, got.SeqOffset)
			assert.Equal(t, tc.wantAck, got.AckOffset)
			assert.Equal(t, ServerVariantResult{State: StepDone, Drops: true}, got.BadMD5)
		})
	}
}

func TestServer_BadMD5Breaks(t *testing.T) {
	f := &fakeDPI{serverAnswer: func(v fakeVariant) (measure.TLSAnswer, bool) {
		return measure.TLSAnswer{Kind: measure.TLSOther, Detail: "closed"}, v.badMD5
	}}
	_, got := runWithServer(context.Background(), fakeRunner(f), "")
	assert.Equal(t, ServerVariantResult{State: StepDone, Break: "closed"}, got.BadMD5)
}

func TestServer_ExactAnswer(t *testing.T) {
	// The benign ClientHello alone gets a ServerHello; after a fake, any
	// other answer breaks, a TLS alert too.
	f := &fakeDPI{
		blocked: measure.TLSReset,
		hop:     3,
		serverAnswer: breaksBelow(10, 0, measure.TLSAnswer{
			Kind: measure.TLSOther, Detail: "TLS alert 112", ServerReplied: true,
		}),
	}
	_, got := runWithServer(context.Background(), fakeRunner(f), "")
	assert.Equal(t, "answers", got.BadSNI)
	assert.Equal(
		t,
		ServerOffsetResult{
			State:     StepDone,
			DropsFrom: 16,
			LastBreak: 8,
			Break:     "alert 112",
		},
		got.SeqOffset,
	)
	assert.Equal(t, ServerOffsetResult{State: StepDone, DropsFrom: 1}, got.AckOffset)
}

func TestServerVariantResult(t *testing.T) {
	tcs := []struct {
		name string
		o    measure.TLSAnswer
		want ServerVariantResult
	}{
		{
			name: "drops",
			o:    pass,
			want: ServerVariantResult{State: StepDone, Drops: true},
		},
		{
			name: "breaks",
			o:    rst,
			want: ServerVariantResult{State: StepDone, Break: "reset"},
		},
		{
			name: "times out",
			o:    drop,
			want: ServerVariantResult{State: StepDone, Break: "timeout"},
		},
		{
			name: "local",
			o:    localAnswer("seq not learned"),
			want: ServerVariantResult{State: StepDone, Reason: "seq not learned"},
		},
		{
			name: "an alert",
			o: measure.TLSAnswer{
				Kind: measure.TLSOther, Detail: "TLS alert 50", ServerReplied: true,
			},
			want: ServerVariantResult{State: StepDone, Break: "alert 50"},
		},
		{
			name: "the fake answered",
			o: measure.TLSAnswer{
				Kind: measure.TLSOther, ServerReplied: true, AnsweredOther: true,
			},
			want: ServerVariantResult{State: StepDone, Break: "bad sni"},
		},
		{
			name: "unexpected reply",
			o:    measure.TLSAnswer{Kind: measure.TLSOther, Detail: "unexpected reply"},
			want: ServerVariantResult{State: StepDone, Break: "unexpected reply"},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, serverVariantResult(tc.o))
		})
	}
}

func TestBadSNIValue(t *testing.T) {
	alert := func(detail string) measure.TLSAnswer {
		return measure.TLSAnswer{
			Kind:          measure.TLSOther,
			Detail:        detail,
			ServerReplied: true,
		}
	}
	assert.Equal(t, "answers", badSNIValue(pass))
	assert.Equal(t, "reset", badSNIValue(rst))
	assert.Equal(t, "silent", badSNIValue(drop))
	assert.Equal(t, "closed",
		badSNIValue(measure.TLSAnswer{Kind: measure.TLSOther, Detail: "closed"}))
	assert.Equal(t, "unknown (local error EMFILE)",
		badSNIValue(localAnswer("local error EMFILE")))
	assert.Equal(t, "alert 112 (unrecognized_name)", badSNIValue(alert("TLS alert 112")))
	assert.Equal(t, "alert 250", badSNIValue(alert("TLS alert 250")))
	assert.Equal(t, "alert", badSNIValue(alert("TLS alert")))
}

func TestServer_BaselineAfterResidualWait(t *testing.T) {
	f := &fakeDPI{baseline: measure.TLSAnswer{
		Kind: measure.TLSOther, Detail: "TLS alert 112", ServerReplied: true,
	}}
	_, got := runWithServer(context.Background(), fakeRunner(f), "a.test")
	assert.Equal(t, "alert 112 (unrecognized_name)", got.BadSNI,
		"the answer that cleared the wait")
	assert.Equal(t, allDrop("alert 112 (unrecognized_name)"), got, "a clear site")
}

func TestServer_ResidualBlock(t *testing.T) {
	// The residual check after the server check fails.
	f := &fakeDPI{dropBenignFrom: 1}
	res, got := runWithServer(context.Background(), fakeRunner(f), "")
	assert.Equal(t, ServerResult{Measured: true, State: StepSkipped}, got)
	assert.Equal(t, []string{"residual block after the server check"}, res.Notes)
}

func TestServer_AfterResidualBlock(t *testing.T) {
	// The residual check after the chunks check fails.
	f := &fakeDPI{blocked: measure.TLSReset, passChunk: 8, hop: 3, dropBenignFrom: 2}
	res, got := runWithServer(context.Background(), fakeRunner(f), "")
	assert.Equal(t, ServerResult{Measured: true, State: StepSkipped}, got)
	assert.Equal(t, []string{"residual block after the chunks check"}, res.Notes)
	assert.Empty(t, f.steps(stepServerFake))
}

func TestServer_NotMeasured(t *testing.T) {
	tcs := []struct {
		name string
		f    *fakeDPI
		prev string
	}{
		{name: "unreachable", f: &fakeDPI{unreachable: true}},
		{name: "residual block not cleared", f: &fakeDPI{residual: true}, prev: "a.test"},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			_, got := runWithServer(context.Background(), fakeRunner(tc.f), tc.prev)
			assert.Equal(t, ServerResult{}, got)
			assert.Empty(t, tc.f.steps(stepServerFake))
		})
	}

	r := fakeRunner(&fakeDPI{})
	withBlock(r, localAnswer("build ClientHello: boom"))
	_, got := runWithServer(context.Background(), r, "")
	assert.Equal(t, ServerResult{}, got, "unknown")
}

func TestServer_NeedsRoot(t *testing.T) {
	f := &fakeDPI{}
	_, got := runWithServer(context.Background(), testRunner(f), "")
	assert.Equal(
		t,
		ServerResult{
			Measured: true, State: StepDone, BadSNI: "answers", Reason: noCaptureReason,
		},
		got,
	)
	assert.Empty(t, f.steps(stepServerFakeHost))
}

func TestServer_Interrupted(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	f := &fakeDPI{}
	r := fakeRunner(f)
	r.attempt = func(c context.Context, a attempt) measure.TLSAnswer {
		if a.step == stepServerFakeHost {
			cancel()
		}
		return f.attempt(c, a)
	}
	runWithServer(ctx, r, "")
	assert.Len(t, f.steps(stepServerFakeHost), 1)
}

func TestServer_ProgressPhases(t *testing.T) {
	r := fakeRunner(&fakeDPI{})
	var phases []string
	r.progress = targetProgress{
		report: func(e progressEvent) { phases = append(phases, e.phase) },
	}
	runWithServer(context.Background(), r, "")
	assert.Contains(t, phases, "server preparing fake packets")
	assert.Contains(t, phases, "server seq_offset -1")
	assert.Contains(t, phases, "server ack_offset -2")
	assert.Contains(t, phases, "server bad_md5")
	assert.Equal(t, "dpi residual check", phases[len(phases)-1])
}

func TestServer_LocalBaseline(t *testing.T) {
	withLocalBaseline := func(f *fakeDPI) *dpiRunner {
		f.baseline = localAnswer("local error EMFILE")
		return fakeRunner(f)
	}

	f := &fakeDPI{blocked: measure.TLSReset, hop: 3}
	_, got := runWithServer(context.Background(), withLocalBaseline(f), "")
	assert.Equal(t, ServerResult{
		Measured: true, State: StepDone,
		BadSNI: "unknown (local error EMFILE)", Reason: "local error EMFILE",
	}, got, "censored: the server is not blamed")
	assert.Empty(t, f.steps(stepServerFake))

	f = &fakeDPI{}
	_, got = runWithServer(context.Background(), withLocalBaseline(f), "")
	assert.Equal(t, "unknown (local error EMFILE)", got.BadSNI)
	assert.Empty(t, got.Reason)
	assert.Equal(t, allDrop("unknown (local error EMFILE)"), got,
		"clear: the site's own ClientHello")
}
