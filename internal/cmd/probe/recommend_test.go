package probe

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
)

// censoredResult returns the result of a.test, censored with an RST at 10
// hops, with change applied.
func censoredResult(change func(r *Result)) Result {
	r := Result{
		Target: Target{Input: "a.test", Host: "a.test"},
		TCP:    TCPResult{Status: TCPMeasured, Hops: 10},
		UDP:    UDPResult{Status: UDPMeasured, Hops: 10},
		DPI: DPIResult{
			Measured: true,
			Block:    BlockResult{State: StepDone, Kind: BlockRST},
		},
	}
	if change != nil {
		change(&r)
	}
	return r
}

var (
	passedFake = FakeVariantResult{State: StepDone, Pass: true}
	ttlFake    = FakeResult{State: StepDone, TTL: passedFake}
	doneServer = ServerResult{Measured: true, State: StepDone, BadSNI: "answers"}
)

// withFakes sets the fake check, with the ttl fake passing, and the server
// check, with change applied to them.
func withFakes(change func(f *FakeResult, s *ServerResult)) func(r *Result) {
	return func(r *Result) {
		r.DPI.Fake, r.Server = ttlFake, doneServer
		change(&r.DPI.Fake, &r.Server)
	}
}

// learned sets the learned TCP and UDP hop counts to the actual ones plus
// gap.
func learned(tcpGap, udpGap int) func(r *Result) {
	return func(r *Result) {
		r.TCPLearned = LearnedResult{Status: Learned, Hops: uint8(r.TCP.Hops + tcpGap)}
		r.UDPLearned = LearnedResult{Status: Learned, Hops: uint8(r.UDP.Hops + udpGap)}
	}
}

// bodiesOf returns the body of each of recs.
func bodiesOf(recs []recommendation) []string {
	var bodies []string
	for _, rec := range recs {
		bodies = append(bodies, rec.body)
	}
	return bodies
}

const (
	fakeTTLOptions  = "tls-fake-preflight=2"
	quicFakeOptions = "quic-fake-preflight=2"
)

func TestRecommend(t *testing.T) {
	tcs := []struct {
		name    string
		r       Result
		options []string
	}{
		{
			name: "clear site",
			r: censoredResult(func(r *Result) {
				r.DPI.Block.Kind = BlockClear
				r.DPI.Chunks = ChunksResult{State: StepDone, PassAt: 35}
				r.DPI.Fake, r.Server = ttlFake, doneServer
				r.QUIC = QUICResult{Status: QUICClear}
			}),
		},
		{
			name: "censored without results",
			r:    censoredResult(nil),
		},
		{
			name: "chunks not reassembled",
			r: censoredResult(func(r *Result) {
				r.DPI.Chunks = ChunksResult{State: StepDone, PassAt: 35, SmallestBlocked: 35}
			}),
			options: []string{"tls-split=\"mode=chunk:size=35\""},
		},
		{
			name: "chunks reassembled, passes at 8",
			r: censoredResult(func(r *Result) {
				r.DPI.Chunks = ChunksResult{
					State: StepDone, Reassembled: true, PassAt: 8, SmallestBlocked: 11,
				}
			}),
			options: []string{"tls-split=\"mode=chunk:size=8\""},
		},
		{
			name: "chunks reassembled at every size",
			r: censoredResult(func(r *Result) {
				r.DPI.Chunks = ChunksResult{
					State: StepDone, Reassembled: true, SmallestBlocked: 2,
				}
			}),
		},
		{
			name: "chunks with a reason",
			r: censoredResult(func(r *Result) {
				r.DPI.Chunks = ChunksResult{
					State: StepDone, PassAt: 35, Reason: "local error EMFILE",
				}
			}),
		},
		{
			name: "chunks spoiled by a residual block",
			r: censoredResult(func(r *Result) {
				r.DPI.Chunks = ChunksResult{State: StepSkipped, PassAt: 35}
			}),
		},
		{
			name: "disorder at the default chunk size",
			r: censoredResult(func(r *Result) {
				r.DPI.Disorder = DisorderResult{State: StepDone, Pass: true, Size: 35}
			}),
			options: []string{
				"tls-split=\"mode=chunk:size=35\", tls-split-disorder=true",
			},
		},
		{
			name: "disorder at 11 bytes",
			r: censoredResult(func(r *Result) {
				r.DPI.Disorder = DisorderResult{State: StepDone, Pass: true, Size: 11}
			}),
			options: []string{
				"tls-split=\"mode=chunk:size=11\", tls-split-disorder=true",
			},
		},
		{
			name: "disorder blocked",
			r: censoredResult(func(r *Result) {
				r.DPI.Disorder = DisorderResult{State: StepDone, Size: 11}
			}),
		},
		{
			name: "disorder with a reason",
			r: censoredResult(func(r *Result) {
				r.DPI.Disorder = DisorderResult{
					State: StepDone, Pass: true, Size: 11, Reason: "local error EMFILE",
				}
			}),
		},
		{
			name: "fake ttl",
			r: censoredResult(func(r *Result) {
				r.DPI.Fake = ttlFake
			}),
			options: []string{fakeTTLOptions},
		},
		{
			name: "fake ttl blocked",
			r: censoredResult(func(r *Result) {
				r.DPI.Fake = FakeResult{
					State: StepDone, TTL: FakeVariantResult{State: StepDone},
				}
			}),
		},
		{
			name: "fake ttl with a reason",
			r: censoredResult(func(r *Result) {
				r.DPI.Fake = FakeResult{State: StepDone, TTL: FakeVariantResult{
					State: StepDone, Pass: true, Reason: "fake reached server",
				}}
			}),
		},
		{
			name: "fake check without root",
			r: censoredResult(func(r *Result) {
				r.DPI.Fake = FakeResult{State: StepDone, Reason: "needs root"}
			}),
		},
		{
			name: "fake check spoiled by a residual block",
			r: censoredResult(func(r *Result) {
				r.DPI.Fake = FakeResult{State: StepSkipped, TTL: passedFake}
			}),
		},
		{
			name: "fake ttl with a gap of -1",
			r: censoredResult(func(r *Result) {
				learned(-1, 0)(r)
				r.DPI.Fake = ttlFake
			}),
			options: []string{"tls-fake-preflight=2, fake-ttl-offset=1"},
		},
		{
			name: "fake ttl with a gap of +2",
			r: censoredResult(func(r *Result) {
				learned(2, 0)(r)
				r.DPI.Fake = ttlFake
			}),
			options: []string{"tls-fake-preflight=2, fake-ttl-offset=-2"},
		},
		{
			name: "fake ttl with a gap past the offset's least value",
			r: censoredResult(func(r *Result) {
				r.TCP.Hops = 2
				learned(200, 0)(r)
				r.DPI.Fake = ttlFake
			}),
			options: []string{fakeTTLOptions},
		},
		{
			name: "fake ttl with a gap past the offset's largest value",
			r: censoredResult(func(r *Result) {
				r.TCP.Hops = 200
				learned(-130, 0)(r)
				r.DPI.Fake = ttlFake
			}),
			options: []string{fakeTTLOptions},
		},
		{
			name: "gap without a fake case",
			r:    censoredResult(learned(-1, -1)),
		},
		{
			name: "offsets inside both ranges",
			r: censoredResult(withFakes(func(f *FakeResult, s *ServerResult) {
				f.SeqOffset = FakeOffsetResult{State: StepDone, MaxPass: 8192, MinFail: 16384}
				s.SeqOffset = ServerOffsetResult{State: StepDone, DropsFrom: 1}
				f.AckOffset = FakeOffsetResult{State: StepDone, MaxPass: 8192, MinFail: 16384}
				s.AckOffset = ServerOffsetResult{
					State: StepDone, DropsFrom: 1024, LastBreak: 512, Break: "reset",
				}
			})),
			options: []string{
				fakeTTLOptions,
				"tls-fake-preflight=2, tls-fake-seq-offset=-64",
				"tls-fake-preflight=2, tls-fake-ack-offset=-2048",
			},
		},
		{
			name: "offset ok at every offset",
			r: censoredResult(withFakes(func(f *FakeResult, s *ServerResult) {
				f.SeqOffset = FakeOffsetResult{State: StepDone, MaxPass: maxOffset}
				s.SeqOffset = ServerOffsetResult{State: StepDone, DropsFrom: 1024}
				f.AckOffset = FakeOffsetResult{State: StepDone, MaxPass: maxOffset}
				s.AckOffset = ServerOffsetResult{State: StepDone, DropsFrom: maxOffset}
			})),
			options: []string{
				fakeTTLOptions,
				"tls-fake-preflight=2, tls-fake-seq-offset=-1048576",
				"tls-fake-preflight=2, tls-fake-ack-offset=-2147483648",
			},
		},
		{
			name: "offset ranges that do not meet",
			r: censoredResult(withFakes(func(f *FakeResult, s *ServerResult) {
				f.SeqOffset = FakeOffsetResult{State: StepDone, MaxPass: 512, MinFail: 1024}
				s.SeqOffset = ServerOffsetResult{State: StepDone, DropsFrom: maxOffset}
				f.AckOffset = FakeOffsetResult{State: StepDone, MaxPass: 65536, MinFail: 131072}
				s.AckOffset = ServerOffsetResult{State: StepDone, DropsFrom: 131072}
			})),
			options: []string{fakeTTLOptions},
		},
		{
			name: "server breaks at every offset",
			r: censoredResult(withFakes(func(f *FakeResult, s *ServerResult) {
				f.SeqOffset = FakeOffsetResult{State: StepDone, MaxPass: maxOffset}
				s.SeqOffset = ServerOffsetResult{
					State: StepDone, LastBreak: maxOffset, Break: "reset",
				}
			})),
			options: []string{fakeTTLOptions},
		},
		{
			name: "offsets without a usable result",
			r: censoredResult(withFakes(func(f *FakeResult, s *ServerResult) {
				f.SeqOffset = FakeOffsetResult{State: StepUnstable, MaxPass: 8}
				s.SeqOffset = ServerOffsetResult{State: StepDone, DropsFrom: 1}
				f.AckOffset = FakeOffsetResult{State: StepDone, MaxPass: 8, MinFail: 16}
				s.AckOffset = ServerOffsetResult{State: StepUnstable, DropsFrom: 1}
			})),
			options: []string{fakeTTLOptions},
		},
		{
			name: "offsets with a reason",
			r: censoredResult(withFakes(func(f *FakeResult, s *ServerResult) {
				f.SeqOffset = FakeOffsetResult{
					State: StepDone, MaxPass: 8, MinFail: 16, Reason: "seq not learned",
				}
				s.SeqOffset = ServerOffsetResult{State: StepDone, DropsFrom: 1}
				f.AckOffset = FakeOffsetResult{State: StepDone, MaxPass: 8, MinFail: 16}
				s.AckOffset = ServerOffsetResult{
					State: StepDone, DropsFrom: 1, Reason: "seq not verified",
				}
			})),
			options: []string{fakeTTLOptions},
		},
		{
			name: "offset that does not fool the DPI",
			r: censoredResult(withFakes(func(f *FakeResult, s *ServerResult) {
				f.SeqOffset = FakeOffsetResult{State: StepDone, MinFail: 1}
				s.SeqOffset = ServerOffsetResult{State: StepDone, DropsFrom: 1}
			})),
			options: []string{fakeTTLOptions},
		},
		{
			name: "offsets and bad_md5 without the server check",
			r: censoredResult(func(r *Result) {
				r.DPI.Fake = ttlFake
				r.DPI.Fake.SeqOffset = FakeOffsetResult{
					State:   StepDone,
					MaxPass: 8,
					MinFail: 16,
				}
				r.DPI.Fake.BadMD5 = passedFake
			}),
			options: []string{fakeTTLOptions},
		},
		{
			name: "offsets and bad_md5 with a server check without root",
			r: censoredResult(withFakes(func(f *FakeResult, s *ServerResult) {
				f.SeqOffset = FakeOffsetResult{State: StepDone, MaxPass: 8, MinFail: 16}
				f.BadMD5 = passedFake
				*s = ServerResult{Measured: true, State: StepDone, Reason: "needs root"}
			})),
			options: []string{fakeTTLOptions},
		},
		{
			name: "bad_md5 fools the DPI and is dropped",
			r: censoredResult(withFakes(func(f *FakeResult, s *ServerResult) {
				f.BadMD5 = passedFake
				s.BadMD5 = ServerVariantResult{State: StepDone, Drops: true}
			})),
			options: []string{
				fakeTTLOptions,
				"tls-fake-preflight=2, tls-fake-bad-md5sig=true",
			},
		},
		{
			name: "bad_md5 breaks the connection",
			r: censoredResult(withFakes(func(f *FakeResult, s *ServerResult) {
				f.BadMD5 = passedFake
				s.BadMD5 = ServerVariantResult{State: StepDone, Break: "reset"}
			})),
			options: []string{fakeTTLOptions},
		},
		{
			name: "bad_md5 does not fool the DPI",
			r: censoredResult(withFakes(func(f *FakeResult, s *ServerResult) {
				f.BadMD5 = FakeVariantResult{State: StepDone}
				s.BadMD5 = ServerVariantResult{State: StepDone, Drops: true}
			})),
			options: []string{fakeTTLOptions},
		},
		{
			name: "fake cases with a gap",
			r: censoredResult(func(r *Result) {
				learned(-1, 0)(r)
				withFakes(func(f *FakeResult, s *ServerResult) {
					f.SeqOffset = FakeOffsetResult{State: StepDone, MaxPass: 8, MinFail: 16}
					s.SeqOffset = ServerOffsetResult{State: StepDone, DropsFrom: 1}
					f.BadMD5 = passedFake
					s.BadMD5 = ServerVariantResult{State: StepDone, Drops: true}
				})(r)
			}),
			options: []string{
				"tls-fake-preflight=2, fake-ttl-offset=1",
				"tls-fake-preflight=2" +
					", tls-fake-seq-offset=-2, fake-ttl-offset=1",
				"tls-fake-preflight=2" +
					", tls-fake-bad-md5sig=true, fake-ttl-offset=1",
			},
		},
		{
			name: "quic fake",
			r: Result{
				Target: Target{Input: "a.test", Host: "a.test"},
				QUIC: QUICResult{
					Status: QUICCensored,
					DPI:    QUICDPIResult{Fake: passedFake},
				},
			},
			options: []string{quicFakeOptions},
		},
		{
			name: "quic fake with gaps",
			r: censoredResult(func(r *Result) {
				r.DPI.Block.Kind = BlockClear
				learned(-1, 1)(r)
				r.QUIC = QUICResult{Status: QUICCensored, DPI: QUICDPIResult{Fake: passedFake}}
			}),
			options: []string{"quic-fake-preflight=2, fake-ttl-offset=-1"},
		},
		{
			name: "quic fake with a gap out of range",
			r: censoredResult(func(r *Result) {
				r.DPI.Block.Kind = BlockClear
				r.UDP.Hops = 200
				learned(0, -130)(r)
				r.QUIC = QUICResult{Status: QUICCensored, DPI: QUICDPIResult{Fake: passedFake}}
			}),
			options: []string{quicFakeOptions},
		},
		{
			name: "quic fake blocked",
			r: Result{
				Target: Target{Input: "a.test", Host: "a.test"},
				QUIC: QUICResult{
					Status: QUICCensored,
					DPI:    QUICDPIResult{Fake: FakeVariantResult{State: StepDone}},
				},
			},
		},
		{
			name: "quic fake with a reason",
			r: Result{
				Target: Target{Input: "a.test", Host: "a.test"},
				QUIC: QUICResult{
					Status: QUICCensored,
					DPI: QUICDPIResult{Fake: FakeVariantResult{
						State: StepDone, Reason: "hop count unknown",
					}},
				},
			},
		},
		{
			name: "quic fake spoiled by a residual block",
			r: Result{
				Target: Target{Input: "a.test", Host: "a.test"},
				QUIC: QUICResult{
					Status: QUICCensored,
					DPI:    QUICDPIResult{Fake: FakeVariantResult{State: StepSkipped}},
				},
			},
		},
		{
			name: "quic clear",
			r: Result{
				Target: Target{Input: "a.test", Host: "a.test"},
				QUIC:   QUICResult{Status: QUICClear, DPI: QUICDPIResult{Fake: passedFake}},
			},
		},
		{
			name: "IP address",
			r: censoredResult(func(r *Result) {
				r.Target = Target{Input: "203.0.113.10", Host: "203.0.113.10"}
				r.DPI.Fake = ttlFake
			}),
			options: []string{
				"tls-fake-preflight=2",
			},
		},
		{
			name: "IP address without a case",
			r: censoredResult(func(r *Result) {
				r.Target = Target{Input: "203.0.113.10", Host: "203.0.113.10"}
			}),
		},
		{
			name: "internationalized name",
			r: censoredResult(func(r *Result) {
				r.Target = Target{Input: "例え.テスト", Host: "xn--r8jz45g.xn--zckzah"}
				r.DPI.Fake = ttlFake
			}),
			options: []string{"tls-fake-preflight=2"},
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			recs := recommend(tc.r)
			assert.Equal(t, tc.options, bodiesOf(recs))
			assert.Equal(t, recs, recommend(tc.r), "deterministic")
			for _, rec := range recs {
				assert.Equal(t, strings.HasPrefix(rec.body, "quic-"), rec.quic,
					"a rule of QUIC options is tagged QUIC, one of TLS options TLS: %s",
					rec.body)
			}
		})
	}
}

// TestRecommend_ServerFlags checks every kind of recommended rule, with
// the match of a host name and of an IPv4 address, against the server's own
// rules, by loading them as the server does.
func TestRecommend_ServerFlags(t *testing.T) {
	t.Setenv("SPOOFDPI_CONFIG", filepath.Join(t.TempDir(), "nonexistent.toml"))
	everything := func(tcpGap, udpGap int) Result {
		return censoredResult(func(r *Result) {
			// Far enough for a gap down to -127 to keep a learned hop count.
			r.TCP.Hops, r.UDP.Hops = 200, 200
			learned(tcpGap, udpGap)(r)
			r.DPI.Chunks = ChunksResult{State: StepDone, Reassembled: true, PassAt: 8}
			r.DPI.Disorder = DisorderResult{State: StepDone, Pass: true, Size: 11}
			withFakes(func(f *FakeResult, s *ServerResult) {
				f.SeqOffset = FakeOffsetResult{State: StepDone, MaxPass: maxOffset}
				s.SeqOffset = ServerOffsetResult{State: StepDone, DropsFrom: maxOffset}
				f.AckOffset = FakeOffsetResult{State: StepDone, MaxPass: 8, MinFail: 16}
				s.AckOffset = ServerOffsetResult{State: StepDone, DropsFrom: 1}
				f.BadMD5 = passedFake
				s.BadMD5 = ServerVariantResult{State: StepDone, Drops: true}
			})(r)
			r.QUIC = QUICResult{Status: QUICCensored, DPI: QUICDPIResult{Fake: passedFake}}
		})
	}
	var recs []recommendation
	for _, gap := range []int{-1, 2, -127} {
		got := recommend(everything(gap, gap))
		for _, rec := range got[2:] {
			require.Contains(t, rec.body, fmt.Sprintf("fake-ttl-offset=%d", -gap),
				"the fake rules make up for gap %d", gap)
		}
		recs = append(recs, got...)
	}
	disorderCase := recommend(censoredResult(func(r *Result) {
		r.DPI.Disorder = DisorderResult{State: StepDone, Pass: true, Size: 35}
	}))
	recs = append(recs, disorderCase...)
	require.Len(t, recs, 3*7+1)

	for _, target := range []Target{
		{Input: "a.test", Host: "a.test", Port: 443},
		{Input: "a.test.", Host: "a.test.", Port: 443},
		{Input: "203.0.113.10", Host: "203.0.113.10", Port: 8443},
	} {
		for _, rec := range recs {
			rule := ruleValue([]Target{target}, rec.body)
			t.Run(rule, func(t *testing.T) {
				cfg, err := config.LoadArgs(context.Background(),
					[]string{"--clean", "--desync-rule=" + rule})
				require.NoError(t, err, "rule %q", rule)
				kind := cfg.Rules.TLS
				if rec.quic {
					kind = cfg.Rules.QUIC
				}
				assert.Len(t, kind, 1, "the rule is of its tag's kind")
			})
		}
	}
}

func TestRuleValue(t *testing.T) {
	a := Target{Input: "a.test", Host: "a.test", Port: 443}
	a8443 := Target{Input: "a.test", Host: "a.test", Port: 8443}
	b := Target{Input: "B.test", Host: "b.test", Port: 443}
	ip := Target{Input: "203.0.113.10", Host: "203.0.113.10", Port: 443}
	ip8443 := Target{Input: "203.0.113.10", Host: "203.0.113.10", Port: 8443}
	body := "tls-fake-preflight=2"

	assert.Equal(t, `match.domains=["a.test"], tls-fake-preflight=2`,
		ruleValue([]Target{a}, body))
	assert.Equal(t, `match.cidrs=["203.0.113.10/32"], tls-fake-preflight=2`,
		ruleValue([]Target{ip}, body), "an IPv4 address is matched as a /32")
	assert.Equal(t,
		`match.domains=["a.test", "b.test"], match.cidrs=["203.0.113.10/32"], `+
			`tls-fake-preflight=2`,
		ruleValue([]Target{a, ip, a8443, b, ip8443}, body),
		"each host once, in the order it first appears, whatever the port")

	dotted := target(t, "a.test.")
	require.Equal(t, "a.test.", dotted.Host, "probe takes a trailing dot")
	rule := ruleValue([]Target{dotted, a, target(t, "B.test.:8443")}, body)
	assert.Equal(t, `match.domains=["a.test", "b.test"], tls-fake-preflight=2`, rule,
		"one trailing dot is dropped, then each host is given once")
	t.Setenv("SPOOFDPI_CONFIG", filepath.Join(t.TempDir(), "nonexistent.toml"))
	_, err := config.LoadArgs(context.Background(),
		[]string{"--clean", "--desync-rule=" + rule})
	assert.NoError(t, err, "the server takes the rule of a host with a trailing dot")

	rule = ruleValue([]Target{target(t, "foo_bar.test")}, body)
	assert.Equal(t, `match.domains=["foo_bar.test"], tls-fake-preflight=2`, rule)
	_, err = config.LoadArgs(context.Background(),
		[]string{"--clean", "--desync-rule=" + rule})
	assert.NoError(t, err, "the server takes the rule of a host with an underscore")
}

func TestGapOffset(t *testing.T) {
	tcs := []struct {
		name     string
		mismatch func() (int, bool)
		want     []string
	}{
		{
			name:     "no mismatch",
			mismatch: func() (int, bool) { return 0, false },
		},
		{
			name:     "no gap",
			mismatch: func() (int, bool) { return 0, true },
			want:     []string{"fake-ttl-offset=0"},
		},
		{
			name:     "learned below the actual hop count",
			mismatch: func() (int, bool) { return -1, true },
			want:     []string{"fake-ttl-offset=1"},
		},
		{
			name:     "learned above the actual hop count",
			mismatch: func() (int, bool) { return 2, true },
			want:     []string{"fake-ttl-offset=-2"},
		},
		{
			name:     "least offset",
			mismatch: func() (int, bool) { return 128, true },
			want:     []string{"fake-ttl-offset=-128"},
		},
		{
			name:     "largest offset",
			mismatch: func() (int, bool) { return -127, true },
			want:     []string{"fake-ttl-offset=127"},
		},
		{
			name:     "below the least offset",
			mismatch: func() (int, bool) { return 129, true },
		},
		{
			name:     "above the largest offset",
			mismatch: func() (int, bool) { return -128, true },
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, gapOffset(tc.mismatch))
		})
	}
}
