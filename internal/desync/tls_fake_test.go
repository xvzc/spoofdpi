package desync

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
)

func TestCutLike(t *testing.T) {
	// segmentsOf returns segments of the given lengths.
	segmentsOf := func(lens ...int) []Segment {
		var segments []Segment
		for _, n := range lens {
			segments = append(segments, Segment{Packet: make([]byte, n)})
		}
		return segments
	}
	// Real Client Hello of 300 bytes cut at 120 and 135.
	cutAt120And135 := segmentsOf(120, 15, 165)

	tcs := []struct {
		name     string
		fakeLen  int
		segments []Segment
		want     [][2]int // [start, end) of each piece
	}{
		{"longer fake", 658, cutAt120And135, [][2]int{{0, 120}, {120, 135}, {135, 658}}},
		{
			"fake as long as the real", 300, cutAt120And135,
			[][2]int{{0, 120}, {120, 135}, {135, 300}},
		},
		{"shorter fake", 200, cutAt120And135, [][2]int{{0, 120}, {120, 135}, {135, 200}}},
		{"fake ends at a cut", 135, cutAt120And135, [][2]int{{0, 120}, {120, 135}}},
		{"fake ends between cuts", 130, cutAt120And135, [][2]int{{0, 120}, {120, 130}}},
		{"fake before the first cut", 100, cutAt120And135, [][2]int{{0, 100}}},
		{"1-byte fake", 1, cutAt120And135, [][2]int{{0, 1}}},
		{"empty fake", 0, cutAt120And135, nil},
		{"no real cuts", 658, segmentsOf(517), [][2]int{{0, 658}}},
		{"real end is no cut", 658, segmentsOf(120, 15), [][2]int{{0, 120}, {120, 658}}},
		{
			"empty real segments", 658, segmentsOf(0, 120, 0, 15, 0, 165, 0),
			[][2]int{{0, 120}, {120, 135}, {135, 658}},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			fake := make([]byte, tc.fakeLen)
			for i := range fake {
				fake[i] = byte(i)
			}

			var want [][]byte
			for _, r := range tc.want {
				want = append(want, fake[r[0]:r[1]])
			}
			assert.Equal(t, want, cutLike(fake, tc.segments))
		})
	}
}

func TestPreflight_CutLikeTheRealClientHello(t *testing.T) {
	for _, mode := range []config.HTTPSSplitModeType{
		config.HTTPSSplitModeSNI,
		config.HTTPSSplitModeRandom,
	} {
		for _, disorder := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s disorder=%v", mode, disorder), func(t *testing.T) {
				events, raw := stutterRun(t, func(o *config.HTTPSOptions) {
					o.SplitMode = mode
					o.Disorder = disorder
					o.FakePreflight = 1
					o.FakePacket = []byte(config.FakeClientHello)
				})

				// The fake goes first, whole and in order, from the real
				// start, then the real segments.
				var fakeCuts, realCuts []int
				var fake, real []byte
				for _, e := range events {
					if e.fake {
						require.Empty(t, real, "every fake precedes the real data")
						require.Equal(t, uint32(1000+len(fake)), e.seq.Seq)
						if len(fake) > 0 {
							fakeCuts = append(fakeCuts, len(fake))
						}
						fake = append(fake, e.payload...)
						continue
					}
					if len(e.payload) == 0 {
						continue
					}
					if len(real) > 0 {
						realCuts = append(realCuts, len(real))
					}
					real = append(real, e.payload...)
				}
				require.Equal(t, raw, real)
				require.Equal(t, []byte(config.FakeClientHello), fake)
				require.Less(t, len(raw), len(fake))
				require.NotEmpty(t, realCuts)
				assert.Equal(t, realCuts, fakeCuts)
			})
		}
	}
}

// The fake of TestPreflight_CutLikeTheRealClientHello is longer than the
// real Client Hello; a shorter one keeps only the cuts inside it.
func TestPreflight_ShortFakeKeepsInnerCuts(t *testing.T) {
	events, _ := stutterRun(t, func(o *config.HTTPSOptions) {
		o.FakePreflight = 1
		o.FakePacket = bytes.Repeat([]byte{0xAB}, 250)
	})

	var lens []int
	for _, e := range events {
		if e.fake {
			lens = append(lens, len(e.payload))
		}
	}
	assert.Equal(t, []int{100, 100, 50}, lens, "chunk:100 cuts at 100 and 200")
}

func TestPreflight_EmptyFakeSendsNothing(t *testing.T) {
	events, raw := stutterRun(t, func(o *config.HTTPSOptions) {
		o.FakePreflight = 2
		o.FakePacket = []byte{}
	})

	var real []byte
	for _, e := range events {
		require.False(t, e.fake)
		real = append(real, e.payload...)
	}
	assert.Equal(t, raw, real)
}
