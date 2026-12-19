package config

import (
	"net"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMustParseBytes(t *testing.T) {
	tcs := []struct {
		name      string
		input     string
		expected  []byte
		wantPanic bool
	}{
		{"single byte", "0x16", []byte{0x16}, false},
		{"multiple bytes", "0x16, 0x03, 0x01", []byte{0x16, 0x03, 0x01}, false},
		{"with spaces", " 0x16 , 0x03 ", []byte{0x16, 0x03}, false},
		{"empty string", "", []byte{}, false},
		{"empty segments", "0x16,,0x03", []byte{0x16, 0x03}, true},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			if tc.wantPanic {
				assert.Panics(t, func() {
					assert.Equal(t, tc.expected, MustParseBytes(tc.input))
				})
				return
			}
			assert.NotPanics(t, func() {
				assert.Equal(t, tc.expected, MustParseBytes(tc.input))
			})
		})
	}
}

func TestMustParseHexCSV(t *testing.T) {
	tcs := []struct {
		name     string
		input    []byte
		expected string
	}{
		{"empty", []byte{}, ""},
		{"single", []byte{0x01}, "0x01"},
		{"multiple", []byte{0x01, 0xFF}, "0x01, 0xff"},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, MustParseHexCSV(tc.input))
		})
	}
}

func TestMustParseTCPAddr(t *testing.T) {
	tcs := []struct {
		name      string
		input     string
		wantPanic bool
		assert    func(t *testing.T, ip string, port int)
	}{
		{
			name:      "valid addr",
			input:     "127.0.0.1:8080",
			wantPanic: false,
			assert: func(t *testing.T, ip string, port int) {
				assert.Equal(t, "127.0.0.1", ip)
				assert.Equal(t, 8080, port)
			},
		},
		{
			name:      "valid ipv6 addr",
			input:     "[::1]:8080",
			wantPanic: false,
			assert: func(t *testing.T, ip string, port int) {
				assert.Equal(t, "::1", ip)
				assert.Equal(t, 8080, port)
			},
		},
		{
			name:      "panic on invalid port",
			input:     "127.0.0.1:invalid",
			wantPanic: true,
		},
		{
			name:      "panic on missing port",
			input:     "127.0.0.1",
			wantPanic: true,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			if tc.wantPanic {
				assert.Panics(t, func() {
					MustParseTCPAddr(tc.input)
				})
			} else {
				addr := MustParseTCPAddr(tc.input)
				tc.assert(t, addr.IP.String(), addr.Port)
			}
		})
	}
}

func TestMustParseLogLevel(t *testing.T) {
	tcs := []struct {
		name      string
		input     string
		expected  zerolog.Level
		wantPanic bool
	}{
		{"info", "info", zerolog.InfoLevel, false},
		{"debug", "debug", zerolog.DebugLevel, false},
		{"invalid", "invalid", zerolog.NoLevel, true},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			if tc.wantPanic {
				assert.Panics(t, func() {
					MustParseLogLevel(tc.input)
				})
			} else {
				assert.Equal(t, tc.expected, MustParseLogLevel(tc.input))
			}
		})
	}
}

func TestMustParseServerModeType(t *testing.T) {
	tcs := []struct {
		name      string
		input     string
		expected  AppModeType
		wantPanic bool
	}{
		{"http", "http", AppModeHTTP, false},
		{"socks5", "socks5", AppModeSOCKS5, false},
		{"tun", "tun", AppModeTUN, false},
		{"intercept", "intercept", AppModeIntercept, false},
		{"invalid", "invalid", 0, true},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			if tc.wantPanic {
				assert.Panics(t, func() {
					MustParseServerModeType(tc.input)
				})
			} else {
				assert.Equal(t, tc.expected, MustParseServerModeType(tc.input))
				assert.Equal(t, tc.input, tc.expected.String())
			}
		})
	}
}

func TestMustParseDNSModeType(t *testing.T) {
	tcs := []struct {
		name      string
		input     string
		expected  DNSModeType
		wantPanic bool
	}{
		{"udp", "udp", DNSModeUDP, false},
		{"system", "system", DNSModeSystem, false},
		{"https", "https", DNSModeHTTPS, false},
		{"invalid", "invalid", 0, true},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			if tc.wantPanic {
				assert.Panics(t, func() {
					MustParseDNSModeType(tc.input)
				})
			} else {
				assert.Equal(t, tc.expected, MustParseDNSModeType(tc.input))
			}
		})
	}
}

func TestParseTLSSplit(t *testing.T) {
	plan := func(a SegmentAnchor, lo, hi int) SegmentPlan {
		return SegmentPlan{Anchor: a, Min: lo, Max: hi}
	}
	custom := func(plans ...SegmentPlan) TLSSplit {
		return TLSSplit{Mode: TLSSplitCustom, Positions: plans}
	}

	tcs := []struct {
		name  string
		input string
		want  TLSSplit
	}{
		{"sni", "mode=sni", TLSSplit{Mode: TLSSplitSNI}},
		{"random", "mode=random", TLSSplit{Mode: TLSSplitRandom}},
		{"none", "mode=none", TLSSplit{Mode: TLSSplitNone}},
		{
			"bare chunk is the default size", "mode=chunk",
			TLSSplit{Mode: TLSSplitChunk, ChunkSizes: []int{DefaultChunkSize}},
		},
		{
			"chunk size", "mode=chunk:size=8",
			TLSSplit{Mode: TLSSplitChunk, ChunkSizes: []int{8}},
		},
		{
			"chunk size range", "mode=chunk:size=35..40",
			TLSSplit{Mode: TLSSplitChunk, ChunkSizes: []int{35, 36, 37, 38, 39, 40}},
		},
		{
			"chunk size bounds", "mode=chunk:size=1..1",
			TLSSplit{Mode: TLSSplitChunk, ChunkSizes: []int{1}},
		},
		{
			"chunk largest size", "mode=chunk:size=255",
			TLSSplit{Mode: TLSSplitChunk, ChunkSizes: []int{255}},
		},
		{"number", "mode=custom:pos=1", custom(plan(SegmentAnchorStart, 1, 1))},
		{"zero", "mode=custom:pos=0", custom(plan(SegmentAnchorStart, 0, 0))},
		{"number range", "mode=custom:pos=1..3", custom(plan(SegmentAnchorStart, 1, 3))},
		{"anchor", "mode=custom:pos=sni", custom(plan(SegmentAnchorSNI, 0, 0))},
		{"anchor plus", "mode=custom:pos=sni+1", custom(plan(SegmentAnchorSNI, 1, 1))},
		{
			"anchor plus range", "mode=custom:pos=sni+1..3",
			custom(plan(SegmentAnchorSNI, 1, 3)),
		},
		{
			"anchor minus range: the sign applies to the whole range",
			"mode=custom:pos=sni-1..3",
			custom(plan(SegmentAnchorSNI, -3, -1)),
		},
		{"midsni", "mode=custom:pos=midsni", custom(plan(SegmentAnchorMidSNI, 0, 0))},
		{
			"endsni minus",
			"mode=custom:pos=endsni-1",
			custom(plan(SegmentAnchorEndSNI, -1, -1)),
		},
		{"end minus", "mode=custom:pos=end-10", custom(plan(SegmentAnchorEnd, -10, -10))},
		{
			"list in the order written",
			"mode=custom:pos=1..3,5..6,7,sni-1..3,sni+1,midsni,endsni-1,endsni+1",
			custom(
				plan(SegmentAnchorStart, 1, 3),
				plan(SegmentAnchorStart, 5, 6),
				plan(SegmentAnchorStart, 7, 7),
				plan(SegmentAnchorSNI, -3, -1),
				plan(SegmentAnchorSNI, 1, 1),
				plan(SegmentAnchorMidSNI, 0, 0),
				plan(SegmentAnchorEndSNI, -1, -1),
				plan(SegmentAnchorEndSNI, 1, 1),
			),
		},
		{
			"unordered list is kept", "mode=custom:pos=end-1,1",
			custom(plan(SegmentAnchorEnd, -1, -1), plan(SegmentAnchorStart, 1, 1)),
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseTLSSplit(tc.input)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}

	errs := []struct {
		name  string
		input string
	}{
		{"empty", ""},
		{"no mode", "chunk"},
		{"mode not first", "size=8:mode=chunk"},
		{"unknown mode", "mode=first-byte"},
		{"empty mode", "mode="},
		{"unknown key", "mode=chunk:count=3"},
		{"option without value", "mode=chunk:size"},
		{"trailing colon", "mode=sni:"},
		{"repeated key", "mode=chunk:size=8:size=9"},
		{"size on sni", "mode=sni:size=8"},
		{"size on custom", "mode=custom:pos=1:size=8"},
		{"pos on chunk", "mode=chunk:pos=1"},
		{"pos on none", "mode=none:pos=1"},
		{"custom without pos", "mode=custom"},
		{"empty pos", "mode=custom:pos="},
		{"empty item", "mode=custom:pos=1,,2"},
		{"trailing comma", "mode=custom:pos=1,"},
		{"chunk size 0", "mode=chunk:size=0"},
		{"chunk size 256", "mode=chunk:size=256"},
		{"chunk size reversed", "mode=chunk:size=40..35"},
		{"chunk size not a number", "mode=chunk:size=a"},
		{"chunk size signed", "mode=chunk:size=+8"},
		{"chunk size open range", "mode=chunk:size=8.."},
		{"bare negative", "mode=custom:pos=-10"},
		{"bare plus", "mode=custom:pos=+10"},
		{"sign inside a range", "mode=custom:pos=sni-3..-1"},
		{"plus inside a range", "mode=custom:pos=sni+1..+3"},
		{"reversed range", "mode=custom:pos=3..1"},
		{"reversed anchor range", "mode=custom:pos=sni-3..1"},
		{"unknown anchor", "mode=custom:pos=start+1"},
		{"upper-case anchor", "mode=custom:pos=SNI"},
		{"anchor without offset", "mode=custom:pos=sni+"},
		{"anchor with a number", "mode=custom:pos=sni1"},
		{"double sign", "mode=custom:pos=sni+-1"},
		{"three dots", "mode=custom:pos=1...3"},
		{"too large", "mode=custom:pos=65536"},
		{"overflow", "mode=custom:pos=end-99999999999999999999"},
		{"space", "mode=custom:pos=1, 2"},
	}
	for _, tc := range errs {
		t.Run("rejects "+tc.name, func(t *testing.T) {
			_, err := ParseTLSSplit(tc.input)
			assert.Error(t, err)
		})
	}
}

func TestHelperFunctions(t *testing.T) {
	t.Run("parseIntFn", func(t *testing.T) {
		fn := parseIntFn[int](func(i int64) error {
			if i < 0 {
				return net.InvalidAddrError("invalid")
			}
			return nil
		})

		v, err := fn(int64(10))
		assert.NoError(t, err)
		assert.Equal(t, 10, v)

		_, err = fn("invalid")
		assert.Error(t, err)

		_, err = fn(int64(-1))
		assert.Error(t, err)
	})

	t.Run("parseStringFn", func(t *testing.T) {
		fn := parseStringFn(func(s string) error {
			if s == "invalid" {
				return net.InvalidAddrError("invalid")
			}
			return nil
		})

		v, err := fn("valid")
		assert.NoError(t, err)
		assert.Equal(t, "valid", v)

		_, err = fn(123)
		assert.Error(t, err)

		_, err = fn("invalid")
		assert.Error(t, err)
	})

	t.Run("parseBoolFn", func(t *testing.T) {
		fn := parseBoolFn()

		v, err := fn(true)
		assert.NoError(t, err)
		assert.True(t, v)

		_, err = fn("invalid")
		assert.Error(t, err)
	})

	t.Run("parseByteFn", func(t *testing.T) {
		fn := parseByteFn(nil)

		v, err := fn(int64(0x10))
		assert.NoError(t, err)
		assert.Equal(t, byte(0x10), v)

		_, err = fn("invalid")
		assert.Error(t, err)

		_, err = fn(int64(256))
		assert.Error(t, err)

		fnWithVal := parseByteFn(func(b byte) error {
			if b == 0x00 {
				return net.InvalidAddrError("invalid")
			}
			return nil
		})
		_, err = fnWithVal(int64(0x00))
		assert.Error(t, err)
	})
}
