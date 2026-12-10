package config

import (
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/samber/lo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ┌─────────────────┐
// │ GENERAL OPTIONS │
// └─────────────────┘
func TestAppOptions_UnmarshalTOML(t *testing.T) {
	tcs := []struct {
		name    string
		input   any
		wantErr bool
		assert  func(t *testing.T, o AppOptions)
	}{
		{
			name: "valid general options",
			input: map[string]any{
				"log-level":              "debug",
				"no-tui":                 true,
				"auto-configure-network": true,
				"mode":                   "socks5",
			},
			wantErr: false,
			assert: func(t *testing.T, o AppOptions) {
				assert.Equal(t, zerolog.DebugLevel, o.LogLevel)
				assert.True(t, o.NoTUI)
				assert.True(t, o.AutoConfigureNetwork)
				assert.Equal(t, AppModeSOCKS5, o.Mode)
			},
		},
		{
			name:    "invalid type",
			input:   "invalid",
			wantErr: true,
		},
		{
			name:  "freebsd-fib",
			input: map[string]any{"freebsd-fib": int64(4)},
			assert: func(t *testing.T, o AppOptions) {
				assert.Equal(t, 4, o.FreebsdFIB)
			},
		},
		{
			name:    "freebsd-fib 0 is not a FIB of its own",
			input:   map[string]any{"freebsd-fib": int64(0)},
			wantErr: true,
		},
		{
			name:    "freebsd-fib out of range",
			input:   map[string]any{"freebsd-fib": int64(16)},
			wantErr: true,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var o AppOptions
			err := o.UnmarshalTOML(tc.input)
			if tc.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
				if tc.assert != nil {
					tc.assert(t, o)
				}
			}
		})
	}
}

// ┌────────────────┐
// │ SERVER OPTIONS │
// └────────────────┘
func TestConnPatch_UnmarshalTOML(t *testing.T) {
	tcs := []struct {
		name    string
		input   any
		wantErr bool
		assert  func(t *testing.T, o ConnOptions)
	}{
		{
			name: "valid server options",
			input: map[string]any{
				"tcp-timeout":      int64(1000),
				"udp-idle-timeout": int64(1000),
				"ip-families":      []any{"ipv6"},
			},
			wantErr: false,
			assert: func(t *testing.T, o ConnOptions) {
				assert.Equal(t, 1000*time.Millisecond, o.TCPTimeout)
				assert.Equal(t, 1000*time.Millisecond, o.UDPIdleTimeout)
				assert.Equal(t, IPFamilyIPv6, o.IPFamilies)
			},
		},
		{
			name:    "empty ip-families",
			input:   map[string]any{"ip-families": []any{}},
			wantErr: true,
		},
		{
			name:    "ip-families not a list",
			input:   map[string]any{"ip-families": "ipv4"},
			wantErr: true,
		},
		{
			name:    "zero tcp-timeout",
			input:   map[string]any{"tcp-timeout": int64(0)},
			wantErr: true,
		},
		{
			name:    "zero udp-idle-timeout",
			input:   map[string]any{"udp-idle-timeout": int64(0)},
			wantErr: true,
		},
		{
			name:    "invalid type",
			input:   "invalid",
			wantErr: true,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var p ConnPatch
			err := p.UnmarshalTOML(tc.input)
			if tc.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
				var o ConnOptions
				p.ApplyTo(&o)
				if tc.assert != nil {
					tc.assert(t, o)
				}
			}
		})
	}
}

func TestDesyncPatch_unmarshalFakeTTL(t *testing.T) {
	t.Run("reads the fake-ttl keys", func(t *testing.T) {
		var p DesyncPatch
		err := p.unmarshalFakeTTL(map[string]any{
			"fake-ttl-default": int64(64),
			"fake-ttl-min":     int64(3),
			"fake-ttl-max":     int64(20),
			"fake-ttl-offset":  int64(-2),
		})
		assert.NoError(t, err)
		var o DesyncOptions
		p.ApplyTo(&o)
		assert.Equal(
			t,
			DesyncOptions{
				FakeTTLDefault: 64,
				FakeTTLMin:     3,
				FakeTTLMax:     20,
				FakeTTLOffset:  -2,
			},
			o,
		)
	})

	t.Run("ignores the keys of other kinds", func(t *testing.T) {
		o := DesyncOptions{
			FakeTTLDefault: 8,
			FakeTTLMin:     1,
			FakeTTLMax:     255,
			FakeTTLOffset:  -1,
		}
		var p DesyncPatch
		require.NoError(t, p.unmarshalFakeTTL(map[string]any{"tls-skip": "not read"}))
		p.ApplyTo(&o)
		assert.Equal(
			t,
			DesyncOptions{
				FakeTTLDefault: 8,
				FakeTTLMin:     1,
				FakeTTLMax:     255,
				FakeTTLOffset:  -1,
			},
			o,
		)
	})

	t.Run("keeps the values of absent keys", func(t *testing.T) {
		o := DesyncOptions{
			FakeTTLDefault: 8,
			FakeTTLMin:     1,
			FakeTTLMax:     255,
			FakeTTLOffset:  -1,
		}
		var p DesyncPatch
		require.NoError(t, p.unmarshalFakeTTL(map[string]any{"fake-ttl-max": int64(20)}))
		p.ApplyTo(&o)
		assert.Equal(
			t,
			DesyncOptions{
				FakeTTLDefault: 8,
				FakeTTLMin:     1,
				FakeTTLMax:     20,
				FakeTTLOffset:  -1,
			},
			o,
		)
	})

	t.Run("ranges", func(t *testing.T) {
		for _, tc := range []struct {
			key     string
			value   int64
			wantErr bool
		}{
			{"fake-ttl-default", 0, true},
			{"fake-ttl-default", 1, false},
			{"fake-ttl-default", 255, false},
			{"fake-ttl-default", 256, true},
			{"fake-ttl-min", 0, true},
			{"fake-ttl-min", 1, false},
			{"fake-ttl-max", 255, false},
			{"fake-ttl-max", 256, true},
			{"fake-ttl-offset", -128, false},
			{"fake-ttl-offset", 127, false},
			{"fake-ttl-offset", -129, true},
			{"fake-ttl-offset", 128, true},
		} {
			var p DesyncPatch
			err := p.unmarshalFakeTTL(map[string]any{tc.key: tc.value})
			if tc.wantErr {
				assert.ErrorContains(t, err, fmt.Sprintf("field %q", tc.key),
					"%s = %d", tc.key, tc.value)
			} else {
				assert.NoError(t, err, "%s = %d", tc.key, tc.value)
			}
		}
	})
}

func TestConnPatch_UnmarshalTOML_timeoutRange(t *testing.T) {
	tcs := []struct {
		value   int64
		want    time.Duration
		wantErr string
	}{
		{value: 0, wantErr: "value 0 out of range[1-3600000]"},
		{value: 1, want: time.Millisecond},
		{value: 120000, want: 2 * time.Minute},
		{value: 3600000, want: time.Hour},
		{value: 3600001, wantErr: "value 3600001 out of range[1-3600000]"},
	}
	keys := map[string]func(ConnOptions) time.Duration{
		"tcp-timeout":      func(o ConnOptions) time.Duration { return o.TCPTimeout },
		"udp-idle-timeout": func(o ConnOptions) time.Duration { return o.UDPIdleTimeout },
	}
	for key, get := range keys {
		for _, tc := range tcs {
			t.Run(fmt.Sprintf("%s=%d", key, tc.value), func(t *testing.T) {
				var p ConnPatch
				err := p.UnmarshalTOML(map[string]any{key: tc.value})
				if tc.wantErr != "" {
					assert.ErrorContains(t, err, tc.wantErr)
					return
				}
				require.NoError(t, err)
				var o ConnOptions
				p.ApplyTo(&o)
				assert.Equal(t, tc.want, get(o))
			})
		}
	}
}

// ┌─────────────┐
// │ DNS OPTIONS │
// └─────────────┘
func TestDNSPatch_UnmarshalTOML(t *testing.T) {
	tcs := []struct {
		name    string
		input   any
		wantErr bool
		assert  func(t *testing.T, o DNSOptions)
	}{
		{
			name: "valid dns options",
			input: map[string]any{
				"mode":      "https",
				"addr":      "8.8.8.8:53",
				"https-url": "https://dns.google/dns-query",
				"timeout":   int64(1000),
			},
			wantErr: false,
			assert: func(t *testing.T, o DNSOptions) {
				assert.Equal(t, DNSModeHTTPS, o.Mode)
				assert.Equal(t, "8.8.8.8:53", o.Addr.String())
				assert.Equal(t, "https://dns.google/dns-query", o.HTTPSURL)
				assert.Equal(t, 1000*time.Millisecond, o.Timeout)
			},
		},
		{
			name:    "timeout out of range",
			input:   map[string]any{"timeout": int64(70000)},
			wantErr: true,
		},
		{
			name:    "invalid type",
			input:   "invalid",
			wantErr: true,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var p DNSPatch
			err := p.UnmarshalTOML(tc.input)
			if tc.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
				var o DNSOptions
				p.ApplyTo(&o)
				if tc.assert != nil {
					tc.assert(t, o)
				}
			}
		})
	}
}

// ┌──────────┐
// │ TLS KEYS │
// └──────────┘
func TestDesyncPatch_unmarshalTLS(t *testing.T) {
	tcs := []struct {
		name    string
		input   map[string]any
		wantErr bool
		assert  func(t *testing.T, o DesyncOptions)
	}{
		{
			name: "valid https options",
			input: map[string]any{
				"tls-split-disorder":      true,
				"tls-fake-preflight":      int64(5),
				"tls-fake-preflight-data": []any{int64(0x01), int64(0x02)},
				"tls-split":               "mode=chunk:size=20",
				"tls-skip":                true,
			},
			wantErr: false,
			assert: func(t *testing.T, o DesyncOptions) {
				assert.True(t, o.TLSSplitDisorder)
				assert.Equal(t, uint8(5), o.TLSFakePreflight)
				assert.Equal(t, []byte{0x01, 0x02}, o.TLSFakePreflightData)
				assert.Equal(
					t,
					TLSSplit{Mode: TLSSplitChunk, ChunkSizes: []int{20}},
					o.TLSSplit,
				)
				assert.True(t, o.TLSSkip)
			},
		},
		{
			name:  "keys of other kinds are ignored",
			input: map[string]any{"skip": true, "quic-skip": true, "udp-skip": true},
			assert: func(t *testing.T, o DesyncOptions) {
				assert.False(t, o.TLSSkip)
			},
		},
		{
			name:  "custom split",
			input: map[string]any{"tls-split": "mode=custom:pos=2,sni"},
			assert: func(t *testing.T, o DesyncOptions) {
				assert.Equal(t, TLSSplit{Mode: TLSSplitCustom, Positions: []SegmentPlan{
					{Anchor: SegmentAnchorStart, Min: 2, Max: 2},
					{Anchor: SegmentAnchorSNI},
				}}, o.TLSSplit)
			},
		},
		{
			name:    "invalid split",
			input:   map[string]any{"tls-split": "mode=custom"},
			wantErr: true,
		},
		{
			name:    "split not a string",
			input:   map[string]any{"tls-split": int64(1)},
			wantErr: true,
		},
		{
			name:    "split-disorder not a bool",
			input:   map[string]any{"tls-split-disorder": "yes"},
			wantErr: true,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var p DesyncPatch
			err := p.unmarshalTLS(tc.input)
			if tc.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
				var o DesyncOptions
				p.ApplyTo(&o)
				if tc.assert != nil {
					tc.assert(t, o)
				}
			}
		})
	}

	t.Run("empty fake-preflight-data is set", func(t *testing.T) {
		var p DesyncPatch
		require.NoError(t, p.unmarshalTLS(map[string]any{
			"tls-fake-preflight-data": []any{},
		}))
		require.NotNil(t, p.TLSFakePreflightData)
		o := DesyncOptions{TLSFakePreflightData: []byte{0x16}}
		p.ApplyTo(&o)
		assert.NotNil(t, o.TLSFakePreflightData)
		assert.Empty(t, o.TLSFakePreflightData)
	})
}

// ┌─────────────┐
// │ MATCH ATTRS │
// └─────────────┘
func TestMatchAttrs_UnmarshalTOML(t *testing.T) {
	tcs := []struct {
		name    string
		input   any
		wantErr bool
		assert  func(t *testing.T, m MatchAttrs)
	}{
		{
			name: "valid domain",
			input: map[string]any{
				"domains": []any{"example.com"},
			},
			wantErr: false,
			assert: func(t *testing.T, m MatchAttrs) {
				assert.Len(t, m.Domains, 1)
				assert.Equal(t, "example.com", m.Domains[0])
				assert.Empty(t, m.CIDRs)
			},
		},
		{
			name: "valid cidrs",
			input: map[string]any{
				"cidrs": []any{"192.168.1.0/24", "10.0.0.0/8"},
			},
			wantErr: false,
			assert: func(t *testing.T, m MatchAttrs) {
				assert.Len(t, m.CIDRs, 2)
				assert.Equal(t, "192.168.1.0/24", m.CIDRs[0])
				assert.Equal(t, "10.0.0.0/8", m.CIDRs[1])
			},
		},
		{
			name: "invalid cidr",
			input: map[string]any{
				"cidrs": []any{"not-a-cidr"},
			},
			wantErr: true,
		},
		{
			name:    "invalid type",
			input:   "invalid",
			wantErr: true,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var m MatchAttrs
			err := m.UnmarshalTOML(tc.input)
			if tc.wantErr {
				assert.Error(t, err)
				return
			}

			assert.NoError(t, err)
			if tc.assert != nil {
				tc.assert(t, m)
			}
		})
	}
}

func TestTLSSplit_String(t *testing.T) {
	tcs := []struct {
		name  string
		split TLSSplit
		want  string
	}{
		{"zero value", TLSSplit{}, "mode=sni"},
		{"random", TLSSplit{Mode: TLSSplitRandom}, "mode=random"},
		{"none", TLSSplit{Mode: TLSSplitNone}, "mode=none"},
		{
			"one chunk size",
			TLSSplit{Mode: TLSSplitChunk, ChunkSizes: []int{35}},
			"mode=chunk:size=35",
		},
		{
			"chunk size range",
			TLSSplit{Mode: TLSSplitChunk, ChunkSizes: []int{35, 36, 37}},
			"mode=chunk:size=35..37",
		},
		{
			"custom",
			TLSSplit{Mode: TLSSplitCustom, Positions: []SegmentPlan{
				{Anchor: SegmentAnchorStart, Min: 1, Max: 3},
				{Anchor: SegmentAnchorStart, Min: 7, Max: 7},
				{Anchor: SegmentAnchorSNI, Min: -3, Max: -1},
				{Anchor: SegmentAnchorSNI, Min: 1, Max: 1},
				{Anchor: SegmentAnchorMidSNI},
				{Anchor: SegmentAnchorEndSNI, Min: -1, Max: -1},
				{Anchor: SegmentAnchorEndSNI, Min: 0, Max: 2},
				{Anchor: SegmentAnchorEnd, Min: -10, Max: -10},
			}},
			"mode=custom:pos=1..3,7,sni-1..3,sni+1,midsni,endsni-1,endsni+0..2,end-10",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, tc.split.String())
		})
	}

	// Every value ParseTLSSplit accepts comes back from String in a form
	// that parses to the same split.
	for _, in := range []string{
		"mode=sni",
		"mode=random",
		"mode=none",
		"mode=chunk",
		"mode=chunk:size=8",
		"mode=chunk:size=35..40",
		"mode=custom:pos=1..3,5..6,7,sni-1..3,sni+1,midsni,endsni-1,endsni+1",
		"mode=custom:pos=0,sni+0,sni-0..2,sni+0..2,end-10,end+1,end",
	} {
		t.Run("round-trips "+in, func(t *testing.T) {
			split, err := ParseTLSSplit(in)
			require.NoError(t, err)
			back, err := ParseTLSSplit(split.String())
			require.NoError(t, err)
			assert.Equal(t, split, back)
		})
	}
}

// ┌──────────────────┐
// │ MARSHAL JSON     │
// └──────────────────┘

func TestEnums_MarshalText_StringForms(t *testing.T) {
	tcs := []struct {
		name string
		in   any
		want string
	}{
		{"DNSMode udp", DNSModeUDP, `"udp"`},
		{"DNSMode https", DNSModeHTTPS, `"https"`},
		{"AppMode socks5", AppModeSOCKS5, `"socks5"`},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			b, err := json.Marshal(tc.in)
			assert.NoError(t, err)
			assert.Equal(t, tc.want, string(b))
		})
	}
}

func TestConnOptions_MarshalJSON_durationsAsString(t *testing.T) {
	o := ConnOptions{
		TCPTimeout:     10000 * time.Millisecond,
		UDPIdleTimeout: 120000 * time.Millisecond,
		IPFamilies:     IPFamilyIPv4 | IPFamilyIPv6,
	}
	b, err := json.Marshal(o)
	assert.NoError(t, err)
	const want = `{"tcp-timeout":"10s","udp-idle-timeout":"2m0s",` +
		`"ip-families":["ipv4","ipv6"]}`
	assert.JSONEq(t, want, string(b))
}

func TestDesyncOptions_MarshalJSON(t *testing.T) {
	o := DesyncOptions{
		SafeSNI:           "www.google.com",
		FakeTTLDefault:    8,
		FakeTTLOffset:     -1,
		FakeTTLMin:        1,
		FakeTTLMax:        255,
		TLSSkip:           true,
		TLSSynAckTimeout:  100 * time.Millisecond,
		QUICMode:          QUICModeDrop,
		QUICFakePreflight: 2,
		UDPSkip:           true,
	}
	b, err := json.Marshal(o)
	require.NoError(t, err)

	var got map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(b, &got))
	assert.JSONEq(t, `8`, string(got["fake-ttl-default"]))
	assert.JSONEq(t, `-1`, string(got["fake-ttl-offset"]))
	assert.JSONEq(t, `1`, string(got["fake-ttl-min"]))
	assert.JSONEq(t, `255`, string(got["fake-ttl-max"]))
	assert.JSONEq(t, `true`, string(got["tls-skip"]))
	assert.JSONEq(t, `"100ms"`, string(got["tls-syn-ack-timeout"]))
	assert.JSONEq(t, `true`, string(got["udp-skip"]))
	assert.JSONEq(t, `"drop"`, string(got["quic-mode"]))
	assert.JSONEq(t, `2`, string(got["quic-fake-preflight"]))
	assert.JSONEq(t, `"www.google.com"`, string(got["safe-sni"]))
}

func TestDNSOptions_MarshalJSON_addrAsString(t *testing.T) {
	o := DNSOptions{
		Mode:     DNSModeHTTPS,
		Addr:     net.TCPAddr{IP: net.ParseIP("8.8.8.8"), Port: 53},
		HTTPSURL: "https://dns.google/dns-query",
		Timeout:  5000 * time.Millisecond,
	}
	b, err := json.Marshal(o)
	assert.NoError(t, err)
	const want = `{"mode":"https","addr":"8.8.8.8:53",` +
		`"https-url":"https://dns.google/dns-query",` +
		`"timeout":"5s"}`
	assert.JSONEq(t, want, string(b))
}

func TestDesyncOptions_MarshalJSON_tlsFakePreflightDataAsLength(t *testing.T) {
	o := DesyncOptions{
		TLSSplit:             TLSSplit{Mode: TLSSplitChunk, ChunkSizes: []int{8}},
		TLSSplitDisorder:     true,
		TLSFakePreflight:     2,
		TLSFakePreflightData: []byte{0x01, 0x02, 0x03},
		TLSSkip:              false,
	}
	b, err := json.Marshal(o)
	assert.NoError(t, err)
	got := string(b)
	assert.Contains(t, got, `"tls-fake-preflight-data":3`)
	assert.Contains(t, got, `"tls-split":"mode=chunk:size=8"`)
	assert.Contains(t, got, `"tls-split-disorder":true`)
}

func TestDesyncPatch_unmarshalUDP(t *testing.T) {
	tcs := []struct {
		name    string
		input   map[string]any
		wantErr bool
		assert  func(t *testing.T, o DesyncOptions)
	}{
		{
			name: "valid udp options",
			input: map[string]any{
				"udp-skip":                true,
				"udp-fake-preflight":      int64(3),
				"udp-fake-preflight-data": []any{int64(0xAA), int64(0xBB)},
			},
			wantErr: false,
			assert: func(t *testing.T, o DesyncOptions) {
				assert.True(t, o.UDPSkip)
				assert.Equal(t, uint8(3), o.UDPFakePreflight)
				assert.Equal(t, []byte{0xAA, 0xBB}, o.UDPFakePreflightData)
			},
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var p DesyncPatch
			err := p.unmarshalUDP(tc.input)
			if tc.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
				var o DesyncOptions
				p.ApplyTo(&o)
				if tc.assert != nil {
					tc.assert(t, o)
				}
			}
		})
	}
}

func TestDesyncPatch_unmarshalQUIC(t *testing.T) {
	// withQUIC returns the default options with the quic-* options given.
	withQUIC := func(skip bool, mode QUICMode, fakePreflight uint8) DesyncOptions {
		o := DefaultConfig().Desync
		o.QUICSkip, o.QUICMode, o.QUICFakePreflight = skip, mode, fakePreflight
		return o
	}

	tcs := []struct {
		name    string
		input   map[string]any
		wantErr bool
		want    DesyncOptions
	}{
		{
			name: "all keys",
			input: map[string]any{
				"quic-skip":           true,
				"quic-mode":           "drop",
				"quic-fake-preflight": int64(255),
			},
			want: withQUIC(true, QUICModeDrop, 255),
		},
		{
			name:  "absent keys keep the defaults",
			input: map[string]any{},
			want:  DefaultConfig().Desync,
		},
		{
			name:  "mode fake",
			input: map[string]any{"quic-mode": "fake"},
			want:  withQUIC(false, QUICModeFake, 0),
		},
		{name: "invalid mode", input: map[string]any{"quic-mode": "block"}, wantErr: true},
		{
			name:    "mode is not a string",
			input:   map[string]any{"quic-mode": int64(1)},
			wantErr: true,
		},
		{
			name:    "fake-preflight above 255",
			input:   map[string]any{"quic-fake-preflight": int64(256)},
			wantErr: true,
		},
		{
			name:    "negative fake-preflight",
			input:   map[string]any{"quic-fake-preflight": int64(-1)},
			wantErr: true,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var p DesyncPatch
			err := p.unmarshalQUIC(tc.input)
			if tc.wantErr {
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)
			o := DefaultConfig().Desync
			p.ApplyTo(&o)
			assert.Equal(t, tc.want, o)
		})
	}
}

func TestDesyncOptions_TLSUsesFakes(t *testing.T) {
	tcs := []struct {
		name string
		o    DesyncOptions
		want bool
	}{
		{"preflight", DesyncOptions{TLSFakePreflight: 1}, true},
		{"stutter", DesyncOptions{TLSFakeStutter: 1}, true},
		{"none", DesyncOptions{}, false},
		{
			"skip wins over fakes",
			DesyncOptions{TLSSkip: true, TLSFakePreflight: 1, TLSFakeStutter: 1},
			false,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, tc.o.TLSUsesFakes())
		})
	}
}

func TestDesyncOptions_UDPUsesFakes(t *testing.T) {
	tcs := []struct {
		name string
		o    DesyncOptions
		want bool
	}{
		{"preflight", DesyncOptions{UDPFakePreflight: 1}, true},
		{"none", DesyncOptions{}, false},
		{
			"skip wins over preflight",
			DesyncOptions{UDPSkip: true, UDPFakePreflight: 1},
			false,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, tc.o.UDPUsesFakes())
		})
	}
}

func TestDesyncOptions_QUICUsesFakes(t *testing.T) {
	tcs := []struct {
		name string
		o    DesyncOptions
		want bool
	}{
		{"fake mode with preflight", DesyncOptions{QUICFakePreflight: 1}, true},
		{"fake mode without preflight", DesyncOptions{}, false},
		{
			"drop mode needs no fakes",
			DesyncOptions{QUICMode: QUICModeDrop, QUICFakePreflight: 3},
			false,
		},
		{
			"skip wins over fake mode",
			DesyncOptions{QUICSkip: true, QUICFakePreflight: 3},
			false,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, tc.o.QUICUsesFakes())
		})
	}
}

func TestDesyncOptions_QUICDrops(t *testing.T) {
	tcs := []struct {
		name string
		o    DesyncOptions
		want bool
	}{
		{"drop mode", DesyncOptions{QUICMode: QUICModeDrop}, true},
		{"fake mode", DesyncOptions{QUICFakePreflight: 3}, false},
		{
			"skip wins over drop mode",
			DesyncOptions{QUICSkip: true, QUICMode: QUICModeDrop},
			false,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, tc.o.QUICDrops())
		})
	}
}

func TestDesyncOptions_MarshalJSON_quicModeAsString(t *testing.T) {
	b, err := json.Marshal(DesyncOptions{QUICMode: QUICModeDrop, QUICFakePreflight: 2})
	require.NoError(t, err)
	assert.Contains(t, string(b), `"quic-mode":"drop"`)
}

func TestDesyncOptions_MarshalJSON_udpFakePreflightDataAsLength(t *testing.T) {
	o := DesyncOptions{
		UDPFakePreflight:     0,
		UDPFakePreflightData: make([]byte, 64),
	}
	b, err := json.Marshal(o)
	assert.NoError(t, err)
	got := string(b)
	assert.Contains(t, got, `"udp-fake-preflight-data":64`)
}

func TestMatchAttrs_MarshalJSON_countsOnly(t *testing.T) {
	tcs := []struct {
		name string
		in   MatchAttrs
		want string
	}{
		{
			name: "domains only",
			in:   MatchAttrs{Domains: []string{"a.com", "b.com", "c.com"}},
			want: `{"domains":"3 items"}`,
		},
		{
			name: "cidrs only",
			in:   MatchAttrs{CIDRs: []string{"10.0.0.0/8", "192.168.0.0/16"}},
			want: `{"cidrs":"2 items"}`,
		},
		{
			name: "both",
			in: MatchAttrs{
				Domains: []string{"a.com"},
				CIDRs:   []string{"10.0.0.0/8"},
			},
			want: `{"domains":"1 items","cidrs":"1 items"}`,
		},
		{
			name: "empty",
			in:   MatchAttrs{},
			want: `{}`,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			b, err := json.Marshal(tc.in)
			assert.NoError(t, err)
			assert.JSONEq(t, tc.want, string(b))
		})
	}
}

func TestDesyncOptions_MarshalJSON_customSplitAsWritten(t *testing.T) {
	o := DesyncOptions{
		TLSSplit: TLSSplit{Mode: TLSSplitCustom, Positions: []SegmentPlan{
			{Anchor: SegmentAnchorStart, Min: 1, Max: 1},
			{Anchor: SegmentAnchorStart, Min: 3, Max: 3},
			{Anchor: SegmentAnchorSNI, Min: 4, Max: 4},
		}},
	}
	b, err := json.Marshal(o)
	assert.NoError(t, err)
	got := string(b)
	assert.Contains(t, got, `"tls-split":"mode=custom:pos=1,3,sni+4"`)
	// The plan structs must NOT appear.
	assert.NotContains(t, got, `"Anchor":`)
	assert.NotContains(t, got, `"Positions":`)
}

func TestParseIPFamily(t *testing.T) {
	tcs := []struct {
		name    string
		values  []string
		want    IPFamily
		wantErr string
	}{
		{name: "ipv4", values: []string{"ipv4"}, want: IPFamilyIPv4},
		{name: "ipv6", values: []string{"ipv6"}, want: IPFamilyIPv6},
		{
			name:   "both",
			values: []string{"ipv4", "ipv6"},
			want:   IPFamilyIPv4 | IPFamilyIPv6,
		},
		{
			name:   "order has no meaning",
			values: []string{"ipv6", "ipv4"},
			want:   IPFamilyIPv4 | IPFamilyIPv6,
		},
		{name: "nil", values: nil, wantErr: "must have at least one of: ipv4, ipv6"},
		{name: "empty", values: []string{}, wantErr: "must have at least one of"},
		{
			name:    "duplicate",
			values:  []string{"ipv6", "ipv4", "ipv6"},
			wantErr: "value 'ipv6' is given twice",
		},
		{
			name:    "unknown",
			values:  []string{"ipv4", "IPv6"},
			wantErr: "value 'IPv6' is invalid (allowed: ipv4, ipv6)",
		},
		{
			name:    "empty name",
			values:  []string{""},
			wantErr: "value '' is invalid",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseIPFamily(tc.values)
			if tc.wantErr != "" {
				assert.ErrorContains(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestIPFamily_Has(t *testing.T) {
	both := IPFamilyIPv4 | IPFamilyIPv6
	assert.True(t, both.Has(IPFamilyIPv4))
	assert.True(t, both.Has(IPFamilyIPv6))
	assert.True(t, both.Has(both))
	assert.True(t, IPFamilyIPv4.Has(IPFamilyIPv4))
	assert.False(t, IPFamilyIPv4.Has(IPFamilyIPv6))
	assert.False(t, IPFamilyIPv6.Has(both))
	assert.False(t, IPFamily(0).Has(IPFamilyIPv4))
}

func TestIPFamily_Strings(t *testing.T) {
	tcs := []struct {
		name     string
		families IPFamily
		want     []string
	}{
		{"ipv4", IPFamilyIPv4, []string{"ipv4"}},
		{"ipv6", IPFamilyIPv6, []string{"ipv6"}},
		{"both", IPFamilyIPv6 | IPFamilyIPv4, []string{"ipv4", "ipv6"}},
		{"empty", 0, []string{}},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, tc.families.Strings())
		})
	}
}

func TestDesyncPatch_UnmarshalTOML(t *testing.T) {
	t.Run("reads the fake-ttl, tls and udp keys", func(t *testing.T) {
		var p DesyncPatch
		err := p.UnmarshalTOML(map[string]any{
			"fake-ttl-offset":    int64(-3),
			"tls-split-disorder": true,
			"udp-fake-preflight": int64(4),
		})
		require.NoError(t, err)
		o := DefaultConfig().Desync
		p.ApplyTo(&o)
		assert.Equal(t, int8(-3), o.FakeTTLOffset)
		assert.Equal(t, DefaultConfig().Desync.FakeTTLDefault, o.FakeTTLDefault)
		assert.Equal(t, DefaultConfig().Desync.FakeTTLMin, o.FakeTTLMin)
		assert.Equal(t, DefaultConfig().Desync.FakeTTLMax, o.FakeTTLMax)
		assert.True(t, o.TLSSplitDisorder)
		assert.Equal(t, uint8(4), o.UDPFakePreflight)
	})

	t.Run("reads the quic keys and safe-sni", func(t *testing.T) {
		var p DesyncPatch
		require.NoError(t, p.UnmarshalTOML(map[string]any{
			"quic-mode": "drop",
			"safe-sni":  "example.org",
		}))
		o := DefaultConfig().Desync
		p.ApplyTo(&o)
		assert.Equal(t, QUICModeDrop, o.QUICMode)
		assert.Equal(t, "example.org", o.SafeSNI)
	})

	t.Run("keeps the values of absent keys", func(t *testing.T) {
		var p DesyncPatch
		require.NoError(t, p.UnmarshalTOML(map[string]any{}))
		assert.Equal(t, DesyncPatch{}, p)
		o := DefaultConfig().Desync
		p.ApplyTo(&o)
		assert.Equal(t, DefaultConfig().Desync, o)
	})

	t.Run("errors", func(t *testing.T) {
		for name, in := range map[string]any{
			"not a table":           "x",
			"invalid tls split":     map[string]any{"tls-split": int64(1)},
			"invalid udp skip":      map[string]any{"udp-skip": int64(1)},
			"invalid quic mode":     map[string]any{"quic-mode": "x"},
			"safe-sni is an IP":     map[string]any{"safe-sni": "1.1.1.1"},
			"safe-sni is empty":     map[string]any{"safe-sni": ""},
			"invalid fake ttl":      map[string]any{"fake-ttl-max": int64(0)},
			"fake ttl not a number": map[string]any{"fake-ttl-min": "x"},
		} {
			var p DesyncPatch
			assert.Error(t, p.UnmarshalTOML(in), name)
		}
		var p DesyncPatch
		assert.EqualError(t, p.UnmarshalTOML(1), "'desync' must be table type")
	})
}

// Every field of the option structs is an option of a TOML key, which its toml
// tag names.
func TestOptionTags(t *testing.T) {
	for _, section := range optionSections {
		t.Run(section.name, func(t *testing.T) {
			seen := map[string]bool{}
			for i := range section.typ.NumField() {
				field := section.typ.Field(i)
				t.Run(field.Name, func(t *testing.T) {
					tag := field.Tag.Get("toml")
					assert.NotEmpty(t, tag)
					assert.NotEqual(t, "-", tag)
					assert.False(t, seen[tag], "tag %q is used twice", tag)
					seen[tag] = true
				})
			}
		})
	}
}

// The options are written as JSON under the keys of their tags.
func TestOptionsMarshalJSON_keys(t *testing.T) {
	cfg := DefaultConfig()
	for _, section := range optionSections {
		t.Run(section.name, func(t *testing.T) {
			b, err := json.Marshal(section.of(cfg))
			require.NoError(t, err)
			var got map[string]json.RawMessage
			require.NoError(t, json.Unmarshal(b, &got))

			assert.ElementsMatch(t, section.tags(), slices.Collect(maps.Keys(got)))
		})
	}
}

func TestRuntimePatch_UnmarshalTOML(t *testing.T) {
	var p RuntimePatch
	assert.EqualError(t, p.UnmarshalTOML("x"), "non-table type config file")

	p = RuntimePatch{}
	err := p.UnmarshalTOML(map[string]any{"dns": map[string]any{"timeout": int64(0)}})
	assert.ErrorContains(t, err, `field "timeout"`)

	p = RuntimePatch{}
	require.NoError(t, p.UnmarshalTOML(map[string]any{
		"app":    map[string]any{"no-tui": true},
		"conn":   map[string]any{"tcp-timeout": int64(1)},
		"dns":    map[string]any{"https-url": "https://1.1.1.1/dns-query"},
		"desync": map[string]any{"udp-skip": true},
	}))
	assert.Equal(t, RuntimePatch{
		Conn:   ConnPatch{TCPTimeout: lo.ToPtr(time.Millisecond)},
		DNS:    DNSPatch{HTTPSURL: lo.ToPtr("https://1.1.1.1/dns-query")},
		Desync: DesyncPatch{UDPSkip: lo.ToPtr(true)},
	}, p)
}

// Each patch mirrors the options of its section: the same fields in the same
// order, with the same names and tags, each a pointer to the option's type.
func TestRuntimePatch_mirrorsOptions(t *testing.T) {
	for _, section := range optionSections {
		t.Run(section.name, func(t *testing.T) {
			patch := reflect.TypeOf(section.patchOf(&RuntimePatch{}))
			require.Equal(t, section.typ.NumField(), patch.NumField())
			for i := range section.typ.NumField() {
				want, got := section.typ.Field(i), patch.Field(i)
				assert.Equal(t, want.Name, got.Name)
				assert.Equal(t, want.Tag, got.Tag, want.Name)
				assert.Equal(t, reflect.PointerTo(want.Type), got.Type, want.Name)
			}
		})
	}
}

// Each key of a section, set alone to its sample, sets the field of its tag in
// the section's patch and no other field of any patch. Applied to the
// defaults, the patch sets the option's field, and no other, to the sample's
// value.
func TestRuntimePatch_eachKey(t *testing.T) {
	for _, section := range optionSections {
		for _, tag := range section.tags() {
			t.Run(section.name+"."+tag, func(t *testing.T) {
				p := section.samplePatch(t, tag)
				name := section.fieldName(tag)
				for _, other := range optionSections {
					var want []string
					if other.name == section.name {
						want = []string{name}
					}
					assert.Equal(t, want, setFields(other.patchOf(&p)), other.name)
				}

				cfg := DefaultConfig()
				p.ApplyTo(&cfg.RuntimeConfig)
				applied := section.of(cfg)
				assert.Equal(t, []string{name},
					changedFields(applied, section.of(DefaultConfig())))
				assert.Equal(t, section.sample(t, tag).want,
					reflect.ValueOf(applied).FieldByName(name).Interface())
			})
		}
	}
}

// Each field of a patch, set alone, is the option of its tag alone to
// setKeys.
func TestDNSPatch_setKeys(t *testing.T) {
	testSetKeys(t, (*DNSPatch).setKeys)
}

func TestConnPatch_setKeys(t *testing.T) {
	testSetKeys(t, (*ConnPatch).setKeys)
}

func TestDesyncPatch_setKeys(t *testing.T) {
	testSetKeys(t, (*DesyncPatch).setKeys)
}

// testSetKeys checks that setKeys gives the tag of each field of a patch P
// that sets that field alone, and no key for an empty patch.
func testSetKeys[P any](t *testing.T, setKeys func(p *P) []string) {
	t.Helper()

	var empty P
	assert.Empty(t, setKeys(&empty))
	for tag, p := range patchesOfOneField[P]() {
		t.Run(tag, func(t *testing.T) {
			assert.Equal(t, []string{tag}, setKeys(&p))
		})
	}
}

// Each field of a DesyncPatch, set alone, is an option of the kind of flow of
// its prefix, if any, and of no other kind.
func TestDesyncPatch_setsKind(t *testing.T) {
	var empty DesyncPatch
	assert.False(t, empty.setsTLS() || empty.setsQUIC() || empty.setsUDP())
	for tag, p := range patchesOfOneField[DesyncPatch]() {
		t.Run(tag, func(t *testing.T) {
			assert.Equal(t, strings.HasPrefix(tag, "tls-"), p.setsTLS(), "setsTLS")
			assert.Equal(t, strings.HasPrefix(tag, "quic-"), p.setsQUIC(), "setsQUIC")
			assert.Equal(t, strings.HasPrefix(tag, "udp-"), p.setsUDP(), "setsUDP")
		})
	}
}
