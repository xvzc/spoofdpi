package config

import (
	"encoding/json"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/rs/zerolog"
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
				"ipv6":                   true,
			},
			wantErr: false,
			assert: func(t *testing.T, o AppOptions) {
				assert.Equal(t, zerolog.DebugLevel, o.LogLevel)
				assert.True(t, o.NoTUI)
				assert.True(t, o.AutoConfigureNetwork)
				assert.Equal(t, AppModeSOCKS5, o.Mode)
				assert.True(t, o.IPv6)
			},
		},
		{
			name:    "invalid type",
			input:   "invalid",
			wantErr: true,
		},
		{
			name:    "invalid ipv6 type",
			input:   map[string]any{"ipv6": "yes"},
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
func TestConnOptions_UnmarshalTOML(t *testing.T) {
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
			},
			wantErr: false,
			assert: func(t *testing.T, o ConnOptions) {
				assert.Equal(t, 1000*time.Millisecond, o.TCPTimeout)
				assert.Equal(t, 1000*time.Millisecond, o.UDPIdleTimeout)
			},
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
			var o ConnOptions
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

func TestFakeTTLOptions_UnmarshalTOML(t *testing.T) {
	t.Run("reads the fake-ttl keys", func(t *testing.T) {
		var o FakeTTLOptions
		err := o.UnmarshalTOML(map[string]any{
			"fake-ttl-default": int64(64),
			"fake-ttl-min":     int64(3),
			"fake-ttl-max":     int64(20),
			"fake-ttl-offset":  int64(-2),
		})
		assert.NoError(t, err)
		assert.Equal(t, FakeTTLOptions{Default: 64, Min: 3, Max: 20, Offset: -2}, o)
	})

	t.Run("ignores the keys of other kinds", func(t *testing.T) {
		o := FakeTTLOptions{Default: 8, Min: 1, Max: 255, Offset: -1}
		require.NoError(t, o.UnmarshalTOML(map[string]any{"tls-skip": "not read"}))
		assert.Equal(t, FakeTTLOptions{Default: 8, Min: 1, Max: 255, Offset: -1}, o)
	})

	t.Run("keeps the values of absent keys", func(t *testing.T) {
		o := FakeTTLOptions{Default: 8, Min: 1, Max: 255, Offset: -1}
		require.NoError(t, o.UnmarshalTOML(map[string]any{"fake-ttl-max": int64(20)}))
		assert.Equal(t, FakeTTLOptions{Default: 8, Min: 1, Max: 20, Offset: -1}, o)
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
			var o FakeTTLOptions
			err := o.UnmarshalTOML(map[string]any{tc.key: tc.value})
			if tc.wantErr {
				assert.ErrorContains(t, err, fmt.Sprintf("field %q", tc.key),
					"%s = %d", tc.key, tc.value)
			} else {
				assert.NoError(t, err, "%s = %d", tc.key, tc.value)
			}
		}
	})

	t.Run("invalid type", func(t *testing.T) {
		var o FakeTTLOptions
		assert.EqualError(t, o.UnmarshalTOML("invalid"), "'desync' must be table type")
	})
}

func TestConnOptions_UnmarshalTOML_timeoutRange(t *testing.T) {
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
				var o ConnOptions
				err := o.UnmarshalTOML(map[string]any{key: tc.value})
				if tc.wantErr != "" {
					assert.ErrorContains(t, err, tc.wantErr)
					return
				}
				require.NoError(t, err)
				assert.Equal(t, tc.want, get(o))
			})
		}
	}
}

// ┌─────────────┐
// │ DNS OPTIONS │
// └─────────────┘
func TestDNSOptions_UnmarshalTOML(t *testing.T) {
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
			var o DNSOptions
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

// ┌───────────────┐
// │ HTTPS OPTIONS │
// └───────────────┘
func TestHTTPSOptions_UnmarshalTOML(t *testing.T) {
	tcs := []struct {
		name    string
		input   any
		wantErr bool
		assert  func(t *testing.T, o HTTPSOptions)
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
			assert: func(t *testing.T, o HTTPSOptions) {
				assert.True(t, o.SplitDisorder)
				assert.Equal(t, uint8(5), o.FakePreflight)
				assert.Equal(t, []byte{0x01, 0x02}, o.FakePreflightData)
				assert.Equal(t, TLSSplit{Mode: TLSSplitChunk, ChunkSizes: []int{20}}, o.Split)
				assert.True(t, o.Skip)
			},
		},
		{
			name:  "keys of other kinds are ignored",
			input: map[string]any{"skip": true, "quic-skip": true, "udp-skip": true},
			assert: func(t *testing.T, o HTTPSOptions) {
				assert.False(t, o.Skip)
			},
		},
		{
			name:  "custom split",
			input: map[string]any{"tls-split": "mode=custom:pos=2,sni"},
			assert: func(t *testing.T, o HTTPSOptions) {
				assert.Equal(t, TLSSplit{Mode: TLSSplitCustom, Positions: []SegmentPlan{
					{Anchor: SegmentAnchorStart, Min: 2, Max: 2},
					{Anchor: SegmentAnchorSNI},
				}}, o.Split)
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
		{
			name:    "invalid type",
			input:   "invalid",
			wantErr: true,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var o HTTPSOptions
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
		{"DNSQuery ipv4", DNSQueryIPv4, `"ipv4"`},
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
	}
	b, err := json.Marshal(o)
	assert.NoError(t, err)
	const want = `{"tcp-timeout":"10s","udp-idle-timeout":"2m0s"}`
	assert.JSONEq(t, want, string(b))
}

func TestDesyncOptions_MarshalJSON_nestsFakeTTL(t *testing.T) {
	o := DesyncOptions{
		FakeTTL: FakeTTLOptions{Default: 8, Min: 1, Max: 255, Offset: -1},
		TLS:     HTTPSOptions{Skip: true},
		UDP:     UDPOptions{Skip: true},
		QUIC:    QUICOptions{Mode: QUICModeDrop, FakePreflight: 2},
		SafeSNI: "www.google.com",
	}
	b, err := json.Marshal(o)
	assert.NoError(t, err)

	var got map[string]json.RawMessage
	assert.NoError(t, json.Unmarshal(b, &got))
	assert.JSONEq(t, `{"default":8,"offset":-1,"min":1,"max":255}`,
		string(got["fake-ttl"]))
	tls, err := json.Marshal(o.TLS)
	assert.NoError(t, err)
	assert.JSONEq(t, string(tls), string(got["tls"]))
	udp, err := json.Marshal(o.UDP)
	assert.NoError(t, err)
	assert.JSONEq(t, string(udp), string(got["udp"]))
	quic, err := json.Marshal(o.QUIC)
	assert.NoError(t, err)
	assert.JSONEq(t, string(quic), string(got["quic"]))
	assert.JSONEq(t, `"www.google.com"`, string(got["safe-sni"]))
	assert.Len(t, got, 5)
}

func TestDNSOptions_MarshalJSON_addrAsString(t *testing.T) {
	o := DNSOptions{
		Mode:     DNSModeHTTPS,
		Addr:     net.TCPAddr{IP: net.ParseIP("8.8.8.8"), Port: 53},
		HTTPSURL: "https://dns.google/dns-query",
		QType:    DNSQueryAll,
		Timeout:  5000 * time.Millisecond,
	}
	b, err := json.Marshal(o)
	assert.NoError(t, err)
	const want = `{"mode":"https","addr":"8.8.8.8:53",` +
		`"https-url":"https://dns.google/dns-query",` +
		`"timeout":"5s"}`
	assert.JSONEq(t, want, string(b))
}

func TestHTTPSOptions_MarshalJSON_omitsFakePreflightDataBytes(t *testing.T) {
	o := HTTPSOptions{
		Split:             TLSSplit{Mode: TLSSplitChunk, ChunkSizes: []int{8}},
		SplitDisorder:     true,
		FakePreflight:     2,
		FakePreflightData: []byte{0x01, 0x02, 0x03},
		Skip:              false,
	}
	b, err := json.Marshal(o)
	assert.NoError(t, err)
	got := string(b)
	assert.NotContains(t, got, "fake-preflight-data\":")
	assert.Contains(t, got, `"fake-preflight-data-len":3`)
	assert.Contains(t, got, `"split":"mode=chunk:size=8"`)
	assert.Contains(t, got, `"split-disorder":true`)
}

func TestUDPOptions_UnmarshalTOML(t *testing.T) {
	tcs := []struct {
		name    string
		input   any
		wantErr bool
		assert  func(t *testing.T, o UDPOptions)
	}{
		{
			name: "valid udp options",
			input: map[string]any{
				"udp-skip":                true,
				"udp-fake-preflight":      int64(3),
				"udp-fake-preflight-data": []any{int64(0xAA), int64(0xBB)},
			},
			wantErr: false,
			assert: func(t *testing.T, o UDPOptions) {
				assert.True(t, o.Skip)
				assert.Equal(t, uint8(3), o.FakePreflight)
				assert.Equal(t, []byte{0xAA, 0xBB}, o.FakePreflightData)
			},
		},
		{
			name:    "invalid type",
			input:   "invalid",
			wantErr: true,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var o UDPOptions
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

func TestQUICOptions_UnmarshalTOML(t *testing.T) {
	tcs := []struct {
		name    string
		input   any
		wantErr bool
		want    QUICOptions
	}{
		{
			name: "all keys",
			input: map[string]any{
				"quic-skip":           true,
				"quic-mode":           "drop",
				"quic-fake-preflight": int64(255),
			},
			want: QUICOptions{Skip: true, Mode: QUICModeDrop, FakePreflight: 255},
		},
		{
			name:  "absent keys keep the defaults",
			input: map[string]any{},
			want:  DefaultConfig().Desync.QUIC,
		},
		{
			name:  "mode fake",
			input: map[string]any{"quic-mode": "fake"},
			want:  QUICOptions{},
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
		{name: "invalid type", input: "invalid", wantErr: true},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			o := DefaultConfig().Desync.QUIC
			err := o.UnmarshalTOML(tc.input)
			if tc.wantErr {
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, o)
		})
	}
}

func TestHTTPSOptions_UsesFakes(t *testing.T) {
	tcs := []struct {
		name string
		o    HTTPSOptions
		want bool
	}{
		{"preflight", HTTPSOptions{FakePreflight: 1}, true},
		{"stutter", HTTPSOptions{FakeStutter: 1}, true},
		{"none", HTTPSOptions{}, false},
		{
			"skip wins over fakes",
			HTTPSOptions{Skip: true, FakePreflight: 1, FakeStutter: 1},
			false,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, tc.o.UsesFakes())
		})
	}
}

func TestUDPOptions_UsesFakes(t *testing.T) {
	tcs := []struct {
		name string
		o    UDPOptions
		want bool
	}{
		{"preflight", UDPOptions{FakePreflight: 1}, true},
		{"none", UDPOptions{}, false},
		{"skip wins over preflight", UDPOptions{Skip: true, FakePreflight: 1}, false},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, tc.o.UsesFakes())
		})
	}
}

func TestQUICOptions_UsesFakes(t *testing.T) {
	tcs := []struct {
		name string
		o    QUICOptions
		want bool
	}{
		{"fake mode with preflight", QUICOptions{FakePreflight: 1}, true},
		{"fake mode without preflight", QUICOptions{}, false},
		{
			"drop mode needs no fakes",
			QUICOptions{Mode: QUICModeDrop, FakePreflight: 3},
			false,
		},
		{"skip wins over fake mode", QUICOptions{Skip: true, FakePreflight: 3}, false},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, tc.o.UsesFakes())
		})
	}
}

func TestQUICOptions_Drops(t *testing.T) {
	tcs := []struct {
		name string
		o    QUICOptions
		want bool
	}{
		{"drop mode", QUICOptions{Mode: QUICModeDrop}, true},
		{"fake mode", QUICOptions{FakePreflight: 3}, false},
		{"skip wins over drop mode", QUICOptions{Skip: true, Mode: QUICModeDrop}, false},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, tc.o.Drops())
		})
	}
}

func TestQUICOptions_MarshalJSON_modeAsString(t *testing.T) {
	b, err := json.Marshal(QUICOptions{Mode: QUICModeDrop, FakePreflight: 2})
	require.NoError(t, err)
	assert.JSONEq(t, `{"skip":false,"mode":"drop","fake-preflight":2}`, string(b))
}

func TestUDPOptions_MarshalJSON_omitsFakePreflightDataBytes(t *testing.T) {
	o := UDPOptions{
		FakePreflight:     0,
		FakePreflightData: make([]byte, 64),
	}
	b, err := json.Marshal(o)
	assert.NoError(t, err)
	got := string(b)
	assert.NotContains(t, got, "fake-preflight-data\":")
	assert.Contains(t, got, `"fake-preflight-data-len":64`)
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

func TestHTTPSOptions_MarshalJSON_customSplitAsWritten(t *testing.T) {
	o := HTTPSOptions{
		Split: TLSSplit{Mode: TLSSplitCustom, Positions: []SegmentPlan{
			{Anchor: SegmentAnchorStart, Min: 1, Max: 1},
			{Anchor: SegmentAnchorStart, Min: 3, Max: 3},
			{Anchor: SegmentAnchorSNI, Min: 4, Max: 4},
		}},
	}
	b, err := json.Marshal(o)
	assert.NoError(t, err)
	got := string(b)
	assert.Contains(t, got, `"split":"mode=custom:pos=1,3,sni+4"`)
	// The plan structs must NOT appear.
	assert.NotContains(t, got, `"Anchor":`)
	assert.NotContains(t, got, `"Positions":`)
}

func TestDNSQueryType_followsIPv6(t *testing.T) {
	tcs := []struct {
		name string
		args []string
		want DNSQueryType
	}{
		{"ipv6 off", []string{"--ipv6=false"}, DNSQueryIPv4},
		{"ipv6 on", []string{"--ipv6"}, DNSQueryAll},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			cfg, _ := runWithTOML(t, "", tc.args...)
			assert.Equal(t, tc.want, cfg.DNS.QType)
		})
	}
}

func TestDesyncOptions_UnmarshalTOML(t *testing.T) {
	t.Run("reads the fake-ttl, tls and udp keys", func(t *testing.T) {
		o := DefaultConfig().Desync
		err := o.UnmarshalTOML(map[string]any{
			"fake-ttl-offset":    int64(-3),
			"tls-split-disorder": true,
			"udp-fake-preflight": int64(4),
		})
		require.NoError(t, err)
		want := DefaultConfig().Desync.FakeTTL
		want.Offset = -3
		assert.Equal(t, want, o.FakeTTL)
		assert.True(t, o.TLS.SplitDisorder)
		assert.Equal(t, uint8(4), o.UDP.FakePreflight)
	})

	t.Run("reads the quic keys and safe-sni", func(t *testing.T) {
		o := DefaultConfig().Desync
		require.NoError(t, o.UnmarshalTOML(map[string]any{
			"quic-mode": "drop",
			"safe-sni":  "example.org",
		}))
		assert.Equal(t, QUICModeDrop, o.QUIC.Mode)
		assert.Equal(t, "example.org", o.SafeSNI)
	})

	t.Run("keeps the values of absent keys", func(t *testing.T) {
		o := DefaultConfig().Desync
		require.NoError(t, o.UnmarshalTOML(map[string]any{}))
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
			o := DefaultConfig().Desync
			assert.Error(t, o.UnmarshalTOML(in), name)
		}
		o := DefaultConfig().Desync
		assert.EqualError(t, o.UnmarshalTOML(1), "'desync' must be table type")
	})
}
