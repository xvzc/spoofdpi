package config

import (
	"encoding/json"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/BurntSushi/toml"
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
	t.Run("reads the fake-ttl table", func(t *testing.T) {
		var o FakeTTLOptions
		err := o.UnmarshalTOML(map[string]any{
			"default": int64(64),
			"min":     int64(3),
			"max":     int64(20),
			"offset":  int64(-2),
		})
		assert.NoError(t, err)
		assert.Equal(t, FakeTTLOptions{Default: 64, Min: 3, Max: 20, Offset: -2}, o)
	})

	t.Run("keeps the values of absent keys", func(t *testing.T) {
		o := FakeTTLOptions{Default: 8, Min: 1, Max: 255, Offset: -1}
		require.NoError(t, o.UnmarshalTOML(map[string]any{"max": int64(20)}))
		assert.Equal(t, FakeTTLOptions{Default: 8, Min: 1, Max: 20, Offset: -1}, o)
	})

	t.Run("ranges", func(t *testing.T) {
		for _, tc := range []struct {
			key     string
			value   int64
			wantErr bool
		}{
			{"default", 0, true},
			{"default", 1, false},
			{"default", 255, false},
			{"default", 256, true},
			{"min", 0, true},
			{"min", 1, false},
			{"max", 255, false},
			{"max", 256, true},
			{"offset", -128, false},
			{"offset", 127, false},
			{"offset", -129, true},
			{"offset", 128, true},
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
		assert.EqualError(t, o.UnmarshalTOML("invalid"), "'fake-ttl' must be table type")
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
				"qtype":     "ipv6",
				"cache":     true,
				"timeout":   int64(1000),
			},
			wantErr: false,
			assert: func(t *testing.T, o DNSOptions) {
				assert.Equal(t, DNSModeHTTPS, o.Mode)
				assert.Equal(t, "8.8.8.8:53", o.Addr.String())
				assert.Equal(t, "https://dns.google/dns-query", o.HTTPSURL)
				assert.Equal(t, DNSQueryIPv4, o.QType, "qtype is ignored")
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
				"disorder":            true,
				"fake-preflight":      int64(5),
				"fake-preflight-data": []any{int64(0x01), int64(0x02)},
				"split-mode":          "chunk:20",
				"skip":                true,
			},
			wantErr: false,
			assert: func(t *testing.T, o HTTPSOptions) {
				assert.True(t, o.Disorder)
				assert.Equal(t, uint8(5), o.FakePreflight)
				assert.Equal(t, []byte{0x01, 0x02}, o.FakePreflightData)
				assert.Equal(t, HTTPSSplitModeChunk, o.SplitMode)
				assert.Equal(t, uint8(20), o.ChunkSize)
				assert.True(t, o.Skip)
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

// ┌──────┐
// │ RULE │
// └──────┘
func TestRule_UnmarshalTOML(t *testing.T) {
	tcs := []struct {
		name    string
		input   any
		wantErr bool
		assert  func(t *testing.T, r Rule)
	}{
		{
			name: "valid rule",
			input: map[string]any{
				"name": "rule1",
				"match": map[string]any{
					"domains": []any{"example.com"},
				},
				"ipv6": false,
			},
			wantErr: false,
			assert: func(t *testing.T, r Rule) {
				assert.Equal(t, "rule1", r.Name)
				assert.Equal(t, "example.com", r.Match.Domains[0])
				assert.Equal(t, lo.ToPtr(false), r.IPv6)
			},
		},
		{
			name:    "invalid ipv6 type",
			input:   map[string]any{"ipv6": "no"},
			wantErr: true,
		},
		{
			name: "ignores runtime sections",
			input: map[string]any{
				"name": "rule2",
				"connection": map[string]any{
					"tcp-timeout": int64(500),
				},
			},
			wantErr: false,
			assert: func(t *testing.T, r Rule) {
				assert.Equal(t, "rule2", r.Name)
				// Rule.UnmarshalTOML deliberately ignores the config
				// section keys (dns/desync/connection); resolveRules
				// in load.go applies them on top of the base RuntimeConfig.
				assert.Equal(t, time.Duration(0), r.Config.Conn.TCPTimeout)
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
			var r Rule
			err := r.UnmarshalTOML(tc.input)
			if tc.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
				if tc.assert != nil {
					tc.assert(t, r)
				}
			}
		})
	}
}

func TestSegmentPlan_UnmarshalTOML(t *testing.T) {
	t.Run("valid segment head", func(t *testing.T) {
		input := `
from = "head"
at = 10
lazy = true
noise = 1
`
		var s SegmentPlan
		err := toml.Unmarshal([]byte(input), &s)
		assert.NoError(t, err)
		assert.Equal(t, SegmentFromHead, s.From)
		assert.Equal(t, 10, s.At)
		assert.True(t, s.Lazy)
		assert.Equal(t, 1, s.Noise)
	})

	t.Run("valid segment sni", func(t *testing.T) {
		input := `
from = "sni"
at = -5
`
		var s SegmentPlan
		err := toml.Unmarshal([]byte(input), &s)
		assert.NoError(t, err)
		assert.Equal(t, SegmentFromSNI, s.From)
		assert.Equal(t, -5, s.At)
	})

	t.Run("missing required field from", func(t *testing.T) {
		input := `
at = 5
`
		var s SegmentPlan
		err := toml.Unmarshal([]byte(input), &s)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "field 'from' is required")
	})

	t.Run("missing required field at", func(t *testing.T) {
		input := `
from = "head"
`
		var s SegmentPlan
		err := toml.Unmarshal([]byte(input), &s)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "field 'at' is required")
	})

	t.Run("invalid from value", func(t *testing.T) {
		input := `
from = "invalid"
at = 5
`
		var s SegmentPlan
		err := toml.Unmarshal([]byte(input), &s)
		assert.Error(t, err)
	})
}

func TestHTTPSOptions_CustomSegmentPlans(t *testing.T) {
	t.Run("valid custom config", func(t *testing.T) {
		input := `
split-mode = "custom"
custom-split = [
	{ from = "head", at = 2 },
	{ from = "sni", at = 0 }
]
`
		var opts HTTPSOptions
		err := toml.Unmarshal([]byte(input), &opts)
		assert.NoError(t, err)
		assert.Equal(t, HTTPSSplitModeCustom, opts.SplitMode)
		assert.Len(t, opts.CustomSplit, 2)
		assert.Equal(t, SegmentFromHead, opts.CustomSplit[0].From)
		assert.Equal(t, 2, opts.CustomSplit[0].At)
	})

	t.Run("missing custom segments", func(t *testing.T) {
		input := `
split-mode = "custom"
`
		var opts HTTPSOptions
		err := toml.Unmarshal([]byte(input), &opts)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "custom-split must be provided")
	})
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
		{"HTTPSSplitMode chunk", HTTPSSplitModeChunk, `"chunk"`},
		{"AppMode socks5", AppModeSOCKS5, `"socks5"`},
		{"SegmentFrom sni", SegmentFromSNI, `"sni"`},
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
		Disorder:          false,
		FakePreflight:     2,
		FakePreflightData: []byte{0x01, 0x02, 0x03},
		SplitMode:         HTTPSSplitModeChunk,
		ChunkSize:         8,
		Skip:              false,
	}
	b, err := json.Marshal(o)
	assert.NoError(t, err)
	got := string(b)
	assert.NotContains(t, got, "fake-preflight-data\":")
	assert.Contains(t, got, `"fake-preflight-data-len":3`)
	assert.Contains(t, got, `"split-mode":"chunk"`)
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
				"skip":                true,
				"fake-preflight":      int64(3),
				"fake-preflight-data": []any{int64(0xAA), int64(0xBB)},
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
			name:  "all keys",
			input: map[string]any{"skip": true, "mode": "drop", "fake-preflight": int64(255)},
			want:  QUICOptions{Skip: true, Mode: QUICModeDrop, FakePreflight: 255},
		},
		{
			name:  "absent keys keep the defaults",
			input: map[string]any{},
			want:  DefaultConfig().Desync.QUIC,
		},
		{name: "mode fake", input: map[string]any{"mode": "fake"}, want: QUICOptions{}},
		{name: "invalid mode", input: map[string]any{"mode": "block"}, wantErr: true},
		{
			name:    "mode is not a string",
			input:   map[string]any{"mode": int64(1)},
			wantErr: true,
		},
		{
			name:    "fake-preflight above 255",
			input:   map[string]any{"fake-preflight": int64(256)},
			wantErr: true,
		},
		{
			name:    "negative fake-preflight",
			input:   map[string]any{"fake-preflight": int64(-1)},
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

func TestRule_JSON_includesConfig(t *testing.T) {
	cfg := DefaultConfig()
	rCfg := cfg.RuntimeConfig
	rCfg.Desync.TLS.SplitMode = HTTPSSplitModeChunk
	rCfg.Desync.TLS.ChunkSize = 8

	rule := &Rule{
		Name:     "rule",
		Priority: 50,
		Match: &MatchAttrs{
			Domains: []string{"example.com"},
		},
		Config: rCfg,
	}

	got := string(rule.JSON())
	assert.Contains(t, got, `"name":"rule"`)
	assert.Contains(t, got, `"priority":50`)
	assert.Contains(t, got, `"match":{"domains":"1 items"}`)
	assert.Contains(t, got, `"config":`)
	assert.Contains(t, got, `"split-mode":"chunk"`)
	assert.Contains(t, got, `"chunk-size":8`)
	// The previously-broken short tags should be gone.
	assert.NotContains(t, got, "qt:omitempty")
	assert.NotContains(t, got, "ca:omitempty")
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

func TestHTTPSOptions_MarshalJSON_customSegmentsAsCount(t *testing.T) {
	o := HTTPSOptions{
		SplitMode: HTTPSSplitModeCustom,
		ChunkSize: 8,
		CustomSplit: []SegmentPlan{
			{From: SegmentFromHead, At: 1},
			{From: SegmentFromHead, At: 3},
			{From: SegmentFromSNI, At: 4},
		},
	}
	b, err := json.Marshal(o)
	assert.NoError(t, err)
	got := string(b)
	assert.Contains(t, got, `"custom-split":"3 items"`)
	// Individual plan entries must NOT appear.
	assert.NotContains(t, got, `"At":`)
	assert.NotContains(t, got, `"From":`)
}

func TestRule_IPv4Only(t *testing.T) {
	tcs := []struct {
		name   string
		rule   *Rule
		expect bool
	}{
		{"nil receiver", nil, false},
		{"inherits", &Rule{Config: RuntimeConfig{IPv6: false}}, false},
		{"sets on", &Rule{IPv6: lo.ToPtr(true)}, false},
		{"sets off", &Rule{IPv6: lo.ToPtr(false)}, true},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expect, tc.rule.IPv4Only())
		})
	}
}

func TestRule_isSet(t *testing.T) {
	t.Run("nil receiver", func(t *testing.T) {
		var r *Rule
		assert.False(t, r.isSet("desync"))
	})

	cfg, _ := runWithTOML(t, `
[desync]
safe-sni = "base.example"

[[rules]]
match = { domains = ["a.example"] }
desync.quic = { mode = "drop" }

[[rules]]
match = { domains = ["b.example"] }
[rules.https]
fake-count = 1
`, "--desync-udp-skip")
	require.Len(t, cfg.Rules, 2)
	tcs := []struct {
		name   string
		rule   int
		key    string
		expect bool
	}{
		{"own key", 0, "desync.quic.mode", true},
		{"table above an own key", 0, "desync.quic", true},
		{"key that only shares a prefix", 0, "desync.qui", false},
		{"deeper than an own key", 0, "desync.quic.mode.x", false},
		{"match is a key too", 0, "match.domains", true},
		{"inherited from the TOML", 0, "desync.safe-sni", false},
		{"inherited from a flag", 0, "desync.udp.skip", false},
		{"deprecated key gives its new path", 1, "desync.tls.fake-preflight", true},
		{"deprecated path", 1, "https", false},
		{"other rule's key", 1, "desync.quic", false},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expect, cfg.Rules[tc.rule].isSet(tc.key))
		})
	}
}

func TestDNSQueryType_followsIPv6(t *testing.T) {
	const rules = `
[[rules]]
name = "unset"
match = { domains = ["a.example"] }

[[rules]]
name = "on"
match = { domains = ["b.example"] }
ipv6 = true

[[rules]]
name = "off"
match = { domains = ["c.example"] }
ipv6 = false
`

	tcs := []struct {
		name      string
		args      []string
		wantBase  DNSQueryType
		wantRules []DNSQueryType // unset, on, off
	}{
		{
			name:      "ipv6 off",
			args:      []string{"--ipv6=false"},
			wantBase:  DNSQueryIPv4,
			wantRules: []DNSQueryType{DNSQueryIPv4, DNSQueryAll, DNSQueryIPv4},
		},
		{
			name:      "ipv6 on",
			args:      []string{"--ipv6"},
			wantBase:  DNSQueryAll,
			wantRules: []DNSQueryType{DNSQueryAll, DNSQueryAll, DNSQueryIPv4},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			cfg, _ := runWithTOML(t, rules, tc.args...)
			assert.Equal(t, tc.wantBase, cfg.DNS.QType)
			require.Len(t, cfg.Rules, len(tc.wantRules))
			for i, want := range tc.wantRules {
				assert.Equal(t, want, cfg.Rules[i].Config.DNS.QType, cfg.Rules[i].Name)
			}
		})
	}
}

func TestDesyncOptions_UnmarshalTOML(t *testing.T) {
	t.Run("reads the fake-ttl, tls and udp tables", func(t *testing.T) {
		o := DefaultConfig().Desync
		err := o.UnmarshalTOML(map[string]any{
			"fake-ttl": map[string]any{"offset": int64(-3)},
			"tls":      map[string]any{"disorder": true},
			"udp":      map[string]any{"fake-preflight": int64(4)},
		})
		require.NoError(t, err)
		want := DefaultConfig().Desync.FakeTTL
		want.Offset = -3
		assert.Equal(t, want, o.FakeTTL)
		assert.True(t, o.TLS.Disorder)
		assert.Equal(t, uint8(4), o.UDP.FakePreflight)
	})

	t.Run("reads the quic table and safe-sni", func(t *testing.T) {
		o := DefaultConfig().Desync
		require.NoError(t, o.UnmarshalTOML(map[string]any{
			"quic":     map[string]any{"mode": "drop"},
			"safe-sni": "example.org",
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
			"not a table":             "x",
			"tls is not a table":      map[string]any{"tls": int64(1)},
			"udp is not a table":      map[string]any{"udp": int64(1)},
			"quic is not a table":     map[string]any{"quic": int64(1)},
			"invalid quic mode":       map[string]any{"quic": map[string]any{"mode": "x"}},
			"safe-sni is an IP":       map[string]any{"safe-sni": "1.1.1.1"},
			"safe-sni is empty":       map[string]any{"safe-sni": ""},
			"fake-ttl is not a table": map[string]any{"fake-ttl": int64(1)},
			"invalid fake ttl": map[string]any{
				"fake-ttl": map[string]any{"max": int64(0)},
			},
		} {
			o := DefaultConfig().Desync
			assert.Error(t, o.UnmarshalTOML(in), name)
		}
		o := DefaultConfig().Desync
		assert.EqualError(t, o.UnmarshalTOML(1), "'desync' must be table type")
	})
}
