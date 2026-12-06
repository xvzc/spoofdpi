package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSearchTomlFile(t *testing.T) {
	tcs := []struct {
		name       string
		customDir  string
		lookupDirs []string
		setup      func(t *testing.T) (string, []string)
		assert     func(t *testing.T, path string, err error)
	}{
		{
			name:      "custom dir exists",
			customDir: "custom.toml",
			setup: func(t *testing.T) (string, []string) {
				tmpDir := t.TempDir()
				path := filepath.Join(tmpDir, "custom.toml")
				err := os.WriteFile(path, []byte{}, 0o644)
				assert.NoError(t, err)
				return path, nil
			},
			assert: func(t *testing.T, path string, err error) {
				assert.NoError(t, err)
				assert.NotEmpty(t, path)
			},
		},
		{
			name:      "custom dir not found",
			customDir: "nonexistent.toml",
			setup: func(t *testing.T) (string, []string) {
				return "nonexistent.toml", nil
			},
			assert: func(t *testing.T, path string, err error) {
				assert.Error(t, err)
				assert.Empty(t, path)
			},
		},
		{
			name: "found in lookup dirs",
			setup: func(t *testing.T) (string, []string) {
				tmpDir := t.TempDir()
				path := filepath.Join(tmpDir, "lookup.toml")
				err := os.WriteFile(path, []byte{}, 0o644)
				assert.NoError(t, err)
				return "", []string{"nonexistent", path}
			},
			assert: func(t *testing.T, path string, err error) {
				assert.NoError(t, err)
				assert.NotEmpty(t, path)
			},
		},
		{
			name: "not found in lookup dirs",
			setup: func(t *testing.T) (string, []string) {
				return "", []string{"nonexistent"}
			},
			assert: func(t *testing.T, path string, err error) {
				assert.NoError(t, err)
				assert.Empty(t, path)
			},
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			customDir, lookupDirs := tc.setup(t)
			path, err := searchTomlFile(customDir, lookupDirs)
			tc.assert(t, path, err)
		})
	}
}

func TestFindFrom(t *testing.T) {
	tcs := []struct {
		name      string
		data      map[string]any
		key       string
		parser    func(any) (uint8, error)
		errPtrVal error
		assert    func(t *testing.T, val *uint8, err error)
	}{
		{
			name:   "valid value",
			data:   map[string]any{"key": int64(10)},
			key:    "key",
			parser: parseIntFn[uint8](checkUint8),
			assert: func(t *testing.T, val *uint8, err error) {
				assert.NoError(t, err)
				assert.NotNil(t, val)
				assert.Equal(t, uint8(10), *val)
			},
		},
		{
			name:   "missing key",
			data:   map[string]any{},
			key:    "key",
			parser: parseIntFn[uint8](checkUint8),
			assert: func(t *testing.T, val *uint8, err error) {
				assert.NoError(t, err)
				assert.Nil(t, val)
			},
		},
		{
			name:   "invalid type",
			data:   map[string]any{"key": "string"},
			key:    "key",
			parser: parseIntFn[uint8](checkUint8),
			assert: func(t *testing.T, val *uint8, err error) {
				assert.Error(t, err)
				assert.Nil(t, val)
			},
		},
		{
			name: "validation error",
			data: map[string]any{"key": int64(10)},
			key:  "key",
			parser: func(v any) (uint8, error) {
				return 0, errors.New("validation failed")
			},
			assert: func(t *testing.T, val *uint8, err error) {
				assert.Error(t, err)
				assert.Nil(t, val)
			},
		},
		{
			name:      "existing error",
			data:      map[string]any{"key": int64(10)},
			key:       "key",
			parser:    parseIntFn[uint8](checkUint8),
			errPtrVal: errors.New("existing error"),
			assert: func(t *testing.T, val *uint8, err error) {
				assert.Error(t, err)
				assert.Nil(t, val)
			},
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var err error
			if tc.errPtrVal != nil {
				err = tc.errPtrVal
			}
			val := findFrom(tc.data, tc.key, tc.parser, &err)
			tc.assert(t, val, err)
		})
	}
}

// Dummy struct for testing findStructFrom and findStructSliceFrom
type testStruct struct {
	Val int `toml:"val"`
}

func (ts *testStruct) UnmarshalTOML(data any) error {
	m, ok := data.(map[string]any)
	if !ok {
		return fmt.Errorf("invalid type")
	}
	if v, ok := m["val"].(int64); ok {
		ts.Val = int(v)
		return nil
	}
	if v, ok := m["val"].(int); ok {
		ts.Val = v
		return nil
	}
	return fmt.Errorf("invalid val field")
}

func TestFindStructFrom(t *testing.T) {
	tcs := []struct {
		name      string
		data      map[string]any
		key       string
		errPtrVal error
		assert    func(t *testing.T, val *testStruct, err error)
	}{
		{
			name: "valid struct",
			data: map[string]any{"key": map[string]any{"val": 10}},
			key:  "key",
			assert: func(t *testing.T, val *testStruct, err error) {
				assert.NoError(t, err)
				assert.NotNil(t, val)
				assert.Equal(t, 10, val.Val)
			},
		},
		{
			name: "missing key",
			data: map[string]any{},
			key:  "key",
			assert: func(t *testing.T, val *testStruct, err error) {
				assert.NoError(t, err)
				assert.Nil(t, val)
			},
		},
		{
			name: "unmarshal error",
			data: map[string]any{"key": map[string]any{"val": "invalid"}},
			key:  "key",
			assert: func(t *testing.T, val *testStruct, err error) {
				assert.Error(t, err)
				assert.Nil(t, val)
			},
		},
		{
			name:      "existing error",
			data:      map[string]any{"key": map[string]any{"val": 10}},
			key:       "key",
			errPtrVal: errors.New("existing"),
			assert: func(t *testing.T, val *testStruct, err error) {
				assert.Error(t, err)
				assert.Nil(t, val)
			},
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var err error
			if tc.errPtrVal != nil {
				err = tc.errPtrVal
			}
			val := findStructFrom[testStruct](tc.data, tc.key, &err)
			tc.assert(t, val, err)
		})
	}
}

func TestFindStructSliceFrom(t *testing.T) {
	tcs := []struct {
		name      string
		data      map[string]any
		key       string
		errPtrVal error
		assert    func(t *testing.T, list []testStruct, err error)
	}{
		{
			name: "valid list []any",
			data: map[string]any{
				"key": []any{
					map[string]any{"val": 1},
					map[string]any{"val": 2},
				},
			},
			key: "key",
			assert: func(t *testing.T, list []testStruct, err error) {
				assert.NoError(t, err)
				assert.Len(t, list, 2)
				assert.Equal(t, 1, list[0].Val)
				assert.Equal(t, 2, list[1].Val)
			},
		},
		{
			name: "valid list []map[string]any",
			data: map[string]any{
				"key": []map[string]any{
					{"val": 1},
					{"val": 2},
				},
			},
			key: "key",
			assert: func(t *testing.T, list []testStruct, err error) {
				assert.NoError(t, err)
				assert.Len(t, list, 2)
				assert.Equal(t, 1, list[0].Val)
				assert.Equal(t, 2, list[1].Val)
			},
		},
		{
			name: "missing key",
			data: map[string]any{},
			key:  "key",
			assert: func(t *testing.T, list []testStruct, err error) {
				assert.NoError(t, err)
				assert.Nil(t, list)
			},
		},
		{
			name: "invalid list type",
			data: map[string]any{"key": 1},
			key:  "key",
			assert: func(t *testing.T, list []testStruct, err error) {
				assert.Error(t, err)
				assert.Nil(t, list)
			},
		},
		{
			name: "item unmarshal error",
			data: map[string]any{
				"key": []any{
					map[string]any{"val": "invalid"},
				},
			},
			key: "key",
			assert: func(t *testing.T, list []testStruct, err error) {
				assert.Error(t, err)
				assert.Nil(t, list)
			},
		},
		{
			name:      "existing error",
			data:      map[string]any{"key": []any{}},
			key:       "key",
			errPtrVal: errors.New("existing"),
			assert: func(t *testing.T, list []testStruct, err error) {
				assert.Error(t, err)
				assert.Nil(t, list)
			},
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var err error
			if tc.errPtrVal != nil {
				err = tc.errPtrVal
			}
			list := findStructSliceFrom[testStruct](tc.data, tc.key, &err)
			tc.assert(t, list, err)
		})
	}
}

func TestFindSliceFrom(t *testing.T) {
	tcs := []struct {
		name      string
		data      map[string]any
		key       string
		errPtrVal error
		assert    func(t *testing.T, list []uint16, err error)
	}{
		{
			name: "valid list []any",
			data: map[string]any{"key": []any{int64(1), int64(2), int64(3)}},
			key:  "key",
			assert: func(t *testing.T, list []uint16, err error) {
				assert.NoError(t, err)
				assert.Equal(t, []uint16{1, 2, 3}, list)
			},
		},
		{
			name: "valid list []T",
			data: map[string]any{"key": []any{int64(1), int64(2), int64(3)}},
			key:  "key",
			assert: func(t *testing.T, list []uint16, err error) {
				assert.NoError(t, err)
				assert.Equal(t, []uint16{1, 2, 3}, list)
			},
		},
		{
			name: "missing key",
			data: map[string]any{},
			key:  "key",
			assert: func(t *testing.T, list []uint16, err error) {
				assert.NoError(t, err)
				assert.Nil(t, list)
			},
		},
		{
			name: "invalid type",
			data: map[string]any{"key": 1},
			key:  "key",
			assert: func(t *testing.T, list []uint16, err error) {
				assert.Error(t, err)
				assert.Nil(t, list)
			},
		},
		{
			name: "convert error",
			data: map[string]any{"key": []any{"string"}},
			key:  "key",
			assert: func(t *testing.T, list []uint16, err error) {
				assert.Error(t, err)
				assert.Nil(t, list)
			},
		},
		{
			name:      "existing error",
			data:      map[string]any{"key": []any{1}},
			key:       "key",
			errPtrVal: errors.New("existing"),
			assert: func(t *testing.T, list []uint16, err error) {
				assert.Error(t, err)
				assert.Nil(t, list)
			},
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var err error
			if tc.errPtrVal != nil {
				err = tc.errPtrVal
			}
			list := findSliceFrom(tc.data, tc.key, parseIntFn[uint16](checkUint16), &err)
			tc.assert(t, list, err)
		})
	}
}

func TestFromTomlFile(t *testing.T) {
	t.Run("full valid config", func(t *testing.T) {
		tomlContent := `
				[app]
				log-level = "debug"
				no-tui = true
				auto-configure-network = true
				mode = "socks5"
				listen-addr = "127.0.0.1:8080"
			[connection]
				tcp-timeout = 1000
				udp-idle-timeout = 1000

			[desync.fake-ttl]
				default = 100

			[dns]
				addr = "8.8.8.8:53"
				cache = true
				mode = "https"
				https-url = "https://1.1.1.1/dns-query"
				qtype = "ipv4"
				timeout = 1000

			[desync.tls]
				disorder = true
				fake-preflight = 5
				fake-preflight-data = [0x01, 0x02, 0x03]
				split-mode = "chunk:20"
				skip = true

			[[rules]]
				name = "test-rule"
				priority = 100
				match = {
					domains = ["example.com"],
					cidrs = ["192.168.1.0/24"]
				}
				dns = {
					mode = "udp",
					addr = "8.8.4.4:53",
					https-url = "https://8.8.8.8/dns-query",
					qtype = "ipv6",
					block = true,
					cache = false,
				}
				desync.tls = {
					disorder = false,
					fake-preflight = 2,
					fake-preflight-data = [0xAA, 0xBB],
					split-mode = "chunk:10",
					skip = true,
				}
		`
		tmpDir := t.TempDir()
		configPath := filepath.Join(tmpDir, "config.toml")

		err := os.WriteFile(configPath, []byte(tomlContent), 0o644)
		assert.NoError(t, err)

		cfg := DefaultConfig()
		m, err := fromTomlFile(configPath, cfg)
		assert.NoError(t, err)
		assert.NotNil(t, cfg)

		if cfg == nil {
			return
		}

		// Finalize fills in cross-field defaults; rule resolution is
		// handled separately below via resolveRules.
		assert.NoError(t, cfg.Finalize())

		assert.Equal(t, "127.0.0.1:8080", cfg.App.ListenAddr.String())
		assert.Equal(t, time.Duration(1000*time.Millisecond), cfg.DNS.Timeout)
		assert.Equal(t, time.Duration(1000*time.Millisecond), cfg.Conn.TCPTimeout)
		assert.Equal(
			t,
			time.Duration(1000*time.Millisecond),
			cfg.Conn.UDPIdleTimeout,
		)
		assert.Equal(t, zerolog.DebugLevel, cfg.App.LogLevel)
		assert.True(t, cfg.App.NoTUI)
		assert.True(t, cfg.App.AutoConfigureNetwork)
		assert.Equal(t, AppModeSOCKS5, cfg.App.Mode)
		assert.Equal(t, "8.8.8.8:53", cfg.DNS.Addr.String())
		assert.Equal(t, DNSModeHTTPS, cfg.DNS.Mode)
		assert.Equal(t, "https://1.1.1.1/dns-query", cfg.DNS.HTTPSURL)
		assert.Equal(t, uint8(100), cfg.Desync.FakeTTL.Default)
		assert.True(t, cfg.Desync.TLS.Disorder)
		assert.Equal(t, uint8(5), cfg.Desync.TLS.FakePreflight)
		assert.Equal(t, []byte{0x01, 0x02, 0x03}, cfg.Desync.TLS.FakePreflightData)
		assert.Equal(t, HTTPSSplitModeChunk, cfg.Desync.TLS.SplitMode)
		assert.Equal(t, uint8(20), cfg.Desync.TLS.ChunkSize)
		assert.True(t, cfg.Desync.TLS.Skip)

		// Resolve rules on top of the finalized base RuntimeConfig.
		rules, err := resolveRules(rulesFromMap(m), cfg.RuntimeConfig)
		assert.NoError(t, err)
		assert.Len(t, rules, 1)

		rule := rules[0]

		assert.Equal(t, "test-rule", rule.Name)
		assert.Equal(t, uint16(100), rule.Priority)

		assert.Equal(t, "example.com", rule.Match.Domains[0])
		assert.Equal(t, "192.168.1.0/24", rule.Match.CIDRs[0])

		assert.Equal(t, DNSModeUDP, rule.Config.DNS.Mode)
		assert.Equal(t, "8.8.4.4:53", rule.Config.DNS.Addr.String())
		assert.Equal(t, "https://8.8.8.8/dns-query", rule.Config.DNS.HTTPSURL)

		assert.False(t, rule.Config.Desync.TLS.Disorder)
		assert.Equal(t, uint8(2), rule.Config.Desync.TLS.FakePreflight)
		assert.Equal(t, []byte{0xAA, 0xBB}, rule.Config.Desync.TLS.FakePreflightData)
		assert.Equal(t, HTTPSSplitModeChunk, rule.Config.Desync.TLS.SplitMode)
		assert.Equal(t, uint8(10), rule.Config.Desync.TLS.ChunkSize)
		assert.True(t, rule.Config.Desync.TLS.Skip)
	})
}

func TestTomlKeyPaths(t *testing.T) {
	tcs := []struct {
		name   string
		toml   string
		expect map[string]bool
	}{
		{
			name:   "header tables",
			toml:   "[desync.quic]\nmode = \"drop\"\n[app]\nno-tui = true\n",
			expect: map[string]bool{"desync.quic.mode": true, "app.no-tui": true},
		},
		{
			name:   "inline tables",
			toml:   "desync = { quic = { mode = \"drop\" } }\napp = { no-tui = true }\n",
			expect: map[string]bool{"desync.quic.mode": true, "app.no-tui": true},
		},
		{
			name:   "dotted keys",
			toml:   "desync.quic.mode = \"drop\"\napp.no-tui = true\n",
			expect: map[string]bool{"desync.quic.mode": true, "app.no-tui": true},
		},
		{
			name:   "an empty table sets nothing",
			toml:   "[desync.quic]\n",
			expect: map[string]bool{},
		},
		{
			name: "arrays are keys",
			toml: `
[desync.tls]
fake-preflight-data = [0x16]
custom-split = [{ from = "head", at = 1 }]
`,
			expect: map[string]bool{
				"desync.tls.fake-preflight-data": true,
				"desync.tls.custom-split":        true,
			},
		},
		{
			name:   "rules are left out",
			toml:   "[[rules]]\ndesync.safe-sni = \"a.example\"\n",
			expect: map[string]bool{},
		},
		{
			name: "rule arrays of the sections are left out",
			toml: `
desync.udp.rules = [{ skip = true }]
[dns]
mode = "https"
[[dns.rules]]
mode = "udp"
[[connection.rules]]
tcp-timeout = 100
[[desync.tls.rules]]
safe-sni = "a.example"
[[desync.quic.rules]]
mode = "drop"
`,
			expect: map[string]bool{"dns.mode": true},
		},
		{
			name: "deprecated tables give their new paths",
			toml: `
[https]
fake-count = 1
[udp]
skip = true
[connection]
default-fake-ttl = 5
tcp-timeout = 100
`,
			expect: map[string]bool{
				"desync.tls.fake-preflight": true,
				"desync.udp.skip":           true,
				"desync.fake-ttl.default":   true,
				"connection.tcp-timeout":    true,
			},
		},
		{
			name: "ignored deprecated keys give no path",
			toml: `
block = true
[app]
gateway = "192.0.2.1"
[dns]
qtype = "ipv4"
cache = true
[desync.tls]
chunk-size = 10
`,
			expect: map[string]bool{},
		},
		{
			name:   "ignored deprecated key in a deprecated table",
			toml:   "[https]\nchunk-size = 10\n",
			expect: map[string]bool{},
		},
		{
			name: "renamed keys give their new paths",
			toml: `
[desync.tls]
fake-packet = [0x16]
custom-segments = [{ from = "head", at = 1 }]
[desync.udp]
fake-count = 1
`,
			expect: map[string]bool{
				"desync.tls.fake-preflight-data": true,
				"desync.tls.custom-split":        true,
				"desync.udp.fake-preflight":      true,
			},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var m map[string]any
			_, err := toml.Decode(tc.toml, &m)
			require.NoError(t, err)
			desync, _ := legacyDesyncTable(m, true)

			assert.Equal(t, tc.expect, tomlKeyPaths(m, desync))
		})
	}
}
