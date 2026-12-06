package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLegacyDesyncTable(t *testing.T) {
	tls := map[string]any{"disorder": true}
	udp := map[string]any{"skip": true}

	tcs := []struct {
		name      string
		in        map[string]any
		topLevel  bool
		wantOK    bool
		wantTable any
		wantWarns []string
	}{
		{
			name:     "nothing set",
			in:       map[string]any{"dns": map[string]any{}},
			topLevel: true,
		},
		{
			name:      "desync alone is returned as is",
			in:        map[string]any{"desync": map[string]any{"tls": tls}},
			topLevel:  true,
			wantOK:    true,
			wantTable: map[string]any{"tls": tls},
		},
		{
			name:      "desync of the wrong type is passed on",
			in:        map[string]any{"desync": int64(1)},
			topLevel:  true,
			wantOK:    true,
			wantTable: int64(1),
		},
		{
			name:      "https alone, top level",
			in:        map[string]any{"https": tls},
			topLevel:  true,
			wantOK:    true,
			wantTable: map[string]any{"tls": tls},
			wantWarns: []string{"'[https]' is deprecated; rename to '[desync.tls]'"},
		},
		{
			name:      "https alone, rule",
			in:        map[string]any{"https": tls},
			wantOK:    true,
			wantTable: map[string]any{"tls": tls},
			wantWarns: []string{"'https' is deprecated; rename to 'desync.tls'"},
		},
		{
			name: "https next to desync.tls rules only",
			in: map[string]any{
				"https":  tls,
				"desync": map[string]any{"tls": map[string]any{"rules": []map[string]any{{}}}},
			},
			topLevel: true,
			wantOK:   true,
			wantTable: map[string]any{
				"tls": map[string]any{"disorder": true, "rules": []map[string]any{{}}},
			},
			wantWarns: []string{"'[https]' is deprecated; rename to '[desync.tls]'"},
		},
		{
			name: "https next to desync.tls with an option and rules",
			in: map[string]any{
				"https": tls,
				"desync": map[string]any{"tls": map[string]any{
					"skip": true, "rules": []map[string]any{{}},
				}},
			},
			topLevel: true,
			wantOK:   true,
			wantTable: map[string]any{"tls": map[string]any{
				"skip": true, "rules": []map[string]any{{}},
			}},
			wantWarns: []string{"'[https]' is ignored because '[desync.tls]' is set"},
		},
		{
			name: "udp next to desync.udp rules only",
			in: map[string]any{
				"udp":    udp,
				"desync": map[string]any{"udp": map[string]any{"rules": []any{}}},
			},
			topLevel: true,
			wantOK:   true,
			wantTable: map[string]any{
				"udp": map[string]any{"skip": true, "rules": []any{}},
			},
			wantWarns: []string{"'[udp]' is deprecated; rename to '[desync.udp]'"},
		},
		{
			name:      "udp alone, top level",
			in:        map[string]any{"udp": udp},
			topLevel:  true,
			wantOK:    true,
			wantTable: map[string]any{"udp": udp},
			wantWarns: []string{"'[udp]' is deprecated; rename to '[desync.udp]'"},
		},
		{
			name:      "udp alone, rule",
			in:        map[string]any{"udp": udp},
			wantOK:    true,
			wantTable: map[string]any{"udp": udp},
			wantWarns: []string{"'udp' is deprecated; rename to 'desync.udp'"},
		},
		{
			name: "default-fake-ttl alone, top level",
			in: map[string]any{
				"connection": map[string]any{
					"default-fake-ttl": int64(9),
					"tcp-timeout":      int64(1),
				},
			},
			topLevel: true,
			wantOK:   true,
			wantTable: map[string]any{
				"fake-ttl": map[string]any{"default": int64(8)},
			},
			wantWarns: []string{
				"'connection.default-fake-ttl' is deprecated; " +
					"set '[desync.fake-ttl] default = 8', the TTL it gave",
			},
		},
		{
			name: "default-fake-ttl alone, rule",
			in: map[string]any{
				"connection": map[string]any{"default-fake-ttl": int64(9)},
			},
			wantOK: true,
			wantTable: map[string]any{
				"fake-ttl": map[string]any{"default": int64(8)},
			},
			wantWarns: []string{
				"'connection.default-fake-ttl' is deprecated; " +
					"set 'desync.fake-ttl.default = 8', the TTL it gave",
			},
		},
		{
			name: "default-fake-ttl joins the other fake-ttl keys",
			in: map[string]any{
				"connection": map[string]any{"default-fake-ttl": int64(9)},
				"desync": map[string]any{
					"fake-ttl": map[string]any{"offset": int64(-2)},
				},
			},
			topLevel: true,
			wantOK:   true,
			wantTable: map[string]any{
				"fake-ttl": map[string]any{"default": int64(8), "offset": int64(-2)},
			},
			wantWarns: []string{
				"'connection.default-fake-ttl' is deprecated; " +
					"set '[desync.fake-ttl] default = 8', the TTL it gave",
			},
		},
		{
			name: "default-fake-ttl that is not a hop count is renamed as is",
			in: map[string]any{
				"connection": map[string]any{"default-fake-ttl": "x"},
			},
			topLevel: true,
			wantOK:   true,
			wantTable: map[string]any{
				"fake-ttl": map[string]any{"default": "x"},
			},
			wantWarns: []string{
				"'connection.default-fake-ttl' is deprecated; " +
					"rename to '[desync.fake-ttl] default'",
			},
		},
		{
			name: "fake-ttl of the wrong type is passed on",
			in: map[string]any{
				"connection": map[string]any{"default-fake-ttl": int64(9)},
				"desync":     map[string]any{"fake-ttl": int64(1)},
			},
			topLevel:  true,
			wantOK:    true,
			wantTable: map[string]any{"fake-ttl": int64(1)},
		},
		{
			name: "connection without default-fake-ttl",
			in: map[string]any{
				"connection": map[string]any{"tcp-timeout": int64(1)},
			},
			topLevel: true,
		},
		{
			name:     "connection of the wrong type is left to ConnOptions",
			in:       map[string]any{"connection": int64(1)},
			topLevel: true,
		},
		{
			name: "new names win",
			in: map[string]any{
				"https": map[string]any{"disorder": false},
				"udp":   map[string]any{"skip": false},
				"connection": map[string]any{
					"default-fake-ttl": int64(9),
				},
				"desync": map[string]any{
					"tls":      tls,
					"udp":      udp,
					"fake-ttl": map[string]any{"default": int64(5)},
				},
			},
			wantOK: true,
			wantTable: map[string]any{
				"tls":      tls,
				"udp":      udp,
				"fake-ttl": map[string]any{"default": int64(5)},
			},
			wantWarns: []string{
				"'https' is ignored because 'desync.tls' is set",
				"'udp' is ignored because 'desync.udp' is set",
				"'connection.default-fake-ttl' is ignored because 'desync.fake-ttl.default' is set",
			},
		},
		{
			name: "desync without tls does not hide https",
			in: map[string]any{
				"https":  tls,
				"desync": map[string]any{"fake-ttl": map[string]any{"offset": int64(-2)}},
			},
			topLevel: true,
			wantOK:   true,
			wantTable: map[string]any{
				"tls":      tls,
				"fake-ttl": map[string]any{"offset": int64(-2)},
			},
			wantWarns: []string{"'[https]' is deprecated; rename to '[desync.tls]'"},
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			warnMu.Lock()
			WarnMsgs = nil
			warnMu.Unlock()
			t.Cleanup(func() {
				warnMu.Lock()
				WarnMsgs = nil
				warnMu.Unlock()
			})

			got, ok := legacyDesyncTable(tc.in, tc.topLevel)

			require.Equal(t, tc.wantOK, ok)
			if tc.wantOK {
				assert.Equal(t, tc.wantTable, got)
			}
			assert.ElementsMatch(t, tc.wantWarns, WarnMsgs)
		})
	}

	t.Run("deprecated tables load next to rule arrays", func(t *testing.T) {
		cfg, warns := runWithTOML(t, `
[https]
fake-preflight = 5
[udp]
fake-preflight = 2
[[desync.tls.rules]]
match = { domains = ["a.example"] }
[[desync.udp.rules]]
match = { domains = ["a.example"] }
`)
		assert.Equal(t, uint8(5), cfg.Desync.TLS.FakePreflight)
		assert.Equal(t, uint8(2), cfg.Desync.UDP.FakePreflight)
		require.Len(t, cfg.RuleSets.TLS, 1)
		require.Len(t, cfg.RuleSets.UDP, 1)
		assert.Equal(t, uint8(5), cfg.RuleSets.TLS[0].Settings.TLS.FakePreflight)
		assert.Equal(t, uint8(2), cfg.RuleSets.UDP[0].Settings.UDP.FakePreflight)
		assert.True(t, cfg.IsSet("desync.tls.fake-preflight"))
		assert.Contains(t, warns, "'[https]' is deprecated; rename to '[desync.tls]'")
		assert.Contains(t, warns, "'[udp]' is deprecated; rename to '[desync.udp]'")
		for _, w := range warns {
			assert.NotContains(t, w, "is ignored because")
		}
	})

	t.Run("does not modify its input", func(t *testing.T) {
		in := map[string]any{
			"https":      tls,
			"connection": map[string]any{"default-fake-ttl": int64(9)},
			"desync": map[string]any{
				"fake-ttl": map[string]any{"offset": int64(-2)},
				"tls":      map[string]any{"rules": []any{}},
			},
		}
		want := map[string]any{
			"https":      map[string]any{"disorder": true},
			"connection": map[string]any{"default-fake-ttl": int64(9)},
			"desync": map[string]any{
				"fake-ttl": map[string]any{"offset": int64(-2)},
				"tls":      map[string]any{"rules": []any{}},
			},
		}

		legacyDesyncTable(in, true)

		assert.Equal(t, want, in)
	})
}

func TestLegacyFakeTTLDefault(t *testing.T) {
	for n, want := range map[int64]int64{1: 1, 2: 1, 3: 2, 8: 7, 64: 63, 255: 254} {
		assert.Equal(t, want, legacyFakeTTLDefault(n), "N=%d", n)
	}
}

// TestLegacyKeyPaths checks each deprecated TOML key against the key that
// replaces it: loading 'old = value' gives the same Config as 'new = value',
// marked paths included, both globally and in a rule. A key that is ignored
// gives the same Config as no key at all. This keeps legacyKeyPaths in step
// with the fallbacks that read the old keys.
func TestLegacyKeyPaths(t *testing.T) {
	tcs := []struct {
		old string
		new string // "" for a key that is ignored
	}{
		{"desync.tls.fake-count = 3", "desync.tls.fake-preflight = 3"},
		{"desync.tls.fake-packet = [0x16]", "desync.tls.fake-preflight-data = [0x16]"},
		{
			`desync.tls.custom-segments = [{ from = "head", at = 1 }]`,
			`desync.tls.custom-split = [{ from = "head", at = 1 }]`,
		},
		{"desync.udp.fake-count = 2", "desync.udp.fake-preflight = 2"},
		{"desync.udp.fake-packet = [0x01]", "desync.udp.fake-preflight-data = [0x01]"},
		{`https.split-mode = "chunk"`, `desync.tls.split-mode = "chunk"`},
		{"https.fake-count = 3", "desync.tls.fake-preflight = 3"},
		{"https.fake-packet = [0x16]", "desync.tls.fake-preflight-data = [0x16]"},
		{"udp.skip = true", "desync.udp.skip = true"},
		{"udp.fake-count = 2", "desync.udp.fake-preflight = 2"},
		// The hop count 5 gives the TTL 4.
		{"connection.default-fake-ttl = 5", "desync.fake-ttl.default = 4"},
		{"desync.tls.chunk-size = 10", ""},
		{"https.chunk-size = 10", ""},
		{"dns.qtype = \"ipv4\"", ""},
		{"dns.cache = true", ""},
	}
	const rule = "[[rules]]\nmatch = { domains = [\"a.example\"] }\n"
	for _, tc := range tcs {
		t.Run(tc.old, func(t *testing.T) {
			fromOld, _ := runWithTOML(t, tc.old+"\n")
			fromNew, _ := runWithTOML(t, tc.new+"\n")
			assert.Equal(t, fromNew, fromOld)
		})
		t.Run("rule "+tc.old, func(t *testing.T) {
			fromOld, _ := runWithTOML(t, rule+tc.old+"\n")
			fromNew, _ := runWithTOML(t, rule+tc.new+"\n")
			assert.Equal(t, fromNew, fromOld)
		})
	}

	// These keys are read in one scope only.
	t.Run("app.gateway", func(t *testing.T) {
		fromOld, _ := runWithTOML(t, "app.gateway = \"192.0.2.1\"\n")
		fromNone, _ := runWithTOML(t, "\n")
		assert.Equal(t, fromNone, fromOld)
	})
	t.Run("rule block", func(t *testing.T) {
		fromOld, _ := runWithTOML(t, rule+"block = true\n")
		fromNone, _ := runWithTOML(t, rule)
		assert.Equal(t, fromNone, fromOld)
	})
}
