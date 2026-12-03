package config

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func writeTOML(t *testing.T, dir, content string) string {
	t.Helper()
	p := filepath.Join(dir, "spoofdpi.toml")
	require.NoError(t, os.WriteFile(p, []byte(content), 0o644))
	return p
}

func TestLoadDNS_explicitPathDecodesOnlyDNS(t *testing.T) {
	// The [desync] and [[rules]] values are invalid; LoadDNS must not
	// look at them.
	p := writeTOML(t, t.TempDir(), `
[connection]
    tcp-timeout = "not a number"

[dns]
    mode = "https"
    https-url = "https://1.1.1.1/dns-query"
    timeout = 1500

[desync.tls]
    split-mode = "bogus"

[[rules]]
    priority = -1
    match = { domains = ["bad domain!"] }
`)

	opts, used, err := LoadDNS(p)
	require.NoError(t, err)
	assert.Equal(t, p, used)

	want := DefaultConfig().DNS
	want.Mode = DNSModeHTTPS
	want.HTTPSURL = "https://1.1.1.1/dns-query"
	want.Timeout = 1500 * time.Millisecond
	assert.Equal(t, want, opts)
}

func TestLoadDNS_noDNSSectionKeepsDefaults(t *testing.T) {
	p := writeTOML(t, t.TempDir(), `
[app]
    mode = "socks5"
`)

	opts, used, err := LoadDNS(p)
	require.NoError(t, err)
	assert.Equal(t, p, used)
	assert.Equal(t, DefaultConfig().DNS, opts)
}

func TestLoadDNS_invalidDNSValueIsError(t *testing.T) {
	tcs := []struct {
		name    string
		content string
	}{
		{"bad mode", "[dns]\nmode = \"tcp\"\n"},
		{"bad addr", "[dns]\naddr = \"nope\"\n"},
		{"timeout out of range", "[dns]\ntimeout = 70000\n"},
		{"timeout zero", "[dns]\ntimeout = 0\n"},
		{"dns not a table", "dns = 1\n"},
		{"toml syntax error", "[dns\n"},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			p := writeTOML(t, t.TempDir(), tc.content)
			_, _, err := LoadDNS(p)
			require.Error(t, err)
			assert.Contains(t, err.Error(), p)
		})
	}
}

func TestLoadDNS_missingExplicitPathIsError(t *testing.T) {
	_, _, err := LoadDNS(filepath.Join(t.TempDir(), "missing.toml"))
	assert.Error(t, err)
}

func TestLoadDNS_searchesDefaultLocations(t *testing.T) {
	if _, err := os.Stat("/etc/spoofdpi.toml"); err == nil {
		t.Skip("/etc/spoofdpi.toml exists and takes precedence")
	}

	xdg := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(xdg, "spoofdpi"), 0o755))
	p := writeTOML(t, filepath.Join(xdg, "spoofdpi"), "[dns]\nmode = \"system\"\n")
	t.Setenv("XDG_CONFIG_HOME", xdg)

	opts, used, err := LoadDNS("")
	require.NoError(t, err)
	assert.Equal(t, p, used)
	assert.Equal(t, DNSModeSystem, opts.Mode)
}

func TestResolveRules_dnsTimeout(t *testing.T) {
	base := DefaultConfig().RuntimeConfig
	base.DNS.Timeout = 2000 * time.Millisecond

	raw := []map[string]any{
		{"dns": map[string]any{"timeout": int64(1500)}},
		{"dns": map[string]any{"mode": "https"}},
	}

	rules, err := resolveRules(raw, base)
	require.NoError(t, err)
	require.Len(t, rules, 2)
	assert.Equal(t, 1500*time.Millisecond, rules[0].Config.DNS.Timeout)
	assert.Equal(
		t, 2000*time.Millisecond, rules[1].Config.DNS.Timeout,
		"rule inherits the timeout from base",
	)
}

func TestResolveRules_connTimeoutRange(t *testing.T) {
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
	keys := map[string]func(RuntimeConfig) time.Duration{
		"tcp-timeout":      func(c RuntimeConfig) time.Duration { return c.Conn.TCPTimeout },
		"udp-idle-timeout": func(c RuntimeConfig) time.Duration { return c.Conn.UDPIdleTimeout },
	}
	for key, get := range keys {
		for _, tc := range tcs {
			t.Run(fmt.Sprintf("%s=%d", key, tc.value), func(t *testing.T) {
				raw := []map[string]any{
					{"connection": map[string]any{key: tc.value}},
				}

				rules, err := resolveRules(raw, DefaultConfig().RuntimeConfig)
				if tc.wantErr != "" {
					assert.ErrorContains(t, err, tc.wantErr)
					return
				}
				require.NoError(t, err)
				require.Len(t, rules, 1)
				assert.Equal(t, tc.want, get(rules[0].Config))
			})
		}
	}
}

func TestLoad_configNotFoundWarning(t *testing.T) {
	t.Setenv("SPOOFDPI_CONFIG", "")
	// determineRealHome takes the home from the user database, not $HOME,
	// and prefers SUDO_USER's; nobody's home has no spoofdpi config.
	t.Setenv("SUDO_USER", "nobody")
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())

	run := func(t *testing.T, args ...string) []string {
		t.Helper()
		WarnMsgs = nil
		t.Cleanup(func() { WarnMsgs = nil })
		cmd := CreateCommand(
			func(context.Context, string, *Config) error { return nil }, "", "", "",
		)
		require.NoError(
			t,
			cmd.Run(context.Background(), append([]string{"spoofdpi"}, args...)),
		)
		return append([]string(nil), WarnMsgs...)
	}

	t.Run("a search that finds no file warns", func(t *testing.T) {
		if p, _ := findConfigFile(""); p != "" {
			t.Skipf("%s exists and would be loaded", p)
		}
		assert.Contains(t, run(t), configNotFoundMsg)
	})

	t.Run("--clean does not search and does not warn", func(t *testing.T) {
		assert.NotContains(t, run(t, "--clean"), configNotFoundMsg)
	})
}

func TestResolveRules_inheritsFromBase(t *testing.T) {
	base := DefaultConfig().RuntimeConfig
	base.Desync.TLS.FakePreflight = 5
	base.Desync.TLS.SplitMode = HTTPSSplitModeChunk
	base.Desync.TLS.ChunkSize = 99

	raw := []map[string]any{
		{
			"name": "rule1",
			"match": map[string]any{
				"domains": []any{"example.com"},
			},
			"desync": map[string]any{
				"tls": map[string]any{
					// Only override fake-preflight; other TLS fields should
					// inherit from the base RuntimeConfig (eager-resolve at load).
					"fake-preflight": int64(2),
				},
			},
		},
	}

	rules, err := resolveRules(raw, base)
	require.NoError(t, err)
	require.Len(t, rules, 1)
	rule := rules[0]
	assert.Equal(t, "rule1", rule.Name)
	assert.Equal(
		t,
		uint8(2),
		rule.Config.Desync.TLS.FakePreflight,
		"rule overrides fake-preflight",
	)
	assert.Equal(
		t, HTTPSSplitModeChunk, rule.Config.Desync.TLS.SplitMode,
		"rule inherits split-mode from base",
	)
	assert.Equal(
		t,
		uint8(99),
		rule.Config.Desync.TLS.ChunkSize,
		"rule inherits chunk-size from base",
	)
}

// TestResolveRules_skipNotInheritedFromBase pins the rule that
// desync.tls.skip is NEVER inherited from base into a rule:
// the override starts at skip=false regardless of what the static
// config or CLI set, and only the rule's own TOML can flip it back
// on. This keeps a global desync.tls.skip=true from silently turning
// otherwise-tuned override rules into no-ops.
func TestResolveRules_skipNotInheritedFromBase(t *testing.T) {
	tcs := []struct {
		name      string
		baseSkip  bool
		ruleHTTPS map[string]any
		wantSkip  bool
	}{
		{
			name:      "base true, rule omits skip → false",
			baseSkip:  true,
			ruleHTTPS: map[string]any{"disorder": true},
			wantSkip:  false,
		},
		{
			name:      "base true, rule has no tls section → false",
			baseSkip:  true,
			ruleHTTPS: nil,
			wantSkip:  false,
		},
		{
			name:      "base true, rule explicitly skip=true → true",
			baseSkip:  true,
			ruleHTTPS: map[string]any{"skip": true},
			wantSkip:  true,
		},
		{
			name:      "base true, rule explicitly skip=false → false",
			baseSkip:  true,
			ruleHTTPS: map[string]any{"skip": false},
			wantSkip:  false,
		},
		{
			name:      "base false, rule omits skip → false",
			baseSkip:  false,
			ruleHTTPS: map[string]any{"disorder": true},
			wantSkip:  false,
		},
		{
			name:      "base false, rule explicitly skip=true → true",
			baseSkip:  false,
			ruleHTTPS: map[string]any{"skip": true},
			wantSkip:  true,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			base := DefaultConfig().RuntimeConfig
			base.Desync.TLS.Skip = tc.baseSkip

			item := map[string]any{
				"name":  "r",
				"match": map[string]any{"domains": []any{"example.com"}},
			}
			if tc.ruleHTTPS != nil {
				item["desync"] = map[string]any{"tls": tc.ruleHTTPS}
			}

			rules, err := resolveRules([]map[string]any{item}, base)
			require.NoError(t, err)
			require.Len(t, rules, 1)
			assert.Equal(t, tc.wantSkip, rules[0].Config.Desync.TLS.Skip)
		})
	}
}

// TestRulesFromMap pins that only [[rules]] is read: the removed [policy]
// table (including [[policy.overrides]]) is ignored without a warning.
func TestRulesFromMap(t *testing.T) {
	rule := map[string]any{
		"name":  "r",
		"match": map[string]any{"domains": []any{"a.com"}},
	}
	override := map[string]any{
		"name":  "old",
		"match": map[string]any{"domains": []any{"b.com"}},
	}

	tcs := []struct {
		name  string
		input map[string]any
		want  []map[string]any
	}{
		{"no rules", map[string]any{}, nil},
		{"rules", map[string]any{"rules": []map[string]any{rule}}, []map[string]any{rule}},
		{
			"policy overrides are ignored",
			map[string]any{"policy": map[string]any{"overrides": []map[string]any{override}}},
			nil,
		},
		{
			"only rules are kept alongside policy",
			map[string]any{
				"rules":  []map[string]any{rule},
				"policy": map[string]any{"overrides": []map[string]any{override}},
			},
			[]map[string]any{rule},
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			warnMu.Lock()
			WarnMsgs = nil
			warnMu.Unlock()

			assert.Equal(t, tc.want, rulesFromMap(tc.input))

			warnMu.Lock()
			assert.Empty(t, WarnMsgs)
			warnMu.Unlock()
		})
	}
}

// TestLoad_RuleInheritsFromCLIAndTOML pins the end-to-end precedence
// for fields a rule leaves unset:
// rule-set > CLI > TOML > package default. The two halves of the
// pipeline (CLI-over-TOML at base, rule-over-base) are covered
// individually by TestCreateCommand_OverrideTOML and
// TestResolveRules_inheritsFromBase, but their composition wasn't —
// so a regression that broke base→rule plumbing could slip through.
func TestLoad_RuleInheritsFromCLIAndTOML(t *testing.T) {
	tomlContent := `
[desync.tls]
    split-mode = "chunk:20"
    syn-ack-timeout = 50

[[rules]]
    name = "partial-rule"
    match = { domains = ["example.com"] }
    desync.tls = { split-mode = "chunk:50", skip = true }
`
	tmpDir := t.TempDir()
	configPath := filepath.Join(tmpDir, "spoofdpi.toml")
	require.NoError(t, os.WriteFile(configPath, []byte(tomlContent), 0o644))

	var capturedCfg *Config
	cmd := CreateCommand(
		func(_ context.Context, _ string, cfg *Config) error {
			capturedCfg = cfg
			return nil
		},
		"v0.0.0", "commit", "build",
	)

	args := []string{
		"spoofdpi",
		"--config", configPath,
		// CLI sets a key the TOML and the rule both leave alone:
		"--desync-tls-fake-preflight", "10",
	}
	require.NoError(t, cmd.Run(context.Background(), args))
	require.NotNil(t, capturedCfg)
	require.Len(t, capturedCfg.Rules, 1)

	rule := capturedCfg.Rules[0]

	// Override-set wins
	assert.Equal(
		t,
		uint8(50),
		rule.Config.Desync.TLS.ChunkSize,
		"rule overrides the chunk size",
	)
	assert.True(t, rule.Config.Desync.TLS.Skip, "rule sets skip explicitly")

	// TOML inherited (rule didn't set, CLI didn't touch)
	assert.Equal(t, 50*time.Millisecond, rule.Config.Desync.TLS.SynAckTimeout,
		"rule inherits syn-ack-timeout from static TOML")

	// CLI inherited (rule didn't set, TOML didn't set) — the key claim
	assert.Equal(t, uint8(10), rule.Config.Desync.TLS.FakePreflight,
		"rule inherits fake-preflight from CLI override")

	// Package default inherited (no one set it)
	assert.False(t, rule.Config.Desync.TLS.Disorder,
		"rule inherits disorder=false from package default")
}
