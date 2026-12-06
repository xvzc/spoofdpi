package config

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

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
	require.Len(t, capturedCfg.Rules.TLS, 1)

	rule := capturedCfg.Rules.TLS[0]

	// Override-set wins
	assert.Equal(
		t,
		uint8(50),
		rule.Settings.TLS.ChunkSize,
		"rule overrides the chunk size",
	)
	assert.True(t, rule.Settings.TLS.Skip, "rule sets skip explicitly")

	// TOML inherited (rule didn't set, CLI didn't touch)
	assert.Equal(t, 50*time.Millisecond, rule.Settings.TLS.SynAckTimeout,
		"rule inherits syn-ack-timeout from static TOML")

	// CLI inherited (rule didn't set, TOML didn't set) — the key claim
	assert.Equal(t, uint8(10), rule.Settings.TLS.FakePreflight,
		"rule inherits fake-preflight from CLI override")

	// Package default inherited (no one set it)
	assert.False(t, rule.Settings.TLS.Disorder,
		"rule inherits disorder=false from package default")
}

func TestLoad_QUICDefaults(t *testing.T) {
	cfg, warns := runWithTOML(t, "")
	assert.Equal(
		t,
		QUICOptions{Skip: false, Mode: QUICModeFake, FakePreflight: 0},
		cfg.Desync.QUIC,
	)
	assert.Equal(t, "www.google.com", cfg.Desync.SafeSNI)
	assert.False(t, cfg.IsSet("desync.safe-sni"), "picked at startup")
	assert.Empty(t, warns)
}

func TestLoad_QUICTOML(t *testing.T) {
	t.Run("sets the options", func(t *testing.T) {
		cfg, _ := runWithTOML(t, `
[desync]
safe-sni = "example.org"

[desync.quic]
skip = true
mode = "drop"
fake-preflight = 4
`)
		assert.Equal(t,
			QUICOptions{Skip: true, Mode: QUICModeDrop, FakePreflight: 4}, cfg.Desync.QUIC)
		assert.Equal(t, "example.org", cfg.Desync.SafeSNI)
	})

	t.Run("skip with drop is valid", func(t *testing.T) {
		cfg, _ := runWithTOML(t, "[desync.quic]\nskip = true\nmode = \"drop\"\n")
		assert.True(t, cfg.Desync.QUIC.Skip)
		assert.False(t, cfg.Desync.QUIC.UsesFakes())
	})

	for name, toml := range map[string]string{
		"invalid mode":       "[desync.quic]\nmode = \"block\"\n",
		"fake-preflight 256": "[desync.quic]\nfake-preflight = 256\n",
		"safe-sni IP":        "[desync]\nsafe-sni = \"192.0.2.1\"\n",
		"safe-sni empty":     "[desync]\nsafe-sni = \"\"\n",
		"safe-sni too long": "[desync]\nsafe-sni = \"" +
			strings.Repeat("a.", 127) + "\"\n",
		"safe-sni bad label":      "[desync]\nsafe-sni = \"-a.com\"\n",
		"rule invalid mode":       "[[rules]]\nmatch = { domains = [\"a.com\"] }\ndesync.quic = { mode = \"x\" }\n",
		"rule safe-sni bad label": "[[rules]]\nmatch = { domains = [\"a.com\"] }\ndesync.safe-sni = \"a_b\"\n",
	} {
		t.Run("rejects "+name, func(t *testing.T) {
			_, _, err := runCmd(t, toml)
			assert.Error(t, err)
		})
	}

	t.Run("a rule overrides desync.quic and desync.safe-sni", func(t *testing.T) {
		cfg, rules, _ := runWithLegacyRules(t, `
[desync]
safe-sni = "base.example"

[desync.quic]
mode = "drop"
fake-preflight = 1

[[rules]]
match = { domains = ["a.com"] }
desync.quic = { fake-preflight = 5 }
desync.safe-sni = "rule.example"

[[rules]]
match = { domains = ["b.com"] }
`)
		require.Len(t, rules, 2)
		assert.Equal(t, QUICOptions{Mode: QUICModeDrop, FakePreflight: 5},
			rules[0].Config.Desync.QUIC, "mode is inherited")
		assert.Equal(t, "rule.example", rules[0].Config.Desync.SafeSNI)
		assert.Equal(t, cfg.Desync.QUIC, rules[1].Config.Desync.QUIC)
		assert.Equal(t, "base.example", rules[1].Config.Desync.SafeSNI)
	})
}

func TestResolveRules_QUICSkipNotInheritedFromBase(t *testing.T) {
	base := DefaultConfig().RuntimeConfig
	base.Desync.QUIC = QUICOptions{Skip: true, Mode: QUICModeDrop, FakePreflight: 2}
	match := map[string]any{"domains": []any{"example.com"}}

	rules, err := resolveRules([]map[string]any{
		{"match": match},
		{"match": match, "desync": map[string]any{"quic": map[string]any{"skip": true}}},
	}, base)
	require.NoError(t, err)
	require.Len(t, rules, 2)
	assert.False(t, rules[0].Config.Desync.QUIC.Skip)
	assert.Equal(t, QUICModeDrop, rules[0].Config.Desync.QUIC.Mode)
	assert.True(t, rules[1].Config.Desync.QUIC.Skip, "the rule's own skip applies")
}

// udpFakesWithoutQUICMsg is the warning for UDP fakes without QUIC fakes,
// without its "rule N: " prefix.
const udpFakesWithoutQUICMsg = "QUIC flows use [desync.quic] and get no [desync.udp] fakes; " +
	"set 'desync.quic.fake-preflight' (or 'desync.quic.mode = \"drop\"')"

func TestLoad_warnsUDPFakesWithoutQUIC(t *testing.T) {
	const msg = udpFakesWithoutQUICMsg
	const rule = "[[rules]]\nmatch = { domains = [\"a.com\"] }\n"

	tcs := []struct {
		name  string
		toml  string
		args  []string
		warns []string
	}{
		{
			name:  "base udp fakes, quic unset",
			toml:  "[desync.udp]\nfake-preflight = 2\n",
			warns: []string{msg},
		},
		{
			name:  "base udp fakes by flag",
			args:  []string{"--desync-udp-fake-preflight", "2"},
			warns: []string{msg},
		},
		{
			name: "quic fake-preflight set in TOML",
			toml: "[desync.udp]\nfake-preflight = 2\n[desync.quic]\nfake-preflight = 3\n",
		},
		{
			name: "quic fake-preflight explicitly 0 in TOML",
			toml: "[desync.udp]\nfake-preflight = 2\n[desync.quic]\nfake-preflight = 0\n",
		},
		{
			name: "quic fake-preflight set by flag",
			toml: "[desync.udp]\nfake-preflight = 2\n",
			args: []string{"--desync-quic-fake-preflight", "0"},
		},
		{
			name:  "empty quic table",
			toml:  "[desync.udp]\nfake-preflight = 2\n[desync.quic]\n",
			warns: []string{msg},
		},
		{
			name: "only quic rules",
			toml: "[desync.udp]\nfake-preflight = 2\n[[desync.quic.rules]]\n" +
				"match = { domains = [\"a.com\"] }\nmode = \"drop\"\n",
			warns: []string{msg},
		},
		{
			name:  "rule with an empty quic table",
			toml:  rule + "desync.udp = { fake-preflight = 2 }\ndesync.quic = {}\n",
			warns: []string{"rule 0: " + msg},
		},
		{
			name: "base quic mode set",
			toml: "[desync.udp]\nfake-preflight = 2\n[desync.quic]\nmode = \"drop\"\n",
		},
		{
			name: "quic mode set by flag",
			toml: "[desync.udp]\nfake-preflight = 2\n",
			args: []string{"--desync-quic-mode", "drop"},
		},
		{
			name: "rule sets quic skip",
			toml: rule + "desync.udp = { fake-preflight = 2 }\n" +
				"desync.quic = { skip = true }\n",
		},
		{
			name:  "legacy [udp] fake-count",
			toml:  "[udp]\nfake-count = 2\n",
			warns: []string{msg},
		},
		{
			name:  "legacy rule udp fake-count",
			toml:  rule + "udp = { fake-count = 2 }\n",
			warns: []string{"rule 0: " + msg},
		},
		{
			name:  "legacy --udp-fake-count flag",
			args:  []string{"--udp-fake-count", "2"},
			warns: []string{msg},
		},
		{
			name: "udp skipped",
			toml: "[desync.udp]\nfake-preflight = 2\nskip = true\n",
		},
		{
			name:  "base udp skipped, rule has fakes",
			toml:  "[desync.udp]\nfake-preflight = 2\nskip = true\n" + rule,
			warns: []string{"rule 0: " + msg},
		},
		{
			name: "quic skip set by flag",
			toml: "[desync.udp]\nfake-preflight = 2\n",
			args: []string{"--desync-quic-skip"},
		},
		{
			name: "udp fakes off",
			toml: "[desync.quic]\nmode = \"drop\"\n",
		},
		{
			name:  "rule udp fakes, quic unset",
			toml:  rule + "desync.udp = { fake-preflight = 2 }\n",
			warns: []string{"rule 0: " + msg},
		},
		{
			name: "rule udp fakes, rule sets quic fake-preflight",
			toml: rule + "desync.udp = { fake-preflight = 2 }\n" +
				"desync.quic = { fake-preflight = 0 }\n",
		},
		{
			name: "rule udp fakes, base sets quic fake-preflight",
			toml: "[desync.quic]\nfake-preflight = 0\n" + rule +
				"desync.udp = { fake-preflight = 2 }\n",
		},
		{
			name:  "rule inheriting base udp fakes does not repeat the warning",
			toml:  "[desync.udp]\nfake-preflight = 2\n" + rule,
			warns: []string{msg},
		},
		{
			name: "rule udp value differs from a non-zero base",
			toml: "[desync.udp]\nfake-preflight = 2\n" + rule +
				"desync.udp = { fake-preflight = 3 }\n",
			warns: []string{msg, "rule 0: " + msg},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			_, warns := runWithTOML(t, tc.toml, tc.args...)
			var got []string
			for _, w := range warns {
				if strings.Contains(w, msg) {
					got = append(got, w)
				}
			}
			assert.Equal(t, tc.warns, got)
		})
	}
}

func TestKindRulesFromMap(t *testing.T) {
	rule := map[string]any{"match": map[string]any{"domains": []any{"a.example"}}}

	tcs := []struct {
		name    string
		toml    string
		want    map[string][]map[string]any
		wantErr string
	}{
		{
			name: "no rules",
			toml: "[dns]\nmode = \"udp\"\n",
			want: map[string][]map[string]any{},
		},
		{
			name: "arrays of tables",
			toml: `
[[dns.rules]]
match = { domains = ["a.example"] }
[[connection.rules]]
match = { domains = ["a.example"] }
[[desync.tls.rules]]
match = { domains = ["a.example"] }
[[desync.quic.rules]]
match = { domains = ["a.example"] }
[[desync.udp.rules]]
match = { domains = ["a.example"] }
`,
			want: map[string][]map[string]any{
				dnsRulesPath:  {rule},
				connRulesPath: {rule},
				tlsRulesPath:  {rule},
				quicRulesPath: {rule},
				udpRulesPath:  {rule},
			},
		},
		{
			name: "inline array of tables",
			toml: "[desync.tls]\nrules = [{ match = { domains = [\"a.example\"] } }]\n",
			want: map[string][]map[string]any{tlsRulesPath: {rule}},
		},
		{
			name: "empty inline array",
			toml: "[dns]\nrules = []\n",
			want: map[string][]map[string]any{},
		},
		{
			name: "legacy rules are left out",
			toml: "[[rules]]\nmatch = { domains = [\"a.example\"] }\n",
			want: map[string][]map[string]any{},
		},
		{
			name:    "array of values",
			toml:    "[dns]\nrules = [1]\n",
			wantErr: "'dns.rules' must be an array of tables",
		},
		{
			name:    "a table",
			toml:    "[desync.quic.rules]\nmode = \"drop\"\n",
			wantErr: "'desync.quic.rules' must be an array of tables",
		},
		{
			name:    "a string",
			toml:    "[connection]\nrules = \"x\"\n",
			wantErr: "'connection.rules' must be an array of tables",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var m map[string]any
			_, err := toml.Decode(tc.toml, &m)
			require.NoError(t, err)

			got, err := kindRulesFromMap(m)
			if tc.wantErr != "" {
				assert.ErrorContains(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestLoad_kindRules(t *testing.T) {
	dir := t.TempDir()
	domainsFile := filepath.Join(dir, "domains.txt")
	require.NoError(t, os.WriteFile(domainsFile, []byte("a.example\nb.example\n"), 0o644))
	cidrsFile := filepath.Join(dir, "cidrs.txt")
	require.NoError(t, os.WriteFile(cidrsFile, []byte("::ffff:10.0.0.0/104\n"), 0o644))

	tcs := []struct {
		name    string
		toml    string
		args    []string
		assert  func(t *testing.T, cfg *Config)
		wantErr string
	}{
		{
			name: "rules inherit from TOML and flags",
			toml: `
[desync.tls]
split-mode = "chunk:20"
skip = true
[[desync.tls.rules]]
match = { domains = ["a.example"] }
disorder = true
`,
			args: []string{"--desync-tls-fake-preflight", "4"},
			assert: func(t *testing.T, cfg *Config) {
				require.Len(t, cfg.Rules.TLS, 1)
				s := cfg.Rules.TLS[0].Settings.TLS
				assert.True(t, s.Disorder)
				assert.Equal(t, uint8(20), s.ChunkSize)
				assert.Equal(t, uint8(4), s.FakePreflight)
				assert.False(t, s.Skip)
			},
		},
		{
			name: "file lists are expanded",
			toml: `
[[desync.udp.rules]]
match = { domains = ["file:` + domainsFile + `"], cidrs = ["file:` + cidrsFile + `"] }
`,
			assert: func(t *testing.T, cfg *Config) {
				require.Len(t, cfg.Rules.UDP, 1)
				m := cfg.Rules.UDP[0].Match
				assert.Equal(t, []string{"a.example", "b.example"}, m.Domains)
				assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, m.CIDRs)
			},
		},
		{
			name: "a file read error names the rule",
			toml: `
[[connection.rules]]
match = { domains = ["a.example"] }
[[connection.rules]]
match = { domains = ["file:` + dir + `"] }
`,
			wantErr: "connection.rules[1]: match.domains: failed to load",
		},
		{
			name: "legacy rules load next to the new ones",
			toml: `
[[rules]]
name = "legacy"
match = { domains = ["a.example"] }
connection = { tcp-timeout = 100 }
[[connection.rules]]
name = "new"
priority = 1
match = { domains = ["a.example"] }
`,
			assert: func(t *testing.T, cfg *Config) {
				require.Len(t, cfg.Rules.Conn, 2)
				assert.Equal(
					t,
					100*time.Millisecond,
					cfg.Rules.Conn[1].Settings.Conn.TCPTimeout,
				)
				assert.Equal(t, "new", cfg.Rules.Conn[0].Name)
				assert.Equal(t, "legacy", cfg.Rules.Conn[1].Name)
			},
		},
		{
			name: "an empty rule array gives no rules",
			toml: "dns.rules = []\n",
			assert: func(t *testing.T, cfg *Config) {
				assert.Empty(t, cfg.Rules.DNS)
			},
		},
		{
			name:    "a rule array that is not tables",
			toml:    "[dns]\nrules = [\"a.example\"]\n",
			wantErr: "'dns.rules' must be an array of tables",
		},
		{
			name: "an invalid rule",
			toml: `
[[desync.quic.rules]]
match = { domains = ["a.example"] }
ipv6 = false
`,
			wantErr: "desync.quic.rules[0]: 'ipv6' is not allowed here",
		},
		{
			name: "fake-ttl range is validated",
			toml: `
[[desync.tls.rules]]
match = { domains = ["a.example"] }
fake-ttl = { min = 10, max = 5 }
`,
			wantErr: "desync.tls.rules[0]: fake TTL min (10) must not be greater than max (5)",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			cfg, _, err := runCmd(t, tc.toml, tc.args...)
			if tc.wantErr != "" {
				assert.ErrorContains(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			tc.assert(t, cfg)
		})
	}
}

// A [[rules]] entry does not hide an error of the base config, which is
// checked before the rules.
func TestLoad_validatesBaseBeforeRules(t *testing.T) {
	_, _, err := runCmd(t, `
[desync.fake-ttl]
min = 20
max = 10

[[rules]]
match = { domains = ["a.example"] }
desync.fake-ttl = { min = 30, max = 10 }
`)

	require.Error(t, err)
	assert.Equal(t, "fake TTL min (20) must not be greater than max (10)", err.Error())
}
