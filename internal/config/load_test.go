package config

import (
	"context"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestResolveRuleSets_dnsTimeout(t *testing.T) {
	base := DefaultConfig().RuntimeConfig
	base.DNS.Timeout = 2000 * time.Millisecond
	match := map[string]any{"domains": []any{"example.com"}}

	raw := map[string][]map[string]any{dnsRulesPath: {
		{"match": match, "timeout": int64(1500)},
		{"match": match, "mode": "https"},
	}}

	sets, err := resolveRuleSets(fileRules(raw), &base)
	require.NoError(t, err)
	require.Len(t, sets.DNS, 2)
	assert.Equal(
		t,
		1500*time.Millisecond,
		ruleSettings(&DNSRuleKind, &base.DNS, sets.DNS[0]).Timeout,
	)
	assert.Equal(
		t,
		2000*time.Millisecond,
		ruleSettings(&DNSRuleKind, &base.DNS, sets.DNS[1]).Timeout,
		"rule inherits the timeout from base",
	)
}

func TestResolveRuleSets_connTimeoutRange(t *testing.T) {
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
		"tcp-timeout":      func(c ConnOptions) time.Duration { return c.TCPTimeout },
		"udp-idle-timeout": func(c ConnOptions) time.Duration { return c.UDPIdleTimeout },
	}
	for key, get := range keys {
		for _, tc := range tcs {
			t.Run(fmt.Sprintf("%s=%d", key, tc.value), func(t *testing.T) {
				base := DefaultConfig().RuntimeConfig
				raw := map[string][]map[string]any{connRulesPath: {{
					"match": map[string]any{"domains": []any{"example.com"}},
					key:     tc.value,
				}}}

				sets, err := resolveRuleSets(fileRules(raw), &base)
				if tc.wantErr != "" {
					assert.ErrorContains(t, err, tc.wantErr)
					return
				}
				require.NoError(t, err)
				require.Len(t, sets.Conn, 1)
				assert.Equal(
					t,
					tc.want,
					get(ruleSettings(&ConnRuleKind, &base.Conn, sets.Conn[0])),
				)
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
	t.Setenv("APPDATA", t.TempDir())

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

func TestDefaultConfigPaths(t *testing.T) {
	t.Run("windows searches %APPDATA% alone", func(t *testing.T) {
		appData := t.TempDir()
		t.Setenv("APPDATA", appData)
		assert.Equal(t,
			[]string{filepath.Join(appData, "spoofdpi", "spoofdpi.toml")},
			defaultConfigPaths("windows"))
	})

	t.Run("windows without %APPDATA% searches nothing", func(t *testing.T) {
		t.Setenv("APPDATA", "")
		assert.Empty(t, defaultConfigPaths("windows"))
	})

	for _, goos := range []string{"darwin", "freebsd", "linux"} {
		t.Run(goos+" searches /etc, then the XDG and home configs", func(t *testing.T) {
			xdg := t.TempDir()
			t.Setenv("XDG_CONFIG_HOME", xdg)
			t.Setenv("APPDATA", t.TempDir())
			assert.Equal(t, []string{
				path.Join(string(os.PathSeparator), "etc", "spoofdpi.toml"),
				path.Join(xdg, "spoofdpi", "spoofdpi.toml"),
				path.Join(determineRealHome(), ".config", "spoofdpi", "spoofdpi.toml"),
			}, defaultConfigPaths(goos))
		})
	}
}

func TestResolveRuleSets_inheritsFromBase(t *testing.T) {
	base := DefaultConfig().RuntimeConfig
	base.Desync.TLSFakePreflight = 5
	base.Desync.TLSSplit = TLSSplit{Mode: TLSSplitChunk, ChunkSizes: []int{99}}

	raw := map[string][]map[string]any{desyncRulesPath: {
		{
			"name": "rule1",
			"match": map[string]any{
				"domains": []any{"example.com"},
			},
			// Only override fake-preflight; other TLS fields should
			// inherit from the base RuntimeConfig (eager-resolve at load).
			"tls-fake-preflight": int64(2),
		},
	}}

	sets, err := resolveRuleSets(fileRules(raw), &base)
	require.NoError(t, err)
	require.Len(t, sets.TLS, 1)
	rule := sets.TLS[0]
	assert.Equal(t, "rule1", rule.Name)
	settings := ruleSettings(&TLSRuleKind, &base.Desync, rule)
	assert.Equal(
		t,
		uint8(2),
		settings.TLSFakePreflight,
		"rule overrides fake-preflight",
	)
	assert.Equal(
		t, base.Desync.TLSSplit, settings.TLSSplit,
		"rule inherits split from base",
	)
}

// TestResolveRuleSets_skipNotInheritedFromBase pins the rule that
// desync.tls-skip is not inherited from base into a rule that sets a tls-*
// key: the override starts at skip=false regardless of what the static
// config or CLI set, and only the rule's own TOML can flip it back on. This
// keeps a global desync.tls-skip=true from silently turning otherwise-tuned
// override rules into no-ops. A rule that sets only common keys changes no
// TLS option, so it keeps the base skip.
func TestResolveRuleSets_skipNotInheritedFromBase(t *testing.T) {
	tcs := []struct {
		name      string
		baseSkip  bool
		ruleHTTPS map[string]any
		wantSkip  bool
	}{
		{
			name:      "base true, rule omits skip → false",
			baseSkip:  true,
			ruleHTTPS: map[string]any{"tls-split-disorder": true},
			wantSkip:  false,
		},
		{
			name:      "base true, rule sets only common keys → true",
			baseSkip:  true,
			ruleHTTPS: map[string]any{"fake-ttl-offset": int64(-1)},
			wantSkip:  true,
		},
		{
			name:      "base true, rule explicitly skip=true → true",
			baseSkip:  true,
			ruleHTTPS: map[string]any{"tls-skip": true},
			wantSkip:  true,
		},
		{
			name:      "base true, rule explicitly skip=false → false",
			baseSkip:  true,
			ruleHTTPS: map[string]any{"tls-skip": false},
			wantSkip:  false,
		},
		{
			name:      "base false, rule omits skip → false",
			baseSkip:  false,
			ruleHTTPS: map[string]any{"tls-split-disorder": true},
			wantSkip:  false,
		},
		{
			name:      "base false, rule explicitly skip=true → true",
			baseSkip:  false,
			ruleHTTPS: map[string]any{"tls-skip": true},
			wantSkip:  true,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			base := DefaultConfig().RuntimeConfig
			base.Desync.TLSSkip = tc.baseSkip

			item := map[string]any{
				"name":  "r",
				"match": map[string]any{"domains": []any{"example.com"}},
			}
			maps.Copy(item, tc.ruleHTTPS)

			sets, err := resolveRuleSets(
				fileRules(map[string][]map[string]any{desyncRulesPath: {item}}), &base,
			)
			require.NoError(t, err)
			require.Len(t, sets.TLS, 1)
			assert.Equal(t, tc.wantSkip,
				ruleSettings(&TLSRuleKind, &base.Desync, sets.TLS[0]).TLSSkip)
		})
	}
}

// TestLoad_RuleInheritsFromCLIAndTOML pins the end-to-end precedence
// for fields a rule leaves unset:
// rule-set > CLI > TOML > package default. The two halves of the
// pipeline (CLI-over-TOML at base, rule-over-base) are covered
// individually by TestCreateCommand_OverrideTOML and
// TestResolveRuleSets_inheritsFromBase, but their composition wasn't —
// so a regression that broke base→rule plumbing could slip through.
func TestLoad_RuleInheritsFromCLIAndTOML(t *testing.T) {
	tomlContent := `
[desync]
    tls-split = "mode=chunk:size=20"
    tls-syn-ack-timeout = 50

[[desync.rules]]
    name = "partial-rule"
    match = { domains = ["example.com"] }
    tls-split = "mode=chunk:size=50"
    tls-skip = true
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

	rule := ruleSettings(
		&TLSRuleKind, &capturedCfg.Desync, capturedCfg.Rules.TLS[0],
	)

	// Override-set wins
	assert.Equal(
		t,
		[]int{50},
		rule.TLSSplit.ChunkSizes,
		"rule overrides the chunk size",
	)
	assert.True(t, rule.TLSSkip, "rule sets skip explicitly")

	// TOML inherited (rule didn't set, CLI didn't touch)
	assert.Equal(t, 50*time.Millisecond, rule.TLSSynAckTimeout,
		"rule inherits syn-ack-timeout from static TOML")

	// CLI inherited (rule didn't set, TOML didn't set) — the key claim
	assert.Equal(t, uint8(10), rule.TLSFakePreflight,
		"rule inherits fake-preflight from CLI override")

	// Package default inherited (no one set it)
	assert.False(t, rule.TLSSplitDisorder,
		"rule inherits split-disorder=false from package default")
}

func TestLoad_QUICDefaults(t *testing.T) {
	cfg, warns := runWithTOML(t, "")
	assert.False(t, cfg.Desync.QUICSkip)
	assert.Equal(t, QUICModeFake, cfg.Desync.QUICMode)
	assert.Equal(t, uint8(0), cfg.Desync.QUICFakePreflight)
	assert.Equal(t, "www.google.com", cfg.Desync.SafeSNI)
	assert.False(t, cfg.SafeSNISet(), "picked at startup")
	assert.Empty(t, warns)
}

func TestLoad_QUICTOML(t *testing.T) {
	t.Run("sets the options", func(t *testing.T) {
		cfg, _ := runWithTOML(t, `
[desync]
safe-sni = "example.org"
quic-skip = true
quic-mode = "drop"
quic-fake-preflight = 4
`)
		assert.True(t, cfg.Desync.QUICSkip)
		assert.Equal(t, QUICModeDrop, cfg.Desync.QUICMode)
		assert.Equal(t, uint8(4), cfg.Desync.QUICFakePreflight)
		assert.Equal(t, "example.org", cfg.Desync.SafeSNI)
	})

	t.Run("skip with drop is valid", func(t *testing.T) {
		cfg, _ := runWithTOML(t, "[desync]\nquic-skip = true\nquic-mode = \"drop\"\n")
		assert.True(t, cfg.Desync.QUICSkip)
		assert.False(t, cfg.Desync.QUICUsesFakes())
	})

	for name, toml := range map[string]string{
		"invalid mode":       "[desync]\nquic-mode = \"block\"\n",
		"fake-preflight 256": "[desync]\nquic-fake-preflight = 256\n",
		"safe-sni IP":        "[desync]\nsafe-sni = \"192.0.2.1\"\n",
		"safe-sni empty":     "[desync]\nsafe-sni = \"\"\n",
		"safe-sni too long": "[desync]\nsafe-sni = \"" +
			strings.Repeat("a.", 127) + "\"\n",
		"safe-sni bad label":      "[desync]\nsafe-sni = \"-a.com\"\n",
		"rule invalid mode":       "[[desync.rules]]\nmatch = { domains = [\"a.com\"] }\nquic-mode = \"x\"\n",
		"rule safe-sni bad label": "[[desync.rules]]\nmatch = { domains = [\"a.com\"] }\nsafe-sni = \"a_b\"\n",
	} {
		t.Run("rejects "+name, func(t *testing.T) {
			_, _, err := runCmd(t, toml)
			assert.Error(t, err)
		})
	}

	t.Run("a rule overrides desync.quic-* and desync.safe-sni", func(t *testing.T) {
		cfg, _ := runWithTOML(t, `
[desync]
safe-sni = "base.example"
quic-mode = "drop"
quic-fake-preflight = 1

[[desync.rules]]
match = { domains = ["a.com"] }
quic-fake-preflight = 5
safe-sni = "rule.example"

[[desync.rules]]
match = { domains = ["b.com"] }
quic-skip = false
`)
		require.Len(t, cfg.Rules.QUIC, 2)
		rules := []DesyncOptions{
			ruleSettings(&QUICRuleKind, &cfg.Desync, cfg.Rules.QUIC[0]),
			ruleSettings(&QUICRuleKind, &cfg.Desync, cfg.Rules.QUIC[1]),
		}
		assert.False(t, rules[0].QUICSkip)
		assert.Equal(t, QUICModeDrop, rules[0].QUICMode, "mode is inherited")
		assert.Equal(t, uint8(5), rules[0].QUICFakePreflight)
		assert.Equal(t, "rule.example", rules[0].SafeSNI)
		assert.Equal(t, cfg.Desync.QUICSkip, rules[1].QUICSkip)
		assert.Equal(t, cfg.Desync.QUICMode, rules[1].QUICMode)
		assert.Equal(t, cfg.Desync.QUICFakePreflight, rules[1].QUICFakePreflight)
		assert.Equal(t, "base.example", rules[1].SafeSNI)
	})
}

func TestResolveRuleSets_QUICSkipNotInheritedFromBase(t *testing.T) {
	base := DefaultConfig().RuntimeConfig
	base.Desync.QUICSkip = true
	base.Desync.QUICMode = QUICModeDrop
	base.Desync.QUICFakePreflight = 2
	match := map[string]any{"domains": []any{"example.com"}}

	sets, err := resolveRuleSets(fileRules(map[string][]map[string]any{desyncRulesPath: {
		{"match": match, "quic-fake-preflight": int64(2)},
		{"match": match, "quic-skip": true},
	}}), &base)
	require.NoError(t, err)
	require.Len(t, sets.QUIC, 2)
	first := ruleSettings(&QUICRuleKind, &base.Desync, sets.QUIC[0])
	assert.False(t, first.QUICSkip)
	assert.Equal(t, QUICModeDrop, first.QUICMode)
	assert.True(t, ruleSettings(&QUICRuleKind, &base.Desync, sets.QUIC[1]).QUICSkip,
		"the rule's own skip applies")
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
[[conn.rules]]
match = { domains = ["a.example"] }
[[desync.rules]]
match = { domains = ["a.example"] }
`,
			want: map[string][]map[string]any{
				dnsRulesPath:    {rule},
				connRulesPath:   {rule},
				desyncRulesPath: {rule},
			},
		},
		{
			name: "inline array of tables",
			toml: "[desync]\nrules = [{ match = { domains = [\"a.example\"] } }]\n",
			want: map[string][]map[string]any{desyncRulesPath: {rule}},
		},
		{
			name: "empty inline array",
			toml: "[dns]\nrules = []\n",
			want: map[string][]map[string]any{},
		},
		{
			name:    "array of values",
			toml:    "[dns]\nrules = [1]\n",
			wantErr: "'dns.rules' must be an array of tables",
		},
		{
			name:    "a table",
			toml:    "[desync.rules]\nquic-mode = \"drop\"\n",
			wantErr: "'desync.rules' must be an array of tables",
		},
		{
			name:    "a string",
			toml:    "[conn]\nrules = \"x\"\n",
			wantErr: "'conn.rules' must be an array of tables",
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
[desync]
tls-split = "mode=chunk:size=20"
tls-skip = true
[[desync.rules]]
match = { domains = ["a.example"] }
tls-split-disorder = true
`,
			args: []string{"--desync-tls-fake-preflight", "4"},
			assert: func(t *testing.T, cfg *Config) {
				require.Len(t, cfg.Rules.TLS, 1)
				s := ruleSettings(&TLSRuleKind, &cfg.Desync, cfg.Rules.TLS[0])
				assert.True(t, s.TLSSplitDisorder)
				assert.Equal(t, []int{20}, s.TLSSplit.ChunkSizes)
				assert.Equal(t, uint8(4), s.TLSFakePreflight)
				assert.False(t, s.TLSSkip)
			},
		},
		{
			name: "file lists are expanded",
			toml: `
[[desync.rules]]
match = { domains = ['file:` + domainsFile + `'], cidrs = ['file:` + cidrsFile + `'] }
udp-skip = true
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
[[conn.rules]]
match = { domains = ["a.example"] }
[[conn.rules]]
match = { domains = ['file:` + dir + `'] }
`,
			wantErr: "conn.rules[1]: match.domains: failed to load",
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
[[desync.rules]]
match = { domains = ["a.example"] }
ip-families = ["ipv4"]
`,
			wantErr: "desync.rules[0]: unknown key 'ip-families'",
		},
		{
			name: "fake-ttl range is validated",
			toml: `
[[desync.rules]]
match = { domains = ["a.example"] }
fake-ttl-min = 10
fake-ttl-max = 5
`,
			wantErr: "desync.rules[0]: fake TTL min (10) must not be greater than max (5)",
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

func TestLoad_ruleFlags(t *testing.T) {
	dir := t.TempDir()
	fileRulesTOML := `
[[desync.rules]]
match = { domains = ["a.example"] }
tls-split-disorder = false
[[dns.rules]]
match = { domains = ["a.example"] }
mode = "udp"
[[conn.rules]]
match = { domains = ["a.example"] }
ip-families = ["ipv4"]
`
	origins := func(rules []Rule[DesyncPatch]) []string {
		var got []string
		for _, r := range rules {
			got = append(got, r.Origin)
		}
		return got
	}

	tcs := []struct {
		name    string
		toml    string
		args    []string
		assert  func(t *testing.T, cfg *Config)
		wantErr string
	}{
		{
			name: "the rules of each flag come after the file's, in flag order",
			toml: fileRulesTOML,
			args: []string{
				"--desync-rule", `match.domains=["b.example"], tls-split-disorder=true`,
				"--dns-rule", `match.domains=["b.example"], mode="https"`,
				"--conn-rule", `match.domains=["b.example"], ip-families=["ipv6"]`,
				"--desync-rule", `match.domains=["c.example"], tls-fake-stutter=1`,
				"--dns-rule", `match.domains=["c.example"], mode="system"`,
				"--conn-rule", `match.domains=["c.example"], tcp-timeout=5`,
			},
			assert: func(t *testing.T, cfg *Config) {
				assert.Equal(t,
					[]string{"desync.rules[0]", "--desync-rule[0]", "--desync-rule[1]"},
					origins(cfg.Rules.TLS))
				require.Len(t, cfg.Rules.DNS, 3)
				assert.Equal(t, "dns.rules[0]", cfg.Rules.DNS[0].Origin)
				assert.Equal(t, "--dns-rule[0]", cfg.Rules.DNS[1].Origin)
				assert.Equal(t, "--dns-rule[1]", cfg.Rules.DNS[2].Origin)
				assert.Equal(t, DNSModeSystem, *cfg.Rules.DNS[2].Patch.Mode)
				require.Len(t, cfg.Rules.Conn, 3)
				assert.Equal(t, "conn.rules[0]", cfg.Rules.Conn[0].Origin)
				assert.Equal(t, "--conn-rule[0]", cfg.Rules.Conn[1].Origin)
				assert.Equal(t, "--conn-rule[1]", cfg.Rules.Conn[2].Origin)
				assert.Equal(t, 5*time.Millisecond, *cfg.Rules.Conn[2].Patch.TCPTimeout)
			},
		},
		{
			name: "--clean skips the config file but not the rule flags",
			args: []string{"--desync-rule", `match.domains=["b.example"], udp-skip=true`},
			assert: func(t *testing.T, cfg *Config) {
				require.Len(t, cfg.Rules.UDP, 1)
				assert.Equal(t, "--desync-rule[0]", cfg.Rules.UDP[0].Origin)
				assert.Empty(t, cfg.Rules.TLS)
			},
		},
		{
			name: "commas stay in the value, while other slice flags split at them",
			args: []string{
				"--desync-rule",
				`name="ru", match.domains=["a.example", "b.example"], ` +
					`match.cidrs=["10.0.0.0/8"], tls-split="mode=custom:pos=1,sni"`,
				"--conn-ip-families", "ipv4,ipv6",
			},
			assert: func(t *testing.T, cfg *Config) {
				require.Len(t, cfg.Rules.TLS, 1)
				r := cfg.Rules.TLS[0]
				assert.Equal(t, "ru", r.Name)
				assert.Equal(t, []string{"a.example", "b.example"}, r.Match.Domains)
				assert.Equal(t, "mode=custom:pos=1,sni", r.Patch.TLSSplit.String())
				assert.Equal(t, IPFamilyIPv4|IPFamilyIPv6, cfg.Conn.IPFamilies)
			},
		},
		{
			name: "dotted match keys are the match table",
			args: []string{
				"--conn-rule",
				`match.domains=["a.example"], match.cidrs=["10.0.0.0/8"], tcp-timeout=5`,
				"--conn-rule",
				`match={ domains=["a.example"], cidrs=["10.0.0.0/8"] }, tcp-timeout=5`,
			},
			assert: func(t *testing.T, cfg *Config) {
				require.Len(t, cfg.Rules.Conn, 2)
				cidr, err := CanonicalCIDR("10.0.0.0/8")
				require.NoError(t, err)
				want := RuleMatch{Domains: []string{"a.example"}, CIDRs: []netip.Prefix{cidr}}
				assert.Equal(t, want, cfg.Rules.Conn[0].Match)
				assert.Equal(t, want, cfg.Rules.Conn[1].Match)
			},
		},
		{
			name: "a rule flag of the same pattern applies over the file's rule",
			toml: fileRulesTOML,
			args: []string{
				"--desync-rule", `match.domains=["a.example"], tls-split-disorder=true`,
			},
			assert: func(t *testing.T, cfg *Config) {
				require.Len(t, cfg.Rules.TLS, 2)
				merged := TLSRuleKind.Merge(
					&cfg.Desync, []*Rule[DesyncPatch]{&cfg.Rules.TLS[0], &cfg.Rules.TLS[1]},
				)
				assert.True(t, merged.TLSSplitDisorder)
			},
		},
		{
			name: "a file read error names the flag",
			args: []string{
				"--conn-rule",
				`match.domains=['file:` + dir + `'], tcp-timeout=5`,
			},
			wantErr: "--conn-rule[0]: match.domains: failed to load",
		},
		{
			name: "an error of the file's rules comes before one of the flags'",
			toml: `
[[desync.rules]]
match = { domains = ['file:` + dir + `'] }
udp-skip = true
`,
			args:    []string{"--dns-rule", `match.domains=["a.example"`},
			wantErr: "desync.rules[0]: match.domains: failed to load",
		},
		{
			name: "a TOML syntax error",
			args: []string{"--desync-rule", `match.domains=["a.example"`},
			wantErr: "--desync-rule[0]: expected a comma (',') or array terminator (']'), " +
				"but got '}'",
		},
		{
			name: "a line break before keys beside the rule",
			args: []string{
				"--dns-rule", "match.domains=[\"a.example\"], mode=\"https\"}\nother={a=1",
			},
			wantErr: "--dns-rule[0]: must be on one line",
		},
		{
			name: "a table header that extends the rule",
			args: []string{
				"--desync-rule",
				"udp-skip=true}\n[rule.match]\ndomains=[\"x.example\"]\n#",
			},
			wantErr: "--desync-rule[0]: must be on one line",
		},
		{
			name: "a carriage return",
			args: []string{
				"--desync-rule", "match.domains=[\"x.example\"],\rudp-skip=true",
			},
			wantErr: "--desync-rule[0]: must be on one line",
		},
		{
			name: "an unknown key",
			args: []string{
				"--dns-rule", `match.domains=["a.example"], mode="https"`,
				"--dns-rule", `match.domains=["a.example"], bogus=1`,
			},
			wantErr: "--dns-rule[1]: unknown key 'bogus'",
		},
		{
			name:    "a bad value",
			args:    []string{"--conn-rule", `match.cidrs=["10.0.0.0/33"], tcp-timeout=5`},
			wantErr: `--conn-rule[0]: match: invalid cidr "10.0.0.0/33"`,
		},
		{
			name:    "a desync rule that sets no desync option",
			args:    []string{"--desync-rule", `match.domains=["a.example"]`},
			wantErr: "--desync-rule[0]: sets no desync option",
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

	t.Run(
		"file lists resolve against the config dir, or the working dir for a flag",
		func(t *testing.T) {
			configDir, workDir := t.TempDir(), t.TempDir()
			write := func(path, content string) {
				t.Helper()
				require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
			}
			configPath := filepath.Join(configDir, "spoofdpi.toml")
			write(configPath, `
[[dns.rules]]
match = { domains = ["file:file-rule.txt"] }
mode = "udp"
`)
			write(filepath.Join(configDir, "file-rule.txt"), "file.example\n")
			write(filepath.Join(workDir, "flag-rule.txt"), "flag.example\n")
			t.Chdir(workDir)

			var cfg *Config
			cmd := CreateCommand(
				func(_ context.Context, _ string, c *Config) error { cfg = c; return nil },
				"", "", "",
			)
			require.NoError(t, cmd.Run(context.Background(), []string{
				"spoofdpi", "--config", configPath,
				"--dns-rule", `match.domains=["file:flag-rule.txt"], mode="https"`,
			}))
			require.Len(t, cfg.Rules.DNS, 2)
			assert.Equal(t, []string{"file.example"}, cfg.Rules.DNS[0].Match.Domains)
			assert.Equal(t, []string{"flag.example"}, cfg.Rules.DNS[1].Match.Domains)
		},
	)
}

// An error of the base config is reported before one of the rules.
func TestLoad_validatesBaseBeforeRules(t *testing.T) {
	_, _, err := runCmd(t, `
[desync]
fake-ttl-min = 20
fake-ttl-max = 10

[[desync.rules]]
match = { domains = ["a.example"] }
fake-ttl-min = 30
fake-ttl-max = 10
`)

	require.Error(t, err)
	assert.Equal(t, "fake TTL min (20) must not be greater than max (10)", err.Error())
}
