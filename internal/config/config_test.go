package config

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestConfig_UnmarshalTOML(t *testing.T) {
	tcs := []struct {
		name    string
		input   any
		wantErr bool
		assert  func(t *testing.T, c Config)
	}{
		{
			name: "valid config",
			input: map[string]any{
				"app": map[string]any{
					"listen-addr": "127.0.0.1:9090",
				},
				"dns": map[string]any{
					"addr": "1.1.1.1:53",
				},
			},
			wantErr: false,
			assert: func(t *testing.T, c Config) {
				assert.Equal(t, "127.0.0.1:9090", c.App.ListenAddr.String())
				assert.Equal(t, "1.1.1.1:53", c.DNS.Addr.String())
				// Rules is populated by Load via resolveRuleSets,
				// not by Config.UnmarshalTOML; see TestResolveRuleSets_*.
			},
		},
		{
			name:    "invalid type",
			input:   "invalid",
			wantErr: true,
		},
		{
			name: "validation error",
			input: map[string]any{
				"app": map[string]any{
					"listen-addr": "invalid-addr",
				},
			},
			wantErr: true,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			c := DefaultConfig()
			err := c.UnmarshalTOML(tc.input)
			if tc.wantErr {
				assert.Error(t, err)
				return
			}
			assert.NoError(t, err)
			require.NoError(t, c.Finalize())
			if tc.assert != nil {
				tc.assert(t, *c)
			}
		})
	}
}

// Unknown keys are errors everywhere, and so are the names that were
// deprecated before 2.0.0.
func TestConfig_UnmarshalTOML_unknownKeys(t *testing.T) {
	tcs := []struct {
		name string
		toml string
		want string
	}{
		{"top level", "foo = 1\n", "unknown key 'foo'"},
		{"[https] table", "[https]\ndisorder = true\n", "unknown key 'https'"},
		{"[udp] table", "[udp]\nskip = true\n", "unknown key 'udp'"},
		{
			"[[rules]] array",
			"[[rules]]\nmatch = { domains = [\"a.com\"] }\n",
			"unknown key 'rules'",
		},
		{"[app]", "[app]\nlog-levl = \"debug\"\n", "unknown key 'app.log-levl'"},
		{
			"[connection]",
			"[connection]\ntcp-timout = 1\n",
			"unknown key 'connection.tcp-timout'",
		},
		{"[dns]", "[dns]\nadr = \"1.1.1.1:53\"\n", "unknown key 'dns.adr'"},
		{"[desync]", "[desync]\nsafe-sn = \"a.com\"\n", "unknown key 'desync.safe-sn'"},
		{
			"[desync] key with a typo after its prefix",
			"[desync]\ntls-disordr = true\n",
			"unknown key 'desync.tls-disordr'",
		},
		{
			"[desync] key without its prefix",
			"[desync]\nsplit = \"mode=sni\"\n",
			"unknown key 'desync.split'",
		},
		{"[desync.tls]", "[desync.tls]\nskip = true\n", "unknown key 'desync.tls'"},
		{"[desync.quic]", "[desync.quic]\nmode = \"drop\"\n", "unknown key 'desync.quic'"},
		{"[desync.udp]", "[desync.udp]\nskip = true\n", "unknown key 'desync.udp'"},
		{
			"[desync.fake-ttl]",
			"[desync.fake-ttl]\nmax = 1\n",
			"unknown key 'desync.fake-ttl'",
		},
		{
			"inline table",
			"desync = { tls = { skip = true } }\n",
			"unknown key 'desync.tls'",
		},
		{
			"[[desync.tls.rules]]",
			"[[desync.tls.rules]]\nmatch = { domains = [\"a.com\"] }\n",
			"unknown key 'desync.tls'",
		},
		{
			"[[desync.quic.rules]]",
			"[[desync.quic.rules]]\nmatch = { domains = [\"a.com\"] }\n",
			"unknown key 'desync.quic'",
		},
		{
			"[[desync.udp.rules]]",
			"[[desync.udp.rules]]\nmatch = { domains = [\"a.com\"] }\n",
			"unknown key 'desync.udp'",
		},
		{
			"fake-ttl table in a rule",
			"[[desync.rules]]\nmatch = { domains = [\"a.com\"] }\nfake-ttl = { min = 2 }\n",
			"desync.rules[0]: unknown key 'fake-ttl'",
		},
		{"app.gateway", "[app]\ngateway = \"192.0.2.1\"\n", "unknown key 'app.gateway'"},
		{"dns.cache", "[dns]\ncache = true\n", "unknown key 'dns.cache'"},
		{"dns.qtype", "[dns]\nqtype = \"ipv4\"\n", "unknown key 'dns.qtype'"},
		{
			"connection.default-fake-ttl",
			"[connection]\ndefault-fake-ttl = 5\n",
			"unknown key 'connection.default-fake-ttl'",
		},
		{
			"desync.tls-fake-count",
			"[desync]\ntls-fake-count = 1\n",
			"unknown key 'desync.tls-fake-count'",
		},
		{
			"desync.tls-fake-packet",
			"[desync]\ntls-fake-packet = [1]\n",
			"unknown key 'desync.tls-fake-packet'",
		},
		{
			"desync.tls-chunk-size",
			"[desync]\ntls-chunk-size = 1\n",
			"unknown key 'desync.tls-chunk-size'",
		},
		{
			"desync.tls-custom-segments",
			"[desync]\ntls-custom-segments = []\n",
			"unknown key 'desync.tls-custom-segments'",
		},
		{
			"desync.udp-fake-count",
			"[desync]\nudp-fake-count = 1\n",
			"unknown key 'desync.udp-fake-count'",
		},
		{
			"desync.udp-fake-packet",
			"[desync]\nudp-fake-packet = [1]\n",
			"unknown key 'desync.udp-fake-packet'",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := runCmd(t, tc.toml)
			assert.ErrorContains(t, err, tc.want)
		})
	}

	t.Run("the rule arrays of the sections are accepted", func(t *testing.T) {
		_, _, err := runCmd(t, `
[[dns.rules]]
match = { domains = ["a.com"] }
[[connection.rules]]
match = { domains = ["a.com"] }
[[desync.rules]]
match = { domains = ["a.com"] }
tls-skip = true
`)
		assert.NoError(t, err)
	})
}

// Every key of configKeys is read by its section parser: each key, set alone
// to a value that differs from its default, changes the loaded config, and
// each test value has a listed key. A key listed but not read, or read but
// not listed, fails here.
func TestConfig_UnmarshalTOML_acceptsEveryListedKey(t *testing.T) {
	values := map[string]string{
		"app.no-tui": "true", "app.log-level": `"debug"`, "app.silent": "true",
		"app.auto-configure-network": "true", "app.mode": `"socks5"`,
		"app.listen-addr": `"127.0.0.1:9090"`, "app.freebsd-fib": "2",
		"connection.tcp-timeout": "1000", "connection.udp-idle-timeout": "1000",
		"connection.ip-family": `["ipv4"]`,
		"connection.rules":     "[]",
		"dns.mode":             `"https"`, "dns.addr": `"1.1.1.1:53"`,
		"dns.https-url": `"https://1.1.1.1/dns-query"`, "dns.timeout": "1000",
		"dns.rules":               "[]",
		"desync.safe-sni":         `"example.org"`,
		"desync.fake-ttl-default": "5", "desync.fake-ttl-offset": "-1",
		"desync.fake-ttl-min": "2", "desync.fake-ttl-max": "20",
		"desync.tls-split-disorder": "true", "desync.tls-fake-preflight": "1",
		"desync.tls-fake-stutter": "1", "desync.tls-fake-preflight-data": "[0x16]",
		"desync.tls-fake-seq-offset": "1", "desync.tls-fake-ack-offset": "1",
		"desync.tls-fake-bad-md5sig": "true", "desync.tls-syn-ack-timeout": "10",
		"desync.tls-split": `"mode=chunk:size=8"`, "desync.tls-skip": "true",
		"desync.udp-skip": "true", "desync.udp-fake-preflight": "1",
		"desync.udp-fake-preflight-data": "[0x01]",
		"desync.quic-skip":               "true", "desync.quic-mode": `"drop"`,
		"desync.quic-fake-preflight": "1", "desync.rules": "[]",
	}

	var paths []string
	var walk func(prefix string, tree keyTree)
	walk = func(prefix string, tree keyTree) {
		for key, sub := range tree {
			if sub == nil {
				paths = append(paths, prefix+key)
				continue
			}
			walk(prefix+key+".", sub)
		}
	}
	walk("", configKeys)

	var src strings.Builder
	for _, path := range paths {
		v, ok := values[path]
		require.True(t, ok, "no test value for the listed key %q", path)
		src.WriteString(path + " = " + v + "\n")
	}
	assert.Len(t, paths, len(values), "a test value has no listed key")

	cfg, _, err := runCmd(t, src.String(), "--freebsd-fib", "2")
	require.NoError(t, err)
	defaults, _ := runWithTOML(t, "")
	for _, path := range paths {
		if strings.HasSuffix(path, ".rules") {
			continue
		}
		assert.True(t, cfg.IsSet(path), "%s is marked", path)

		alone, _ := runWithTOML(t, path+" = "+values[path]+"\n")
		unmarked := *alone
		unmarked.set = nil
		assert.NotEqual(t, defaults, &unmarked, "%s is read", path)
	}
}

func TestConfig_NeedsTCPStack(t *testing.T) {
	tcs := []struct {
		name   string
		config Config
		expect bool
	}{
		{
			name: "global https fake count > 0",
			config: Config{
				RuntimeConfig: RuntimeConfig{
					Desync: DesyncOptions{TLSFakePreflight: uint8(1)},
				},
			},
			expect: true,
		},
		{
			name: "rule https fake count > 0",
			config: Config{
				Rules: RuleSets{TLS: []Rule[DesyncOptions]{
					{
						Settings: DesyncOptions{TLSFakePreflight: uint8(1)},
						Keys:     ruleKeys("tls-fake-preflight"),
					},
				}},
			},
			expect: true,
		},
		{
			name: "skipped https fakes",
			config: Config{
				RuntimeConfig: RuntimeConfig{
					Desync: DesyncOptions{
						TLSSkip: true, TLSFakePreflight: 1, TLSFakeStutter: 1,
					},
				},
			},
			expect: false,
		},
		{
			name: "skipped base, rule https fakes",
			config: Config{
				RuntimeConfig: RuntimeConfig{
					Desync: DesyncOptions{TLSSkip: true},
				},
				Rules: RuleSets{TLS: []Rule[DesyncOptions]{
					{
						Settings: DesyncOptions{TLSFakeStutter: 1},
						Keys:     ruleKeys("tls-fake-stutter"),
					},
				}},
			},
			expect: true,
		},
		{
			name: "skipped base with fakes, a rule with a common key alone",
			config: Config{
				RuntimeConfig: RuntimeConfig{
					Desync: DesyncOptions{TLSSkip: true, TLSFakePreflight: 3},
				},
				Rules: RuleSets{TLS: []Rule[DesyncOptions]{{
					Settings: DesyncOptions{TLSSkip: true, TLSFakePreflight: 3, FakeTTLMin: 2},
					Keys:     ruleKeys("fake-ttl-min"),
				}}},
			},
			expect: false,
		},
		{
			name: "skipped base with fakes, a rule clears the skip",
			config: Config{
				RuntimeConfig: RuntimeConfig{
					Desync: DesyncOptions{TLSSkip: true, TLSFakePreflight: 3},
				},
				Rules: RuleSets{TLS: []Rule[DesyncOptions]{{
					Settings: DesyncOptions{TLSFakePreflight: 3, TLSSplitDisorder: true},
					Keys:     ruleKeys("tls-split-disorder"),
				}}},
			},
			expect: true,
		},
		{
			name: "a rule's fakes, skipped by itself, unskipped by another rule",
			config: Config{
				RuntimeConfig: RuntimeConfig{Desync: DesyncOptions{TLSSkip: true}},
				Rules: RuleSets{TLS: []Rule[DesyncOptions]{
					{
						Settings: DesyncOptions{TLSSkip: true, TLSFakePreflight: 3},
						Keys:     ruleKeys("tls-skip", "tls-fake-preflight"),
					},
					{Settings: DesyncOptions{TLSSkip: false}, Keys: ruleKeys("tls-skip")},
				}},
			},
			expect: true,
		},
		{
			name: "udp fake count alone is not TCP",
			config: Config{
				RuntimeConfig: RuntimeConfig{
					Desync: DesyncOptions{UDPFakePreflight: uint8(1)},
				},
			},
			expect: false,
		},
		{
			name:   "none",
			config: Config{},
			expect: false,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expect, tc.config.NeedsTCPStack())
		})
	}
}

func TestConfig_NeedsUDPStack(t *testing.T) {
	tcs := []struct {
		name   string
		config Config
		expect bool
	}{
		{
			name: "global udp fake count > 0",
			config: Config{
				RuntimeConfig: RuntimeConfig{
					Desync: DesyncOptions{UDPFakePreflight: uint8(1)},
				},
			},
			expect: true,
		},
		{
			name: "rule udp fake count > 0",
			config: Config{
				Rules: RuleSets{UDP: []Rule[DesyncOptions]{
					{
						Settings: DesyncOptions{UDPFakePreflight: uint8(1)},
						Keys:     ruleKeys("udp-fake-preflight"),
					},
				}},
			},
			expect: true,
		},
		{
			name: "skipped udp fakes",
			config: Config{
				RuntimeConfig: RuntimeConfig{
					Desync: DesyncOptions{UDPSkip: true, UDPFakePreflight: 1},
				},
				Rules: RuleSets{UDP: []Rule[DesyncOptions]{
					{
						Settings: DesyncOptions{UDPSkip: true, UDPFakePreflight: 1},
						Keys:     ruleKeys("udp-skip", "udp-fake-preflight"),
					},
				}},
			},
			expect: false,
		},
		{
			name: "skipped base, rule udp fakes",
			config: Config{
				RuntimeConfig: RuntimeConfig{
					Desync: DesyncOptions{UDPSkip: true},
				},
				Rules: RuleSets{UDP: []Rule[DesyncOptions]{
					{
						Settings: DesyncOptions{UDPFakePreflight: 1},
						Keys:     ruleKeys("udp-fake-preflight"),
					},
				}},
			},
			expect: true,
		},
		{
			name: "global quic fakes",
			config: Config{
				RuntimeConfig: RuntimeConfig{
					Desync: DesyncOptions{QUICFakePreflight: 1},
				},
			},
			expect: true,
		},
		{
			name: "rule quic fakes",
			config: Config{
				Rules: RuleSets{QUIC: []Rule[DesyncOptions]{
					{
						Settings: DesyncOptions{QUICFakePreflight: 1},
						Keys:     ruleKeys("quic-fake-preflight"),
					},
				}},
			},
			expect: true,
		},
		{
			name: "quic mode and fake count from two rules",
			config: Config{
				RuntimeConfig: RuntimeConfig{
					Desync: DesyncOptions{QUICMode: QUICModeDrop},
				},
				Rules: RuleSets{QUIC: []Rule[DesyncOptions]{
					{
						Settings: DesyncOptions{QUICMode: QUICModeFake},
						Keys:     ruleKeys("quic-mode"),
					},
					{
						Settings: DesyncOptions{QUICMode: QUICModeDrop, QUICFakePreflight: 3},
						Keys:     ruleKeys("quic-fake-preflight"),
					},
				}},
			},
			expect: true,
		},
		{
			name: "rule quic drop needs no raw socket",
			config: Config{
				RuntimeConfig: RuntimeConfig{
					Desync: DesyncOptions{QUICMode: QUICModeDrop},
				},
				Rules: RuleSets{QUIC: []Rule[DesyncOptions]{{
					Settings: DesyncOptions{QUICMode: QUICModeDrop, QUICFakePreflight: 1},
					Keys:     ruleKeys("quic-mode", "quic-fake-preflight"),
				}}},
			},
			expect: false,
		},
		{
			name: "quic drop needs no raw socket",
			config: Config{
				RuntimeConfig: RuntimeConfig{
					Desync: DesyncOptions{
						QUICMode: QUICModeDrop, QUICFakePreflight: 1,
					},
				},
			},
			expect: false,
		},
		{
			name: "skipped quic fakes",
			config: Config{
				RuntimeConfig: RuntimeConfig{
					Desync: DesyncOptions{QUICSkip: true, QUICFakePreflight: 1},
				},
			},
			expect: false,
		},
		{
			name: "https fake count alone is not UDP",
			config: Config{
				RuntimeConfig: RuntimeConfig{
					Desync: DesyncOptions{TLSFakePreflight: uint8(1)},
				},
			},
			expect: false,
		},
		{
			name:   "none",
			config: Config{},
			expect: false,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expect, tc.config.NeedsUDPStack())
		})
	}
}

func TestConfig_NeedsRoute(t *testing.T) {
	tcs := []struct {
		name   string
		config Config
		expect bool
	}{
		{
			name: "http without fake packets",
			config: Config{
				App: AppOptions{Mode: AppModeHTTP},
			},
			expect: false,
		},
		{
			name: "http with https fake count > 0",
			config: Config{
				App: AppOptions{Mode: AppModeHTTP},
				RuntimeConfig: RuntimeConfig{
					Desync: DesyncOptions{TLSFakePreflight: uint8(1)},
				},
			},
			expect: true,
		},
		{
			name: "http with udp fake count > 0",
			config: Config{
				App: AppOptions{Mode: AppModeHTTP},
				RuntimeConfig: RuntimeConfig{
					Desync: DesyncOptions{UDPFakePreflight: uint8(1)},
				},
			},
			expect: true,
		},
		{
			name: "http with rule https fake count > 0",
			config: Config{
				App: AppOptions{Mode: AppModeHTTP},
				Rules: RuleSets{TLS: []Rule[DesyncOptions]{
					{
						Settings: DesyncOptions{TLSFakePreflight: uint8(1)},
						Keys:     ruleKeys("tls-fake-preflight"),
					},
				}},
			},
			expect: true,
		},
		{
			name: "socks5 without fake packets",
			config: Config{
				App: AppOptions{Mode: AppModeSOCKS5},
			},
			expect: false,
		},
		{
			name: "socks5 with https fake count > 0",
			config: Config{
				App: AppOptions{Mode: AppModeSOCKS5},
				RuntimeConfig: RuntimeConfig{
					Desync: DesyncOptions{TLSFakePreflight: uint8(1)},
				},
			},
			expect: true,
		},
		{
			name: "socks5 with udp fake count > 0",
			config: Config{
				App: AppOptions{Mode: AppModeSOCKS5},
				RuntimeConfig: RuntimeConfig{
					Desync: DesyncOptions{UDPFakePreflight: uint8(1)},
				},
			},
			expect: true,
		},
		{
			name: "socks5 with rule https fake count > 0",
			config: Config{
				App: AppOptions{Mode: AppModeSOCKS5},
				Rules: RuleSets{TLS: []Rule[DesyncOptions]{
					{
						Settings: DesyncOptions{TLSFakePreflight: uint8(1)},
						Keys:     ruleKeys("tls-fake-preflight"),
					},
				}},
			},
			expect: true,
		},
		{
			name: "tun without fake packets",
			config: Config{
				App: AppOptions{Mode: AppModeTUN},
			},
			expect: true,
		},
		{
			name: "tun with https fake count > 0",
			config: Config{
				App: AppOptions{Mode: AppModeTUN},
				RuntimeConfig: RuntimeConfig{
					Desync: DesyncOptions{TLSFakePreflight: uint8(1)},
				},
			},
			expect: true,
		},
		{
			name: "tun with udp fake count > 0",
			config: Config{
				App: AppOptions{Mode: AppModeTUN},
				RuntimeConfig: RuntimeConfig{
					Desync: DesyncOptions{UDPFakePreflight: uint8(1)},
				},
			},
			expect: true,
		},
		{
			name: "tun with rule https fake count > 0",
			config: Config{
				App: AppOptions{Mode: AppModeTUN},
				Rules: RuleSets{TLS: []Rule[DesyncOptions]{
					{
						Settings: DesyncOptions{TLSFakePreflight: uint8(1)},
						Keys:     ruleKeys("tls-fake-preflight"),
					},
				}},
			},
			expect: true,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expect, tc.config.NeedsRoute())
		})
	}
}

func TestConfig_DisableIPv6(t *testing.T) {
	const rules = `
[[connection.rules]]
name = "both"
match = { domains = ["b.example"] }
ip-family = ["ipv4", "ipv6"]

[[connection.rules]]
name = "ipv4"
match = { domains = ["c.example"] }
ip-family = ["ipv4"]

[[connection.rules]]
name = "ipv6"
match = { domains = ["d.example"] }
ip-family = ["ipv6"]

[[connection.rules]]
name = "unset"
match = { domains = ["e.example"] }
tcp-timeout = 1000

[[dns.rules]]
name = "dns"
match = { domains = ["e.example"] }
mode = "https"
`
	for _, mode := range []string{"http", "tun"} {
		t.Run(mode, func(t *testing.T) {
			// tun mode needs a FIB on FreeBSD.
			cfg, _ := runWithTOML(t, rules, "--app-mode", mode, "--freebsd-fib", "2")
			require.True(t, cfg.IPv6Enabled())
			require.Equal(t, DNSQueryAll, cfg.DNS.QType)

			cfg.DisableIPv6()

			assert.False(t, cfg.IPv6Enabled())
			assert.Equal(t, IPFamilyIPv4, cfg.Conn.IPFamily)
			assert.Equal(t, DNSQueryIPv4, cfg.DNS.QType)

			want := map[string]IPFamily{
				"both": IPFamilyIPv4, "ipv4": IPFamilyIPv4, "ipv6": 0, "unset": IPFamilyIPv4,
			}
			names := []string{}
			for _, r := range cfg.Rules.Conn {
				names = append(names, r.Name)
				assert.Equal(t, want[r.Name], r.Settings.IPFamily, r.Name)
			}
			assert.Equal(t, []string{"both", "ipv4", "ipv6", "unset"}, names)
		})
	}

	t.Run("global ipv6 alone", func(t *testing.T) {
		cfg, _ := runWithTOML(t, "", "--ip-family", "ipv6")
		require.Equal(t, DNSQueryIPv6, cfg.DNS.QType)

		cfg.DisableIPv6()

		assert.Equal(t, IPFamily(0), cfg.Conn.IPFamily)
		assert.Equal(t, DNSQueryIPv4, cfg.DNS.QType)
		assert.False(t, cfg.IPv6Enabled())
	})
}

func TestConfig_NeedsPickedSafeSNI(t *testing.T) {
	tlsFakes := DesyncOptions{TLSFakePreflight: 1}
	quicFakes := DesyncOptions{QUICMode: QUICModeFake, QUICFakePreflight: 1}
	setSafeSNI := map[string]bool{"desync.safe-sni": true}
	tlsRule := func(keys ...string) Rule[DesyncOptions] {
		return Rule[DesyncOptions]{
			Settings: tlsFakes,
			Keys:     ruleKeys(append(keys, "tls-fake-preflight")...),
		}
	}
	quicRule := func(keys ...string) Rule[DesyncOptions] {
		return Rule[DesyncOptions]{
			Settings: quicFakes,
			Keys:     ruleKeys(append(keys, "quic-mode", "quic-fake-preflight")...),
		}
	}
	socks5 := AppOptions{Mode: AppModeSOCKS5}
	tcs := []struct {
		name   string
		config Config
		expect bool
	}{
		{
			name:   "global tls fakes without data",
			config: Config{RuntimeConfig: RuntimeConfig{Desync: tlsFakes}},
			expect: true,
		},
		{
			name:   "rule tls fakes without data",
			config: Config{Rules: RuleSets{TLS: []Rule[DesyncOptions]{tlsRule()}}},
			expect: true,
		},
		{
			name: "global quic fakes outside http mode",
			config: Config{
				App:           socks5,
				RuntimeConfig: RuntimeConfig{Desync: quicFakes},
			},
			expect: true,
		},
		{
			name: "rule quic fakes outside http mode",
			config: Config{
				App:   socks5,
				Rules: RuleSets{QUIC: []Rule[DesyncOptions]{quicRule()}},
			},
			expect: true,
		},
		{
			name: "quic fakes only, in http mode",
			config: Config{
				App:           AppOptions{Mode: AppModeHTTP},
				RuntimeConfig: RuntimeConfig{Desync: quicFakes},
				Rules:         RuleSets{QUIC: []Rule[DesyncOptions]{quicRule()}},
			},
			expect: false,
		},
		{
			name: "global fakes with a set safe-sni",
			config: Config{
				App:           socks5,
				RuntimeConfig: RuntimeConfig{Desync: tlsFakes},
				set:           setSafeSNI,
			},
			expect: false,
		},
		{
			name: "rule fakes inherit a set global safe-sni",
			config: Config{
				App:   socks5,
				Rules: RuleSets{QUIC: []Rule[DesyncOptions]{quicRule()}},
				set:   setSafeSNI,
			},
			expect: false,
		},
		{
			name: "only a rule with its own safe-sni sends fakes",
			config: Config{
				App: socks5,
				Rules: RuleSets{
					TLS:  []Rule[DesyncOptions]{tlsRule("safe-sni"), {}},
					QUIC: []Rule[DesyncOptions]{quicRule("safe-sni")},
				},
			},
			expect: false,
		},
		{
			name: "a rule sets another option",
			config: Config{Rules: RuleSets{TLS: []Rule[DesyncOptions]{
				tlsRule("tls-split"),
			}}},
			expect: true,
		},
		{
			name: "tls fakes with their own data",
			config: Config{RuntimeConfig: RuntimeConfig{Desync: DesyncOptions{
				TLSFakePreflight: 1, TLSFakePreflightData: []byte{0x16},
			}}},
			expect: false,
		},
		{
			name: "skipped tls",
			config: Config{RuntimeConfig: RuntimeConfig{Desync: DesyncOptions{
				TLSFakePreflight: 1, TLSSkip: true,
			}}},
			expect: false,
		},
		{
			name: "tls stutter alone",
			config: Config{RuntimeConfig: RuntimeConfig{Desync: DesyncOptions{
				TLSFakeStutter: 1,
			}}},
			expect: false,
		},
		{
			name: "quic drop",
			config: Config{App: socks5, RuntimeConfig: RuntimeConfig{Desync: DesyncOptions{
				QUICMode: QUICModeDrop, QUICFakePreflight: 1,
			}}},
			expect: false,
		},
		{
			name: "udp fakes",
			config: Config{App: socks5, RuntimeConfig: RuntimeConfig{Desync: DesyncOptions{
				UDPFakePreflight: 1,
			}}},
			expect: false,
		},
		{
			name:   "none",
			config: Config{},
			expect: false,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expect, tc.config.NeedsPickedSafeSNI())
		})
	}
}

func TestConfig_SetSafeSNI(t *testing.T) {
	const rules = `
[[desync.rules]]
name = "own"
match = { domains = ["b.example"] }
safe-sni = "rule.example"

[[desync.rules]]
name = "tls"
match = { domains = ["c.example"] }
tls-split-disorder = true

[[desync.rules]]
name = "quic"
match = { domains = ["d.example"] }
quic-mode = "drop"
`
	defaultName := DefaultConfig().Desync.SafeSNI
	// safeSNIs returns the safe-sni of each tls and quic rule, by name.
	safeSNIs := func(cfg *Config) map[string]string {
		got := map[string]string{}
		for _, r := range cfg.Rules.TLS {
			got["tls "+r.Name] = r.Settings.SafeSNI
		}
		for _, r := range cfg.Rules.QUIC {
			got["quic "+r.Name] = r.Settings.SafeSNI
		}
		return got
	}

	t.Run("sets the base name where it is not set", func(t *testing.T) {
		cfg, _ := runWithTOML(t, rules)
		require.Equal(t, defaultName, cfg.Desync.SafeSNI)
		before := safeSNIs(cfg)

		cfg.SetSafeSNI("picked.example")

		assert.Equal(t, "picked.example", cfg.Desync.SafeSNI)
		// The rules are left alone: only those with their own safe-sni
		// apply one, which is kept.
		assert.Equal(t, before, safeSNIs(cfg))
		assert.Equal(t, "rule.example", safeSNIs(cfg)["tls own"])
	})

	// The user's value counts as set even when it is the default.
	for _, tc := range []struct {
		name string
		toml string
		args []string
	}{
		{name: "by flag", toml: rules, args: []string{"--desync-safe-sni", defaultName}},
		{name: "in TOML", toml: "desync.safe-sni = \"" + defaultName + "\"\n" + rules},
	} {
		t.Run("keeps a global safe-sni set "+tc.name, func(t *testing.T) {
			cfg, _ := runWithTOML(t, tc.toml, tc.args...)

			cfg.SetSafeSNI("picked.example")

			assert.Equal(t, defaultName, cfg.Desync.SafeSNI)
			assert.Equal(t, defaultName, safeSNIs(cfg)["tls tls"])
		})
	}
}

func TestConfig_IsSet(t *testing.T) {
	t.Run("nil receiver", func(t *testing.T) {
		var cfg *Config
		assert.False(t, cfg.IsSet("desync"))
	})

	t.Run("defaults are not set", func(t *testing.T) {
		cfg, _ := runWithTOML(t, "")
		assert.False(t, cfg.IsSet("desync.safe-sni"))
		assert.False(t, cfg.IsSet("desync"))
	})

	t.Run("rule arrays are not set", func(t *testing.T) {
		cfg, _ := runWithTOML(t, `
[[dns.rules]]
match = { domains = ["a.example"] }
mode = "https"
[[connection.rules]]
match = { domains = ["a.example"] }
tcp-timeout = 100
[[desync.rules]]
match = { domains = ["a.example"] }
safe-sni = "rule.example"
quic-mode = "drop"
udp-skip = true
`)
		for _, key := range []string{
			"dns", "connection", "desync", "desync.rules", "desync.safe-sni",
			"desync.quic-mode", "desync.udp-skip",
		} {
			assert.False(t, cfg.IsSet(key), key)
		}
	})

	cfg, _ := runWithTOML(t, `
[desync]
quic-mode = "drop"
fake-ttl-default = 5

[[desync.rules]]
match = { domains = ["a.example"] }
safe-sni = "rule.example"
`, "--desync-tls-skip")
	tcs := []struct {
		key    string
		expect bool
	}{
		{"desync.quic-mode", true},
		{"desync.quic", false},
		{"desync", false},
		{"desync.quic-mod", false},
		{"desync.quic-modex", false},
		{"desync.quic-mode.x", false},
		{"desync.quic-skip", false},
		{"desync.fake-ttl-default", true},
		{"desync.fake-ttl", false},
		{"connection", false},
		{"desync.tls-skip", true},
		{"desync.tls", false},
		{"desync.safe-sni", false},
		{"desync.rules", false},
		{"", false},
	}
	for _, tc := range tcs {
		t.Run(fmt.Sprintf("%q", tc.key), func(t *testing.T) {
			assert.Equal(t, tc.expect, cfg.IsSet(tc.key))
		})
	}
}

func TestConfig_IPv6Enabled(t *testing.T) {
	rulesWith := func(families ...IPFamily) RuleSets {
		var sets RuleSets
		for _, f := range families {
			sets.Conn = append(sets.Conn, Rule[ConnOptions]{
				Settings: ConnOptions{IPFamily: f}, Keys: ruleKeys("ip-family"),
			})
		}
		return sets
	}
	withFamily := func(mode AppModeType, global IPFamily, rules RuleSets) Config {
		cfg := Config{App: AppOptions{Mode: mode}, Rules: rules}
		cfg.Conn.IPFamily = global
		return cfg
	}

	tcs := []struct {
		name   string
		config Config
		expect bool
	}{
		{
			name:   "global ipv4",
			config: withFamily(AppModeHTTP, IPFamilyIPv4, RuleSets{}),
			expect: false,
		},
		{
			name:   "global both",
			config: withFamily(AppModeHTTP, IPFamilyIPv4|IPFamilyIPv6, RuleSets{}),
			expect: true,
		},
		{
			name:   "global ipv6",
			config: withFamily(AppModeHTTP, IPFamilyIPv6, RuleSets{}),
			expect: true,
		},
		{
			name: "a rule with ipv6",
			config: withFamily(
				AppModeSOCKS5, IPFamilyIPv4, rulesWith(IPFamilyIPv4, IPFamilyIPv6),
			),
			expect: true,
		},
		{
			name:   "rules without ipv6",
			config: withFamily(AppModeSOCKS5, IPFamilyIPv4, rulesWith(IPFamilyIPv4)),
			expect: false,
		},
		{
			name:   "tun with global ipv6",
			config: withFamily(AppModeTUN, IPFamilyIPv4|IPFamilyIPv6, RuleSets{}),
			expect: true,
		},
		{
			name: "tun ignores the rules",
			config: withFamily(
				AppModeTUN, IPFamilyIPv4, rulesWith(IPFamilyIPv4|IPFamilyIPv6),
			),
			expect: false,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expect, tc.config.IPv6Enabled())
		})
	}
}

// TestConfig_RuleMethods checks the methods that read the rules on loaded
// configs, written with the rule arrays of each kind.
func TestConfig_RuleMethods(t *testing.T) {
	const match = "match = { domains = [\"a.example\"] }\n"
	tcs := []struct {
		name             string
		toml             string
		args             []string
		tcp, udp, picked bool
		ipv6             bool
	}{
		{
			name:   "tls rule with fakes",
			toml:   "[[desync.rules]]\n" + match + "tls-fake-preflight = 1\n",
			tcp:    true,
			picked: true,
		},
		{
			name: "tls rule with fakes and its own safe-sni",
			toml: "[[desync.rules]]\n" + match + "tls-fake-preflight = 1\nsafe-sni = \"a.example\"\n",
			tcp:  true,
		},
		{
			name:   "quic rule with fakes",
			toml:   "[[desync.rules]]\n" + match + "quic-fake-preflight = 1\n",
			args:   []string{"--app-mode", "socks5"},
			udp:    true,
			picked: true,
		},
		{
			name: "quic rule with fakes in http mode",
			toml: "[[desync.rules]]\n" + match + "quic-fake-preflight = 1\n",
			udp:  true,
		},
		{
			name: "udp rule with fakes",
			toml: "[[desync.rules]]\n" + match + "udp-fake-preflight = 1\n",
			udp:  true,
		},
		{
			name: "connection rule with ipv6",
			toml: "[[connection.rules]]\n" + match + "ip-family = [\"ipv6\"]\n",
			ipv6: true,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			// ipv6 is off globally, so only a rule can turn it on.
			cfg, _ := runWithTOML(
				t, tc.toml, append([]string{"--ip-family", "ipv4"}, tc.args...)...,
			)
			assert.Equal(t, tc.tcp, cfg.NeedsTCPStack(), "NeedsTCPStack")
			assert.Equal(t, tc.udp, cfg.NeedsUDPStack(), "NeedsUDPStack")
			assert.Equal(t, tc.picked, cfg.NeedsPickedSafeSNI(), "NeedsPickedSafeSNI")
			assert.Equal(t, tc.ipv6, cfg.IPv6Enabled(), "IPv6Enabled")
		})
	}
}

func TestIPFamilyOption(t *testing.T) {
	tcs := []struct {
		name    string
		toml    string
		args    []string
		want    IPFamily
		qType   DNSQueryType
		wantErr string
	}{
		{
			name:  "default",
			want:  IPFamilyIPv4 | IPFamilyIPv6,
			qType: DNSQueryAll,
		},
		{
			name:  "ipv4",
			toml:  "[connection]\nip-family = [\"ipv4\"]\n",
			want:  IPFamilyIPv4,
			qType: DNSQueryIPv4,
		},
		{
			name:  "ipv6",
			toml:  "[connection]\nip-family = [\"ipv6\"]\n",
			want:  IPFamilyIPv6,
			qType: DNSQueryIPv6,
		},
		{
			name:  "both in any order",
			toml:  "[connection]\nip-family = [\"ipv6\", \"ipv4\"]\n",
			want:  IPFamilyIPv4 | IPFamilyIPv6,
			qType: DNSQueryAll,
		},
		{
			name:  "flag wins over the toml",
			toml:  "[connection]\nip-family = [\"ipv4\"]\n",
			args:  []string{"--ip-family", "ipv6"},
			want:  IPFamilyIPv6,
			qType: DNSQueryIPv6,
		},
		{
			name:    "empty",
			toml:    "[connection]\nip-family = []\n",
			wantErr: `field "ip-family": must have at least one of: ipv4, ipv6`,
		},
		{
			name:    "duplicate",
			toml:    "[connection]\nip-family = [\"ipv6\", \"ipv6\"]\n",
			wantErr: `field "ip-family": value 'ipv6' is given twice`,
		},
		{
			name:    "unknown",
			toml:    "[connection]\nip-family = [\"inet\"]\n",
			wantErr: `field "ip-family": value 'inet' is invalid (allowed: ipv4, ipv6)`,
		},
		{
			name:    "not a list",
			toml:    "[connection]\nip-family = \"ipv4\"\n",
			wantErr: `field "ip-family": expected list, got string`,
		},
		{
			name:    "not a string",
			toml:    "[connection]\nip-family = [4]\n",
			wantErr: `field "ip-family": item 0: expected string, got int64`,
		},
		{
			name:    "the removed app ipv6",
			toml:    "[app]\nipv6 = false\n",
			wantErr: "unknown key 'app.ipv6'",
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
			assert.Equal(t, tc.want, cfg.Conn.IPFamily)
			assert.Equal(t, tc.qType, cfg.DNS.QType)
		})
	}
}

func TestIPFamilyOption_Rules(t *testing.T) {
	const rules = `
[[connection.rules]]
name = "unset"
match = { domains = ["a.example"] }
tcp-timeout = 1000

[[connection.rules]]
name = "ipv6"
match = { domains = ["b.example"] }
ip-family = ["ipv6"]

[[connection.rules]]
name = "ipv4"
match = { domains = ["c.example"] }
ip-family = ["ipv4"]
`

	tcs := []struct {
		name   string
		global string
		want   []IPFamily // per rule: unset, ipv6, ipv4
	}{
		{
			name:   "global ipv4",
			global: "[connection]\nip-family = [\"ipv4\"]\n",
			want:   []IPFamily{IPFamilyIPv4, IPFamilyIPv6, IPFamilyIPv4},
		},
		{
			name:   "global default",
			global: "",
			want:   []IPFamily{IPFamilyIPv4 | IPFamilyIPv6, IPFamilyIPv6, IPFamilyIPv4},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			cfg, _ := runWithTOML(t, tc.global+rules)
			require.Len(t, cfg.Rules.Conn, len(tc.want))
			for i, want := range tc.want {
				r := cfg.Rules.Conn[i]
				assert.Equal(t, want, r.Settings.IPFamily, r.Name)
				assert.Equal(t, r.Name != "unset", r.IsSet("ip-family"), r.Name)
			}
		})
	}

	for _, tc := range []struct {
		name, value, wantErr string
	}{
		{"empty", "[]", "must have at least one of"},
		{"duplicate", `["ipv4", "ipv4"]`, "is given twice"},
		{"unknown", `["ipv5"]`, "is invalid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := runCmd(t, `
[[connection.rules]]
match = { domains = ["a.example"] }
ip-family = `+tc.value+"\n")
			assert.ErrorContains(t, err, "connection.rules[0]")
			assert.ErrorContains(t, err, tc.wantErr)
		})
	}

	t.Run("the removed ipv6", func(t *testing.T) {
		_, _, err := runCmd(t, `
[[connection.rules]]
match = { domains = ["a.example"] }
ipv6 = false
`)
		assert.ErrorContains(t, err, "connection.rules[0]: unknown key 'ipv6'")
	})
}

func TestFakePreflight(t *testing.T) {
	t.Run("flags", func(t *testing.T) {
		cfg, warns := runWithTOML(
			t,
			"",
			"--desync-tls-fake-preflight",
			"3",
			"--desync-udp-fake-preflight",
			"4",
		)
		assert.Equal(t, uint8(3), cfg.Desync.TLSFakePreflight)
		assert.Equal(t, uint8(4), cfg.Desync.UDPFakePreflight)
		assert.Empty(t, warns)
	})

	// --tls-fake-count and --udp-fake-preflight were never released.
	t.Run("unreleased flags are rejected", func(t *testing.T) {
		for _, name := range []string{"--tls-fake-count", "--tls-fake-preflight", "--udp-fake-preflight"} {
			_, _, err := runCmd(t, "", name, "3")
			assert.Error(t, err, name)
		}
	})

	t.Run("toml", func(t *testing.T) {
		cfg, warns := runWithTOML(
			t,
			"[desync]\ntls-fake-preflight = 3\nudp-fake-preflight = 4\n",
		)
		assert.Equal(t, uint8(3), cfg.Desync.TLSFakePreflight)
		assert.Equal(t, uint8(4), cfg.Desync.UDPFakePreflight)
		assert.Empty(t, warns)
	})

	t.Run("fake-preflight-data in toml", func(t *testing.T) {
		cfg, _ := runWithTOML(t, `
[desync]
tls-fake-preflight-data = [0x01]
udp-fake-preflight-data = [0x02]
`)
		assert.Equal(t, []byte{1}, cfg.Desync.TLSFakePreflightData)
		assert.Equal(t, []byte{2}, cfg.Desync.UDPFakePreflightData)
	})

	t.Run("rule", func(t *testing.T) {
		cfg, _ := runWithTOML(t, `
[[desync.rules]]
name = "r"
match = { domains = ["example.com"] }
tls-fake-preflight = 3
`)
		require.Len(t, cfg.Rules.TLS, 1)
		assert.Equal(t, uint8(3), cfg.Rules.TLS[0].Settings.TLSFakePreflight)
	})
}

func TestTLSSplitOption(t *testing.T) {
	chunk := func(sizes ...int) TLSSplit {
		return TLSSplit{Mode: TLSSplitChunk, ChunkSizes: sizes}
	}

	t.Run("flag sets the split", func(t *testing.T) {
		cfg, warns := runWithTOML(t, "", "--desync-tls-split", "mode=chunk:size=12..13")
		assert.Equal(t, chunk(12, 13), cfg.Desync.TLSSplit)
		assert.Empty(t, warns)
	})

	t.Run("toml sets the split", func(t *testing.T) {
		cfg, _ := runWithTOML(t, "[desync]\ntls-split = \"mode=chunk:size=12\"\n")
		assert.Equal(t, chunk(12), cfg.Desync.TLSSplit)
	})

	t.Run("custom positions", func(t *testing.T) {
		cfg, _ := runWithTOML(
			t, "", "--desync-tls-split", "mode=custom:pos=1..3,sni-1..3,end-10",
		)
		assert.Equal(t, TLSSplit{Mode: TLSSplitCustom, Positions: []SegmentPlan{
			{Anchor: SegmentAnchorStart, Min: 1, Max: 3},
			{Anchor: SegmentAnchorSNI, Min: -3, Max: -1},
			{Anchor: SegmentAnchorEnd, Min: -10, Max: -10},
		}}, cfg.Desync.TLSSplit)
	})

	t.Run("a split replaces the whole split it overrides", func(t *testing.T) {
		cfg, _ := runWithTOML(t, "[desync]\ntls-split = \"mode=chunk\"\n")
		assert.Equal(t, chunk(DefaultChunkSize), cfg.Desync.TLSSplit)

		cfg, _ = runWithTOML(
			t,
			"[desync]\ntls-split = \"mode=chunk:size=12\"\n",
			"--desync-tls-split",
			"mode=chunk",
		)
		assert.Equal(t, chunk(DefaultChunkSize), cfg.Desync.TLSSplit, "not the TOML size")

		cfg, _ = runWithTOML(t, `
[desync]
tls-split = "mode=chunk:size=1"

[[desync.rules]]
name = "r"
match = { domains = ["example.com"] }
tls-split = "mode=chunk"
`)
		require.Len(t, cfg.Rules.TLS, 1)
		assert.Equal(
			t,
			chunk(DefaultChunkSize),
			cfg.Rules.TLS[0].Settings.TLSSplit,
			"not the base size",
		)
	})

	t.Run("invalid values are rejected", func(t *testing.T) {
		for _, v := range []string{
			"chunk", "mode=chunk:size=0", "mode=chunk:size=256", "mode=chunk:size=abc",
			"mode=sni:size=3", "mode=custom", "mode=custom:pos=-10", "mode=first-byte",
		} {
			_, _, err := runCmd(t, "", "--desync-tls-split", v)
			assert.Error(t, err, v)
			_, _, err = runCmd(t, "[desync]\ntls-split = \""+v+"\"\n")
			assert.Error(t, err, v)
		}
	})

	t.Run("removed names are not options", func(t *testing.T) {
		for _, toml := range []string{
			"[desync]\ntls-split-mode = \"chunk\"\n",
			"[desync]\ntls-disorder = true\n",
			"[desync]\ntls-custom-split = [{ from = \"head\", at = 1 }]\n",
			"[desync]\ntls-chunk-size = 12\n",
			"[desync]\ntls-custom-segments = [{ from = \"head\", at = 1 }]\n",
			"[[desync.rules]]\nmatch = { domains = [\"example.com\"] }\ntls-chunk-size = 12\n",
		} {
			_, _, err := runCmd(t, toml)
			assert.ErrorContains(t, err, "unknown key", toml)
		}
		for _, args := range [][]string{
			{"--desync-tls-split-mode", "chunk"},
			{"--desync-tls-disorder"},
			{"--desync-tls-chunk-size", "12"},
			{"--https-chunk-size", "12"},
		} {
			_, _, err := runCmd(t, "", args...)
			assert.Error(t, err, args)
		}
	})
}

func TestHelpListsCurrentFlagsOnly(t *testing.T) {
	var out bytes.Buffer
	cmd := CreateCommand(
		func(context.Context, string, *Config) error { return nil },
		"v0.0.0", "commit", "build",
	)
	cmd.Writer = &out
	require.NoError(t, cmd.Run(context.Background(), []string{"spoofdpi", "--help"}))

	for _, name := range []string{
		"--desync-fake-ttl-default", "--desync-fake-ttl-offset",
		"--desync-fake-ttl-min", "--desync-fake-ttl-max",
		"--desync-tls-fake-preflight", "--desync-tls-fake-preflight-data",
		"--desync-tls-split", "--desync-tls-split-disorder", "--desync-tls-skip",
		"--desync-tls-fake-stutter", "--desync-tls-fake-seq-offset",
		"--desync-tls-fake-ack-offset", "--desync-tls-fake-bad-md5sig",
		"--desync-tls-syn-ack-timeout",
		"--desync-udp-fake-preflight", "--desync-udp-fake-preflight-data", "--desync-udp-skip",
		"--udp-idle-timeout", "--tcp-timeout",
	} {
		assert.Contains(t, out.String(), name)
	}
	for _, name := range []string{
		"--https-fake-count", "--https-fake-packet", "--https-disorder",
		"--https-split-mode", "--https-skip", "--https-chunk-size",
		"--udp-fake-count", "--udp-fake-packet", "--udp-skip",
		"--default-fake-ttl", "--dns-cache", "--dns-qtype", "--gateway",
		"--desync-tls-split-mode", "--desync-tls-disorder",
	} {
		assert.NotContains(t, out.String(), name)
	}
	assert.NotContains(t, out.String(), "--desync-udp-idle-timeout")
	assert.Contains(t, out.String(), "size=N..M")
}

func TestFakeTTLDefault(t *testing.T) {
	t.Run("flag", func(t *testing.T) {
		cfg, warns := runWithTOML(t, "", "--desync-fake-ttl-default", "12")
		assert.Equal(t, uint8(12), cfg.Desync.FakeTTLDefault)
		assert.Empty(t, warns)
	})

	t.Run("toml", func(t *testing.T) {
		cfg, warns := runWithTOML(t, "[desync]\nfake-ttl-default = 12\n")
		assert.Equal(t, uint8(12), cfg.Desync.FakeTTLDefault)
		assert.Empty(t, warns)
	})
}

// runCmd runs the command with the given TOML file contents (none if empty)
// and extra args. It returns the loaded config, the warnings emitted while
// loading, and the run error.
func runCmd(t *testing.T, toml string, args ...string) (*Config, []string, error) {
	t.Helper()

	warnMu.Lock()
	WarnMsgs = nil
	warnMu.Unlock()
	t.Cleanup(func() {
		warnMu.Lock()
		WarnMsgs = nil
		warnMu.Unlock()
	})

	argv := []string{"spoofdpi"}
	if toml == "" {
		argv = append(argv, "--clean")
	} else {
		path := filepath.Join(t.TempDir(), "spoofdpi.toml")
		require.NoError(t, os.WriteFile(path, []byte(toml), 0o644))
		argv = append(argv, "--config", path)
	}
	argv = append(argv, args...)

	var captured *Config
	cmd := CreateCommand(
		func(_ context.Context, _ string, cfg *Config) error {
			captured = cfg
			return nil
		},
		"v0.0.0", "commit", "build",
	)
	err := cmd.Run(context.Background(), argv)

	warnMu.Lock()
	warns := append([]string(nil), WarnMsgs...)
	warnMu.Unlock()

	return captured, warns, err
}

// runWithTOML is runCmd for runs that must succeed.
func runWithTOML(t *testing.T, toml string, args ...string) (*Config, []string) {
	t.Helper()

	cfg, warns, err := runCmd(t, toml, args...)
	require.NoError(t, err)
	require.NotNil(t, cfg)

	return cfg, warns
}

func TestTLSFlags(t *testing.T) {
	t.Run("tls flag", func(t *testing.T) {
		cfg, warns := runWithTOML(t, "", "--desync-tls-fake-preflight", "3")
		assert.Equal(t, uint8(3), cfg.Desync.TLSFakePreflight)
		assert.Empty(t, warns)
	})

	t.Run("help lists tls flags only", func(t *testing.T) {
		var out bytes.Buffer
		cmd := CreateCommand(
			func(context.Context, string, *Config) error { return nil },
			"v0.0.0", "commit", "build",
		)
		cmd.Writer = &out
		require.NoError(t, cmd.Run(context.Background(), []string{"spoofdpi", "--help"}))

		assert.Contains(t, out.String(), "--desync-tls-fake-preflight")
		assert.NotContains(t, out.String(), "--https-")
	})
}

func TestDesyncTOML(t *testing.T) {
	t.Run("flat keys", func(t *testing.T) {
		cfg, warns := runWithTOML(t, `
[desync]
fake-ttl-default = 12
fake-ttl-offset = -2
tls-fake-preflight = 3
udp-fake-preflight = 4
udp-skip = true

[connection]
tcp-timeout = 1000
`)
		assert.Equal(t, uint8(12), cfg.Desync.FakeTTLDefault)
		assert.Equal(t, int8(-2), cfg.Desync.FakeTTLOffset)
		assert.Equal(t, uint8(3), cfg.Desync.TLSFakePreflight)
		assert.Equal(t, uint8(4), cfg.Desync.UDPFakePreflight)
		assert.True(t, cfg.Desync.UDPSkip)
		assert.Equal(t, time.Second, cfg.Conn.TCPTimeout)
		assert.Empty(t, warns)
	})

	t.Run("fake-ttl in dotted and inline forms", func(t *testing.T) {
		for name, toml := range map[string]string{
			"dotted": "desync.fake-ttl-offset = -3\ndesync.fake-ttl-max = 20\n",
			"inline": "desync = { fake-ttl-offset = -3, fake-ttl-max = 20 }\n",
		} {
			t.Run(name, func(t *testing.T) {
				cfg, warns := runWithTOML(t, toml)
				want := DefaultConfig().Desync
				want.FakeTTLOffset = -3
				want.FakeTTLMax = 20
				assert.Equal(t, want, cfg.Desync)
				assert.Empty(t, warns)
			})
		}
	})

	t.Run("nested fake-ttl keys are errors", func(t *testing.T) {
		for _, toml := range []string{
			"desync.fake-ttl.offset = -3\n",
			"desync = { fake-ttl = { offset = -3 } }\n",
		} {
			_, _, err := runCmd(t, toml)
			assert.ErrorContains(t, err, "unknown key 'desync.fake-ttl'", toml)
		}
	})

	t.Run("wrong types are errors", func(t *testing.T) {
		for toml, want := range map[string]string{
			"desync = 1\n":                        "'desync' must be table type",
			"connection = 1\n":                    "non-table type connection config",
			"desync.tls-skip = 1\n":               `field "tls-skip"`,
			"desync.udp-fake-preflight = \"x\"\n": `field "udp-fake-preflight"`,
			"desync.fake-ttl-min = true\n":        `field "fake-ttl-min"`,
		} {
			_, _, err := runCmd(t, toml)
			require.Error(t, err, toml)
			assert.Contains(t, err.Error(), want, toml)
		}
	})
}

func TestDesyncTOML_Rules(t *testing.T) {
	const match = `match = { domains = ["example.com"] }`

	t.Run("inherits from the base config", func(t *testing.T) {
		cfg, _ := runWithTOML(t, `
[desync]
fake-ttl-offset = -5
tls-fake-preflight = 3
tls-split-disorder = true

[[desync.rules]]
`+match+`
tls-split-disorder = false
`)
		require.Len(t, cfg.Rules.TLS, 1)
		got := cfg.Rules.TLS[0].Settings
		assert.Equal(t, int8(-5), got.FakeTTLOffset)
		assert.Equal(t, uint8(3), got.TLSFakePreflight)
		assert.False(t, got.TLSSplitDisorder)
	})

	t.Run(
		"skip is not inherited by a rule that sets keys of its kind",
		func(t *testing.T) {
			cfg, _ := runWithTOML(t, `
[desync]
tls-skip = true
udp-skip = true

[[desync.rules]]
`+match+`
tls-split-disorder = true
udp-fake-preflight = 1
`)
			assert.True(t, cfg.Desync.TLSSkip)
			assert.True(t, cfg.Desync.UDPSkip)
			require.Len(t, cfg.Rules.TLS, 1)
			require.Len(t, cfg.Rules.UDP, 1)
			assert.False(t, cfg.Rules.TLS[0].Settings.TLSSkip)
			assert.False(t, cfg.Rules.UDP[0].Settings.UDPSkip)
		},
	)

	t.Run("match as dotted keys or an inline table", func(t *testing.T) {
		want := RuleMatch{
			Domains: []string{"example.com"},
			CIDRs:   []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
		}
		for name, rule := range map[string]string{
			"dotted": "match.domains = [\"example.com\"]\nmatch.cidrs = [\"10.0.0.0/8\"]\n",
			"inline": "match = { domains = [\"example.com\"], cidrs = [\"10.0.0.0/8\"] }\n",
		} {
			t.Run(name, func(t *testing.T) {
				cfg, _ := runWithTOML(t, "[[desync.rules]]\n"+rule+"tls-skip = true\n")
				require.Len(t, cfg.Rules.TLS, 1)
				assert.Equal(t, want, cfg.Rules.TLS[0].Match)
			})
		}
	})

	t.Run("hop count range is validated per rule", func(t *testing.T) {
		_, _, err := runCmd(
			t,
			"[[desync.rules]]\n"+match+"\nfake-ttl-min = 20\nfake-ttl-max = 10\n",
		)
		assert.ErrorContains(t, err,
			"desync.rules[0]: fake TTL min (20) must not be greater than max (10)")
	})

	t.Run("wrong types are errors", func(t *testing.T) {
		for _, rule := range []string{
			"fake-ttl-min = true", "tls-split-disorder = 1", "tls-split = 1",
			"quic-mode = 1", "udp-skip = 1",
		} {
			_, _, err := runCmd(t, "[[desync.rules]]\n"+match+"\n"+rule+"\n")
			assert.Error(t, err, rule)
		}
	})
}

func TestFakeBadMD5SigOption(t *testing.T) {
	t.Run("default off", func(t *testing.T) {
		cfg, _ := runWithTOML(t, "")
		assert.False(t, cfg.Desync.TLSFakeBadMD5Sig)
	})

	t.Run("cli", func(t *testing.T) {
		cfg, warns := runWithTOML(t, "", "--desync-tls-fake-bad-md5sig")
		assert.True(t, cfg.Desync.TLSFakeBadMD5Sig)
		assert.Empty(t, warns)
	})

	t.Run("toml and rule", func(t *testing.T) {
		cfg, _ := runWithTOML(t, `
[desync]
tls-fake-bad-md5sig = true

[[desync.rules]]
name = "r"
match = { domains = ["example.com"] }
tls-fake-bad-md5sig = false
`)
		assert.True(t, cfg.Desync.TLSFakeBadMD5Sig)
		require.Len(t, cfg.Rules.TLS, 1)
		assert.False(t, cfg.Rules.TLS[0].Settings.TLSFakeBadMD5Sig)
	})

	t.Run("cli overrides toml", func(t *testing.T) {
		cfg, _ := runWithTOML(
			t,
			"[desync]\ntls-fake-bad-md5sig = true\n",
			"--desync-tls-fake-bad-md5sig=false",
		)
		assert.False(t, cfg.Desync.TLSFakeBadMD5Sig)
	})

	t.Run("invalid values and no https alias", func(t *testing.T) {
		_, _, err := runCmd(t, "[desync]\ntls-fake-bad-md5sig = 1\n")
		assert.Error(t, err)
		_, _, err = runCmd(t, "", "--https-fake-bad-md5sig")
		assert.Error(t, err, "new option has no --https-* alias")
	})
}

func TestFakeStutterOption(t *testing.T) {
	t.Run("default off", func(t *testing.T) {
		cfg, _ := runWithTOML(t, "")
		assert.Equal(t, uint8(0), cfg.Desync.TLSFakeStutter)
		assert.False(t, cfg.Desync.TLSUsesFakes())
		assert.False(t, cfg.NeedsTCPStack())
	})

	t.Run("cli", func(t *testing.T) {
		cfg, warns := runWithTOML(t, "", "--desync-tls-fake-stutter", "2")
		assert.Equal(t, uint8(2), cfg.Desync.TLSFakeStutter)
		assert.True(t, cfg.Desync.TLSUsesFakes())
		assert.True(t, cfg.NeedsTCPStack(), "stutter alone needs packet capture")
		assert.Empty(t, warns)
	})

	t.Run("toml and rule", func(t *testing.T) {
		cfg, _ := runWithTOML(t, `
[desync]
tls-fake-stutter = 2

[[desync.rules]]
name = "r"
match = { domains = ["example.com"] }
tls-fake-stutter = 3
`)
		assert.Equal(t, uint8(2), cfg.Desync.TLSFakeStutter)
		require.Len(t, cfg.Rules.TLS, 1)
		assert.Equal(t, uint8(3), cfg.Rules.TLS[0].Settings.TLSFakeStutter)
	})

	t.Run("rule-only stutter needs packet capture", func(t *testing.T) {
		cfg, _ := runWithTOML(t, `
[[desync.rules]]
name = "r"
match = { domains = ["example.com"] }
tls-fake-stutter = 1
`)
		assert.True(t, cfg.NeedsTCPStack())
	})

	t.Run("invalid values and no https alias", func(t *testing.T) {
		_, _, err := runCmd(t, "", "--desync-tls-fake-stutter", "256")
		assert.Error(t, err)
		_, _, err = runCmd(t, "", "--https-fake-stutter", "1")
		assert.Error(t, err, "new option has no --https-* alias")
	})
}

func TestFakeSeqOffsetOptions(t *testing.T) {
	t.Run("defaults", func(t *testing.T) {
		cfg, _ := runWithTOML(t, "")
		assert.Equal(t, int64(0), cfg.Desync.TLSFakeSeqOffset)
		assert.Equal(t, int64(0), cfg.Desync.TLSFakeAckOffset)
		assert.Equal(t, 100*time.Millisecond, cfg.Desync.TLSSynAckTimeout)
	})

	t.Run("cli", func(t *testing.T) {
		cfg, _ := runWithTOML(t, "",
			"--desync-tls-fake-seq-offset", "-10000",
			"--desync-tls-fake-ack-offset=-1073741824",
			"--desync-tls-syn-ack-timeout", "0",
		)
		assert.Equal(
			t,
			int64(-10000),
			cfg.Desync.TLSFakeSeqOffset,
			"negative value after a space",
		)
		assert.Equal(t, int64(-1073741824), cfg.Desync.TLSFakeAckOffset)
		assert.Equal(t, time.Duration(0), cfg.Desync.TLSSynAckTimeout)
	})

	t.Run("toml and rule", func(t *testing.T) {
		cfg, _ := runWithTOML(t, `
[desync]
tls-fake-seq-offset = 10
tls-fake-ack-offset = 66000
tls-syn-ack-timeout = 50

[[desync.rules]]
name = "r"
match = { domains = ["example.com"] }
tls-fake-seq-offset = -10000
`)
		assert.Equal(t, int64(10), cfg.Desync.TLSFakeSeqOffset)
		assert.Equal(t, int64(66000), cfg.Desync.TLSFakeAckOffset)
		assert.Equal(t, 50*time.Millisecond, cfg.Desync.TLSSynAckTimeout)

		require.Len(t, cfg.Rules.TLS, 1)
		r := cfg.Rules.TLS[0].Settings
		assert.Equal(t, int64(-10000), r.TLSFakeSeqOffset)
		assert.Equal(t, int64(66000), r.TLSFakeAckOffset, "rule inherits fake-ack-offset")
		assert.Equal(
			t,
			50*time.Millisecond,
			r.TLSSynAckTimeout,
			"rule inherits syn-ack-timeout",
		)
	})

	t.Run("range is |N| < 2^32", func(t *testing.T) {
		for _, v := range []string{"4294967295", "-4294967295"} {
			_, _, err := runCmd(t, "", "--desync-tls-fake-seq-offset="+v)
			assert.NoError(t, err, v)
		}
		for _, v := range []string{"4294967296", "-4294967296", "abc", "1.5"} {
			_, _, err := runCmd(t, "", "--desync-tls-fake-seq-offset="+v)
			assert.Error(t, err, v)
		}
		_, _, err := runCmd(t, "[desync]\ntls-fake-ack-offset = 4294967296\n")
		assert.Error(t, err)
		_, _, err = runCmd(t, "[desync]\ntls-fake-ack-offset = \"offset:0\"\n")
		assert.Error(t, err, "string values are rejected")
		_, _, err = runCmd(t, "", "--desync-tls-syn-ack-timeout", "70000")
		assert.Error(t, err)
	})

	t.Run("old names and https aliases do not exist", func(t *testing.T) {
		for _, flag := range []string{
			"--desync-tls-fake-seq", "--desync-tls-fake-ack",
			"--https-fake-seq-offset", "--https-fake-ack-offset", "--https-syn-ack-timeout",
		} {
			_, _, err := runCmd(t, "", flag, "1")
			assert.Error(t, err, flag)
		}
	})
}

func TestFakeTTLOption(t *testing.T) {
	t.Run("defaults", func(t *testing.T) {
		cfg, _ := runWithTOML(t, "")
		assert.Equal(t, uint8(8), cfg.Desync.FakeTTLDefault)
		assert.Equal(t, uint8(1), cfg.Desync.FakeTTLMin)
		assert.Equal(t, uint8(255), cfg.Desync.FakeTTLMax)
		assert.Equal(t, int8(0), cfg.Desync.FakeTTLOffset)
	})

	t.Run("zero offset in a rule overrides the base offset", func(t *testing.T) {
		cfg, _ := runWithTOML(t, `
[desync]
fake-ttl-offset = 1

[[desync.rules]]
name = "r"
match = { domains = ["example.com"] }
fake-ttl-offset = 0
`)
		assert.Equal(t, int8(1), cfg.Desync.FakeTTLOffset)
		require.Len(t, cfg.Rules.TLS, 1)
		assert.Equal(t, int8(0), cfg.Rules.TLS[0].Settings.FakeTTLOffset)

		cfg, _ = runWithTOML(t, "", "--desync-fake-ttl-offset", "1")
		assert.Equal(t, int8(1), cfg.Desync.FakeTTLOffset)
	})

	t.Run("cli", func(t *testing.T) {
		cfg, _ := runWithTOML(t, "",
			"--desync-fake-ttl-min", "3",
			"--desync-fake-ttl-max", "20",
			"--desync-fake-ttl-offset=-5",
		)
		assert.Equal(t, uint8(3), cfg.Desync.FakeTTLMin)
		assert.Equal(t, uint8(20), cfg.Desync.FakeTTLMax)
		assert.Equal(t, int8(-5), cfg.Desync.FakeTTLOffset)
	})

	t.Run("cli negative offset as a separate argument", func(t *testing.T) {
		cfg, _, err := runCmd(t, "", "--desync-fake-ttl-offset", "-5")
		require.NoError(t, err)
		assert.Equal(t, int8(-5), cfg.Desync.FakeTTLOffset)
	})

	t.Run("toml and rule", func(t *testing.T) {
		cfg, _ := runWithTOML(t, `
[desync]
fake-ttl-min = 3
fake-ttl-max = 20
fake-ttl-offset = -5

[[desync.rules]]
name = "r"
match = { domains = ["example.com"] }
fake-ttl-max = 12
`)
		assert.Equal(t, uint8(3), cfg.Desync.FakeTTLMin)
		assert.Equal(t, uint8(20), cfg.Desync.FakeTTLMax)
		assert.Equal(t, int8(-5), cfg.Desync.FakeTTLOffset)
		require.Len(t, cfg.Rules.TLS, 1)
		assert.Equal(t, uint8(12), cfg.Rules.TLS[0].Settings.FakeTTLMax)
		assert.Equal(
			t,
			int8(-5),
			cfg.Rules.TLS[0].Settings.FakeTTLOffset,
			"rule inherits",
		)
	})

	t.Run("invalid values are rejected", func(t *testing.T) {
		for _, args := range [][]string{
			{"--desync-fake-ttl-default", "0"},
			{"--desync-fake-ttl-max", "0"},
			{"--desync-fake-ttl-max", "256"},
			{"--desync-fake-ttl-min", "0"},
			{"--desync-fake-ttl-min", "-1"},
			{"--desync-fake-ttl-offset", "200"},
			{"--desync-fake-ttl-min", "20", "--desync-fake-ttl-max", "10"},
		} {
			_, _, err := runCmd(t, "", args...)
			assert.Error(t, err, args)
		}
		_, _, err := runCmd(t, "[desync]\nfake-ttl-min = 20\nfake-ttl-max = 10\n")
		assert.ErrorContains(t, err, "fake TTL min (20) must not be greater than max (10)")
	})
}

// desyncFlagCases are the --desync-* flags with the field each one sets.
var desyncFlagCases = []struct {
	name    string
	newArgs []string // sets the field to the value check asserts
	check   func(*testing.T, *Config)
}{
	{
		name:    "tls fake-preflight",
		newArgs: []string{"--desync-tls-fake-preflight", "3"},
		check:   func(t *testing.T, c *Config) { assert.Equal(t, uint8(3), c.Desync.TLSFakePreflight) },
	},
	{
		name:    "tls fake-preflight-data",
		newArgs: []string{"--desync-tls-fake-preflight-data", "0x01,0x02"},
		check:   func(t *testing.T, c *Config) { assert.Equal(t, []byte{1, 2}, c.Desync.TLSFakePreflightData) },
	},
	{
		name:    "tls split-disorder",
		newArgs: []string{"--desync-tls-split-disorder"},
		check:   func(t *testing.T, c *Config) { assert.True(t, c.Desync.TLSSplitDisorder) },
	},
	{
		name:    "tls split",
		newArgs: []string{"--desync-tls-split", "mode=chunk:size=7"},
		check: func(t *testing.T, c *Config) {
			assert.Equal(
				t,
				TLSSplit{Mode: TLSSplitChunk, ChunkSizes: []int{7}},
				c.Desync.TLSSplit,
			)
		},
	},
	{
		name:    "tls skip",
		newArgs: []string{"--desync-tls-skip"},
		check:   func(t *testing.T, c *Config) { assert.True(t, c.Desync.TLSSkip) },
	},
	{
		name:    "udp fake-preflight",
		newArgs: []string{"--desync-udp-fake-preflight", "3"},
		check:   func(t *testing.T, c *Config) { assert.Equal(t, uint8(3), c.Desync.UDPFakePreflight) },
	},
	{
		name:    "udp fake-preflight-data",
		newArgs: []string{"--desync-udp-fake-preflight-data", "0x01,0x02"},
		check:   func(t *testing.T, c *Config) { assert.Equal(t, []byte{1, 2}, c.Desync.UDPFakePreflightData) },
	},
	{
		name:    "udp skip",
		newArgs: []string{"--desync-udp-skip"},
		check:   func(t *testing.T, c *Config) { assert.True(t, c.Desync.UDPSkip) },
	},
	{
		name:    "fake-ttl-default",
		newArgs: []string{"--desync-fake-ttl-default", "12"},
		check:   func(t *testing.T, c *Config) { assert.Equal(t, uint8(12), c.Desync.FakeTTLDefault) },
	},
	{
		name:    "fake-ttl-min",
		newArgs: []string{"--desync-fake-ttl-min", "4"},
		check:   func(t *testing.T, c *Config) { assert.Equal(t, uint8(4), c.Desync.FakeTTLMin) },
	},
	{
		name:    "fake-ttl-max",
		newArgs: []string{"--desync-fake-ttl-max", "40"},
		check:   func(t *testing.T, c *Config) { assert.Equal(t, uint8(40), c.Desync.FakeTTLMax) },
	},
	{
		name:    "fake-ttl-offset",
		newArgs: []string{"--desync-fake-ttl-offset=-3"},
		check:   func(t *testing.T, c *Config) { assert.Equal(t, int8(-3), c.Desync.FakeTTLOffset) },
	},
	{
		name:    "tls fake-stutter",
		newArgs: []string{"--desync-tls-fake-stutter", "2"},
		check:   func(t *testing.T, c *Config) { assert.Equal(t, uint8(2), c.Desync.TLSFakeStutter) },
	},
	{
		name:    "tls fake-seq-offset",
		newArgs: []string{"--desync-tls-fake-seq-offset", "-5"},
		check:   func(t *testing.T, c *Config) { assert.Equal(t, int64(-5), c.Desync.TLSFakeSeqOffset) },
	},
	{
		name:    "tls fake-ack-offset",
		newArgs: []string{"--desync-tls-fake-ack-offset", "-6"},
		check:   func(t *testing.T, c *Config) { assert.Equal(t, int64(-6), c.Desync.TLSFakeAckOffset) },
	},
	{
		name:    "tls fake-bad-md5sig",
		newArgs: []string{"--desync-tls-fake-bad-md5sig"},
		check:   func(t *testing.T, c *Config) { assert.True(t, c.Desync.TLSFakeBadMD5Sig) },
	},
	{
		name:    "tls syn-ack-timeout",
		newArgs: []string{"--desync-tls-syn-ack-timeout", "70"},
		check: func(t *testing.T, c *Config) {
			assert.Equal(t, 70*time.Millisecond, c.Desync.TLSSynAckTimeout)
		},
	},
}

func TestDesyncFlags(t *testing.T) {
	// The TOML sets every option to a value that differs from the flags'
	// (the booleans are false, the flags set true).
	const toml = `
[desync]
fake-ttl-default = 99
fake-ttl-min = 2
fake-ttl-max = 90
fake-ttl-offset = -9
tls-fake-preflight = 8
tls-fake-preflight-data = [0xaa]
tls-split-disorder = false
tls-split = "mode=sni"
tls-skip = false
tls-fake-stutter = 8
tls-fake-seq-offset = 8
tls-fake-ack-offset = 8
tls-fake-bad-md5sig = false
tls-syn-ack-timeout = 88
udp-fake-preflight = 8
udp-fake-preflight-data = [0xaa]
udp-skip = false
`

	for _, tc := range desyncFlagCases {
		t.Run(tc.name+" sets the field", func(t *testing.T) {
			cfg, warns := runWithTOML(t, "", tc.newArgs...)
			tc.check(t, cfg)
			assert.Empty(t, warns)
		})

		t.Run(tc.name+" beats TOML", func(t *testing.T) {
			cfg, _ := runWithTOML(t, toml, tc.newArgs...)
			tc.check(t, cfg)
		})
	}
}

func TestDesyncFlagsRemoved(t *testing.T) {
	// Flags that were never released, or removed in 2.0.0.
	for _, name := range []string{
		"--fake-ttl-default", "--fake-ttl-min", "--fake-ttl-max", "--fake-ttl-offset",
		"--tls-fake-preflight", "--tls-fake-packet", "--tls-disorder",
		"--desync-tls-fake-packet", "--desync-udp-fake-packet",
		"--tls-split-mode", "--tls-skip", "--tls-fake-stutter",
		"--tls-fake-seq-offset", "--tls-fake-ack-offset", "--tls-fake-bad-md5sig",
		"--tls-syn-ack-timeout", "--tls-fake-count", "--udp-fake-preflight",
		"--desync-udp-idle-timeout", "--desync-tls-split-mode", "--desync-tls-disorder",
		// Flags that were renamed or removed before 2.0.0.
		"--https-fake-count", "--https-fake-packet", "--https-disorder",
		"--https-split-mode", "--https-skip", "--https-chunk-size",
		"--udp-fake-count", "--udp-fake-packet", "--udp-skip",
		"--default-fake-ttl", "--dns-cache", "--dns-qtype", "--gateway",
	} {
		_, _, err := runCmd(t, "", name, "1")
		assert.Error(t, err, name)
	}
}

// ruleKeys returns the Keys of a rule that sets the options keys.
func ruleKeys(keys ...string) map[string]bool {
	set := map[string]bool{}
	for _, key := range keys {
		set[key] = true
	}
	return set
}
