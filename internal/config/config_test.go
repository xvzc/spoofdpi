package config

import (
	"bytes"
	"context"
	"fmt"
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
			"[desync.tls]",
			"[desync.tls]\ndisordr = true\n",
			"unknown key 'desync.tls.disordr'",
		},
		{
			"[desync.quic]",
			"[desync.quic]\nmod = \"drop\"\n",
			"unknown key 'desync.quic.mod'",
		},
		{"[desync.udp]", "[desync.udp]\nskp = true\n", "unknown key 'desync.udp.skp'"},
		{
			"[desync.fake-ttl]",
			"[desync.fake-ttl]\nmx = 1\n",
			"unknown key 'desync.fake-ttl.mx'",
		},
		{
			"inline table",
			"desync = { tls = { disordr = true } }\n",
			"unknown key 'desync.tls.disordr'",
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
			"desync.tls.fake-count",
			"[desync.tls]\nfake-count = 1\n",
			"unknown key 'desync.tls.fake-count'",
		},
		{
			"desync.tls.fake-packet",
			"[desync.tls]\nfake-packet = [1]\n",
			"unknown key 'desync.tls.fake-packet'",
		},
		{
			"desync.tls.chunk-size",
			"[desync.tls]\nchunk-size = 1\n",
			"unknown key 'desync.tls.chunk-size'",
		},
		{
			"desync.tls.custom-segments",
			"[desync.tls]\ncustom-segments = []\n",
			"unknown key 'desync.tls.custom-segments'",
		},
		{
			"desync.udp.fake-count",
			"[desync.udp]\nfake-count = 1\n",
			"unknown key 'desync.udp.fake-count'",
		},
		{
			"desync.udp.fake-packet",
			"[desync.udp]\nfake-packet = [1]\n",
			"unknown key 'desync.udp.fake-packet'",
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
[[desync.tls.rules]]
match = { domains = ["a.com"] }
[[desync.quic.rules]]
match = { domains = ["a.com"] }
[[desync.udp.rules]]
match = { domains = ["a.com"] }
`)
		assert.NoError(t, err)
	})
}

// Every key of configKeys is read by its section parser: a key listed there
// but not read, or read but not listed, fails here.
func TestConfig_UnmarshalTOML_acceptsEveryListedKey(t *testing.T) {
	values := map[string]string{
		"app.no-tui": "true", "app.log-level": `"debug"`, "app.silent": "true",
		"app.auto-configure-network": "true", "app.mode": `"http"`,
		"app.listen-addr": `"127.0.0.1:9090"`, "app.freebsd-fib": "2",
		"app.ipv6":               "true",
		"connection.tcp-timeout": "1000", "connection.udp-idle-timeout": "1000",
		"connection.rules": "[]",
		"dns.mode":         `"udp"`, "dns.addr": `"1.1.1.1:53"`,
		"dns.https-url": `"https://1.1.1.1/dns-query"`, "dns.timeout": "1000",
		"dns.rules":               "[]",
		"desync.safe-sni":         `"example.org"`,
		"desync.fake-ttl.default": "5", "desync.fake-ttl.offset": "-1",
		"desync.fake-ttl.min": "2", "desync.fake-ttl.max": "20",
		"desync.tls.disorder": "true", "desync.tls.fake-preflight": "1",
		"desync.tls.fake-stutter": "1", "desync.tls.fake-preflight-data": "[0x16]",
		"desync.tls.fake-seq-offset": "1", "desync.tls.fake-ack-offset": "1",
		"desync.tls.fake-bad-md5sig": "true", "desync.tls.syn-ack-timeout": "10",
		"desync.tls.split-mode": `"sni"`, "desync.tls.skip": "true",
		"desync.tls.custom-split": `[{ from = "head", at = 1 }]`,
		"desync.tls.rules":        "[]",
		"desync.udp.skip":         "true", "desync.udp.fake-preflight": "1",
		"desync.udp.fake-preflight-data": "[0x01]", "desync.udp.rules": "[]",
		"desync.quic.skip": "true", "desync.quic.mode": `"drop"`,
		"desync.quic.fake-preflight": "1", "desync.quic.rules": "[]",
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
	for _, path := range paths {
		if !strings.HasSuffix(path, ".rules") {
			assert.True(t, cfg.IsSet(path), "%s is read", path)
		}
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
					Desync: DesyncOptions{TLS: HTTPSOptions{FakePreflight: uint8(1)}},
				},
			},
			expect: true,
		},
		{
			name: "rule https fake count > 0",
			config: Config{
				Rules: RuleSets{TLS: []Rule[TLSSettings]{
					{Settings: TLSSettings{TLS: HTTPSOptions{FakePreflight: uint8(1)}}},
				}},
			},
			expect: true,
		},
		{
			name: "skipped https fakes",
			config: Config{
				RuntimeConfig: RuntimeConfig{
					Desync: DesyncOptions{
						TLS: HTTPSOptions{Skip: true, FakePreflight: 1, FakeStutter: 1},
					},
				},
			},
			expect: false,
		},
		{
			name: "skipped base, rule https fakes",
			config: Config{
				RuntimeConfig: RuntimeConfig{
					Desync: DesyncOptions{TLS: HTTPSOptions{Skip: true}},
				},
				Rules: RuleSets{TLS: []Rule[TLSSettings]{
					{Settings: TLSSettings{TLS: HTTPSOptions{FakeStutter: 1}}},
				}},
			},
			expect: true,
		},
		{
			name: "udp fake count alone is not TCP",
			config: Config{
				RuntimeConfig: RuntimeConfig{
					Desync: DesyncOptions{UDP: UDPOptions{FakePreflight: uint8(1)}},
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
					Desync: DesyncOptions{UDP: UDPOptions{FakePreflight: uint8(1)}},
				},
			},
			expect: true,
		},
		{
			name: "rule udp fake count > 0",
			config: Config{
				Rules: RuleSets{UDP: []Rule[UDPSettings]{
					{Settings: UDPSettings{UDP: UDPOptions{FakePreflight: uint8(1)}}},
				}},
			},
			expect: true,
		},
		{
			name: "skipped udp fakes",
			config: Config{
				RuntimeConfig: RuntimeConfig{
					Desync: DesyncOptions{UDP: UDPOptions{Skip: true, FakePreflight: 1}},
				},
				Rules: RuleSets{UDP: []Rule[UDPSettings]{
					{Settings: UDPSettings{UDP: UDPOptions{Skip: true, FakePreflight: 1}}},
				}},
			},
			expect: false,
		},
		{
			name: "skipped base, rule udp fakes",
			config: Config{
				RuntimeConfig: RuntimeConfig{
					Desync: DesyncOptions{UDP: UDPOptions{Skip: true}},
				},
				Rules: RuleSets{UDP: []Rule[UDPSettings]{
					{Settings: UDPSettings{UDP: UDPOptions{FakePreflight: 1}}},
				}},
			},
			expect: true,
		},
		{
			name: "global quic fakes",
			config: Config{
				RuntimeConfig: RuntimeConfig{
					Desync: DesyncOptions{QUIC: QUICOptions{FakePreflight: 1}},
				},
			},
			expect: true,
		},
		{
			name: "rule quic fakes",
			config: Config{
				Rules: RuleSets{QUIC: []Rule[QUICSettings]{
					{Settings: QUICSettings{QUIC: QUICOptions{FakePreflight: 1}}},
				}},
			},
			expect: true,
		},
		{
			name: "rule quic drop needs no raw socket",
			config: Config{
				Rules: RuleSets{QUIC: []Rule[QUICSettings]{{Settings: QUICSettings{
					QUIC: QUICOptions{Mode: QUICModeDrop, FakePreflight: 1},
				}}}},
			},
			expect: false,
		},
		{
			name: "quic drop needs no raw socket",
			config: Config{
				RuntimeConfig: RuntimeConfig{
					Desync: DesyncOptions{
						QUIC: QUICOptions{Mode: QUICModeDrop, FakePreflight: 1},
					},
				},
			},
			expect: false,
		},
		{
			name: "skipped quic fakes",
			config: Config{
				RuntimeConfig: RuntimeConfig{
					Desync: DesyncOptions{QUIC: QUICOptions{Skip: true, FakePreflight: 1}},
				},
			},
			expect: false,
		},
		{
			name: "https fake count alone is not UDP",
			config: Config{
				RuntimeConfig: RuntimeConfig{
					Desync: DesyncOptions{TLS: HTTPSOptions{FakePreflight: uint8(1)}},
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
					Desync: DesyncOptions{TLS: HTTPSOptions{FakePreflight: uint8(1)}},
				},
			},
			expect: true,
		},
		{
			name: "http with udp fake count > 0",
			config: Config{
				App: AppOptions{Mode: AppModeHTTP},
				RuntimeConfig: RuntimeConfig{
					Desync: DesyncOptions{UDP: UDPOptions{FakePreflight: uint8(1)}},
				},
			},
			expect: true,
		},
		{
			name: "http with rule https fake count > 0",
			config: Config{
				App: AppOptions{Mode: AppModeHTTP},
				Rules: RuleSets{TLS: []Rule[TLSSettings]{
					{Settings: TLSSettings{TLS: HTTPSOptions{FakePreflight: uint8(1)}}},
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
					Desync: DesyncOptions{TLS: HTTPSOptions{FakePreflight: uint8(1)}},
				},
			},
			expect: true,
		},
		{
			name: "socks5 with udp fake count > 0",
			config: Config{
				App: AppOptions{Mode: AppModeSOCKS5},
				RuntimeConfig: RuntimeConfig{
					Desync: DesyncOptions{UDP: UDPOptions{FakePreflight: uint8(1)}},
				},
			},
			expect: true,
		},
		{
			name: "socks5 with rule https fake count > 0",
			config: Config{
				App: AppOptions{Mode: AppModeSOCKS5},
				Rules: RuleSets{TLS: []Rule[TLSSettings]{
					{Settings: TLSSettings{TLS: HTTPSOptions{FakePreflight: uint8(1)}}},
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
					Desync: DesyncOptions{TLS: HTTPSOptions{FakePreflight: uint8(1)}},
				},
			},
			expect: true,
		},
		{
			name: "tun with udp fake count > 0",
			config: Config{
				App: AppOptions{Mode: AppModeTUN},
				RuntimeConfig: RuntimeConfig{
					Desync: DesyncOptions{UDP: UDPOptions{FakePreflight: uint8(1)}},
				},
			},
			expect: true,
		},
		{
			name: "tun with rule https fake count > 0",
			config: Config{
				App: AppOptions{Mode: AppModeTUN},
				Rules: RuleSets{TLS: []Rule[TLSSettings]{
					{Settings: TLSSettings{TLS: HTTPSOptions{FakePreflight: uint8(1)}}},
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
name = "on"
match = { domains = ["b.example"] }
ipv6 = true

[[connection.rules]]
name = "off"
match = { domains = ["c.example"] }
ipv6 = false

[[connection.rules]]
name = "new"
match = { domains = ["d.example"] }
ipv6 = true

[[dns.rules]]
name = "dns"
match = { domains = ["e.example"] }
mode = "https"
`
	for _, mode := range []string{"http", "tun"} {
		t.Run(mode, func(t *testing.T) {
			// tun mode needs a FIB on FreeBSD.
			cfg, _ := runWithTOML(
				t,
				rules,
				"--ipv6",
				"--app-mode",
				mode,
				"--freebsd-fib",
				"2",
			)
			require.True(t, cfg.IPv6Enabled())
			require.Equal(t, DNSQueryAll, cfg.DNS.QType)

			cfg.DisableIPv6()

			assert.False(t, cfg.IPv6Enabled())
			assert.False(t, cfg.App.IPv6)
			assert.False(t, cfg.IPv6)
			assert.Equal(t, DNSQueryIPv4, cfg.DNS.QType)

			names := []string{}
			for _, r := range cfg.Rules.Conn {
				names = append(names, r.Name)
				assert.False(t, r.Settings.IPv6, r.Name)
				assert.Equal(t, r.Name == "off", r.Settings.IPv4Only, r.Name)
			}
			assert.Equal(t, []string{"on", "off", "new"}, names)
			require.Len(t, cfg.Rules.DNS, 1)
			assert.Equal(t, DNSQueryIPv4, cfg.Rules.DNS[0].Settings.QType)
		})
	}
}

func TestConfig_NeedsPickedSafeSNI(t *testing.T) {
	tlsFakes := DesyncOptions{TLS: HTTPSOptions{FakePreflight: 1}}
	quicFakes := DesyncOptions{QUIC: QUICOptions{Mode: QUICModeFake, FakePreflight: 1}}
	setSafeSNI := map[string]bool{"desync.safe-sni": true}
	ruleSetSafeSNI := map[string]bool{"safe-sni": true}
	tlsRule := func(set map[string]bool) Rule[TLSSettings] {
		return Rule[TLSSettings]{Settings: TLSSettings{TLS: tlsFakes.TLS}, set: set}
	}
	quicRule := func(set map[string]bool) Rule[QUICSettings] {
		return Rule[QUICSettings]{
			Settings: QUICSettings{QUIC: quicFakes.QUIC},
			set:      set,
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
			config: Config{Rules: RuleSets{TLS: []Rule[TLSSettings]{tlsRule(nil)}}},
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
				Rules: RuleSets{QUIC: []Rule[QUICSettings]{quicRule(nil)}},
			},
			expect: true,
		},
		{
			name: "quic fakes only, in http mode",
			config: Config{
				App:           AppOptions{Mode: AppModeHTTP},
				RuntimeConfig: RuntimeConfig{Desync: quicFakes},
				Rules:         RuleSets{QUIC: []Rule[QUICSettings]{quicRule(nil)}},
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
				Rules: RuleSets{QUIC: []Rule[QUICSettings]{quicRule(nil)}},
				set:   setSafeSNI,
			},
			expect: false,
		},
		{
			name: "only a rule with its own safe-sni sends fakes",
			config: Config{
				App: socks5,
				Rules: RuleSets{
					TLS:  []Rule[TLSSettings]{tlsRule(ruleSetSafeSNI), {}},
					QUIC: []Rule[QUICSettings]{quicRule(ruleSetSafeSNI)},
				},
			},
			expect: false,
		},
		{
			name: "a rule sets another option",
			config: Config{Rules: RuleSets{TLS: []Rule[TLSSettings]{
				tlsRule(map[string]bool{"fake-preflight": true}),
			}}},
			expect: true,
		},
		{
			name: "tls fakes with their own data",
			config: Config{RuntimeConfig: RuntimeConfig{Desync: DesyncOptions{
				TLS: HTTPSOptions{FakePreflight: 1, FakePreflightData: []byte{0x16}},
			}}},
			expect: false,
		},
		{
			name: "skipped tls",
			config: Config{RuntimeConfig: RuntimeConfig{Desync: DesyncOptions{
				TLS: HTTPSOptions{FakePreflight: 1, Skip: true},
			}}},
			expect: false,
		},
		{
			name: "tls stutter alone",
			config: Config{RuntimeConfig: RuntimeConfig{Desync: DesyncOptions{
				TLS: HTTPSOptions{FakeStutter: 1},
			}}},
			expect: false,
		},
		{
			name: "quic drop",
			config: Config{App: socks5, RuntimeConfig: RuntimeConfig{Desync: DesyncOptions{
				QUIC: QUICOptions{Mode: QUICModeDrop, FakePreflight: 1},
			}}},
			expect: false,
		},
		{
			name: "udp fakes",
			config: Config{App: socks5, RuntimeConfig: RuntimeConfig{Desync: DesyncOptions{
				UDP: UDPOptions{FakePreflight: 1},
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
[[desync.tls.rules]]
name = "own"
match = { domains = ["b.example"] }
safe-sni = "rule.example"

[[desync.quic.rules]]
name = "own"
match = { domains = ["b.example"] }
safe-sni = "rule.example"

[[desync.tls.rules]]
name = "tls"
match = { domains = ["c.example"] }
disorder = true

[[desync.quic.rules]]
name = "quic"
match = { domains = ["c.example"] }
safe-sni = "quic.example"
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

	t.Run("sets the name where it is not set", func(t *testing.T) {
		cfg, _ := runWithTOML(t, rules)
		require.Equal(t, defaultName, cfg.Desync.SafeSNI)

		cfg.SetSafeSNI("picked.example")

		assert.Equal(t, "picked.example", cfg.Desync.SafeSNI)
		assert.Equal(t, map[string]string{
			"tls tls":   "picked.example",
			"tls own":   "rule.example",
			"quic quic": "quic.example",
			"quic own":  "rule.example",
		}, safeSNIs(cfg))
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
[[desync.tls.rules]]
match = { domains = ["a.example"] }
safe-sni = "rule.example"
[[desync.quic.rules]]
match = { domains = ["a.example"] }
mode = "drop"
[[desync.udp.rules]]
match = { domains = ["a.example"] }
skip = true
`)
		for _, key := range []string{
			"dns", "connection", "desync", "desync.tls", "desync.quic", "desync.udp",
			"desync.safe-sni",
		} {
			assert.False(t, cfg.IsSet(key), key)
		}
	})

	cfg, _ := runWithTOML(t, `
[desync.quic]
mode = "drop"

[desync.fake-ttl]
default = 5

[[desync.tls.rules]]
match = { domains = ["a.example"] }
safe-sni = "rule.example"
`, "--desync-tls-skip")
	tcs := []struct {
		key    string
		expect bool
	}{
		{"desync.quic.mode", true},
		{"desync.quic", true},
		{"desync", true},
		{"desync.qui", false},
		{"desync.quicx", false},
		{"desync.quic.mode.x", false},
		{"desync.quic.skip", false},
		{"desync.fake-ttl.default", true},
		{"connection", false},
		{"desync.tls.skip", true},
		{"desync.tls", true},
		{"desync.safe-sni", false},
		{"desync.tls.rules", false},
		{"", false},
	}
	for _, tc := range tcs {
		t.Run(fmt.Sprintf("%q", tc.key), func(t *testing.T) {
			assert.Equal(t, tc.expect, cfg.IsSet(tc.key))
		})
	}
}

func TestConfig_IPv6Enabled(t *testing.T) {
	rulesWith := func(ipv6 ...bool) RuleSets {
		var sets RuleSets
		for _, v := range ipv6 {
			sets.Conn = append(
				sets.Conn,
				Rule[ConnSettings]{Settings: ConnSettings{IPv6: v}},
			)
		}
		return sets
	}

	tcs := []struct {
		name   string
		config Config
		expect bool
	}{
		{
			name:   "off",
			config: Config{App: AppOptions{Mode: AppModeHTTP}},
			expect: false,
		},
		{
			name:   "global on",
			config: Config{App: AppOptions{Mode: AppModeHTTP, IPv6: true}},
			expect: true,
		},
		{
			name: "a rule on",
			config: Config{
				App:   AppOptions{Mode: AppModeSOCKS5},
				Rules: rulesWith(false, true),
			},
			expect: true,
		},
		{
			name: "rules off",
			config: Config{
				App:   AppOptions{Mode: AppModeSOCKS5},
				Rules: rulesWith(false),
			},
			expect: false,
		},
		{
			name:   "tun with global on",
			config: Config{App: AppOptions{Mode: AppModeTUN, IPv6: true}},
			expect: true,
		},
		{
			name: "tun ignores the rules",
			config: Config{
				App:   AppOptions{Mode: AppModeTUN},
				Rules: rulesWith(true),
			},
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
			toml:   "[[desync.tls.rules]]\n" + match + "fake-preflight = 1\n",
			tcp:    true,
			picked: true,
		},
		{
			name: "tls rule with fakes and its own safe-sni",
			toml: "[[desync.tls.rules]]\n" + match +
				"fake-preflight = 1\nsafe-sni = \"a.example\"\n",
			tcp: true,
		},
		{
			name:   "quic rule with fakes",
			toml:   "[[desync.quic.rules]]\n" + match + "fake-preflight = 1\n",
			args:   []string{"--app-mode", "socks5"},
			udp:    true,
			picked: true,
		},
		{
			name: "quic rule with fakes in http mode",
			toml: "[[desync.quic.rules]]\n" + match + "fake-preflight = 1\n",
			udp:  true,
		},
		{
			name: "udp rule with fakes",
			toml: "[[desync.udp.rules]]\n" + match + "fake-preflight = 1\n",
			udp:  true,
		},
		{
			name: "connection rule with ipv6",
			toml: "[[connection.rules]]\n" + match + "ipv6 = true\n",
			ipv6: true,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			// ipv6 is off globally, so only a rule can turn it on.
			cfg, _ := runWithTOML(t, tc.toml, append([]string{"--ipv6=false"}, tc.args...)...)
			assert.Equal(t, tc.tcp, cfg.NeedsTCPStack(), "NeedsTCPStack")
			assert.Equal(t, tc.udp, cfg.NeedsUDPStack(), "NeedsUDPStack")
			assert.Equal(t, tc.picked, cfg.NeedsPickedSafeSNI(), "NeedsPickedSafeSNI")
			assert.Equal(t, tc.ipv6, cfg.IPv6Enabled(), "IPv6Enabled")
		})
	}
}

func TestIPv6Option(t *testing.T) {
	const warnExperimental = "'ipv6' is an experimental feature"

	t.Run("default config has ipv6 on", func(t *testing.T) {
		cfg := DefaultConfig()
		assert.True(t, cfg.App.IPv6)
		assert.True(t, cfg.IPv6)
	})

	t.Run("on by default", func(t *testing.T) {
		cfg, warns := runWithTOML(t, "")
		assert.True(t, cfg.App.IPv6)
		assert.True(t, cfg.IPv6)
		assert.Equal(t, DNSQueryAll, cfg.DNS.QType)
		assert.NotContains(t, warns, warnExperimental)
	})

	t.Run("on by default in every mode", func(t *testing.T) {
		for _, mode := range []string{"http", "socks5", "tun"} {
			// tun mode needs a FIB on FreeBSD.
			cfg, _ := runWithTOML(t, "", "--app-mode", mode, "--freebsd-fib", "2")
			assert.True(t, cfg.App.IPv6, mode)
			assert.True(t, cfg.IPv6Enabled(), mode)
		}
	})

	t.Run("app section off", func(t *testing.T) {
		cfg, warns := runWithTOML(t, "[app]\nipv6 = false\n")
		assert.False(t, cfg.App.IPv6)
		assert.False(t, cfg.IPv6)
		assert.Equal(t, DNSQueryIPv4, cfg.DNS.QType)
		assert.False(t, cfg.IPv6Enabled())
		assert.NotContains(t, warns, warnExperimental)
	})

	t.Run("flag off", func(t *testing.T) {
		cfg, warns := runWithTOML(t, "", "--ipv6=false")
		assert.False(t, cfg.App.IPv6)
		assert.False(t, cfg.IPv6)
		assert.Equal(t, DNSQueryIPv4, cfg.DNS.QType)
		assert.False(t, cfg.IPv6Enabled())
		assert.NotContains(t, warns, warnExperimental)
	})

	t.Run("flag on wins over the app section off", func(t *testing.T) {
		cfg, warns := runWithTOML(t, "[app]\nipv6 = false\n", "--ipv6")
		assert.True(t, cfg.App.IPv6)
		assert.NotContains(t, warns, warnExperimental)
	})

	t.Run("flag", func(t *testing.T) {
		cfg, warns := runWithTOML(t, "", "--ipv6")
		assert.True(t, cfg.App.IPv6)
		assert.True(t, cfg.IPv6)
		assert.NotContains(t, warns, warnExperimental)
	})

	t.Run("app section", func(t *testing.T) {
		cfg, warns := runWithTOML(t, "[app]\nipv6 = true\n")
		assert.True(t, cfg.App.IPv6)
		assert.True(t, cfg.IPv6)
		assert.NotContains(t, warns, warnExperimental)
	})

	t.Run("flag wins over the app section", func(t *testing.T) {
		cfg, warns := runWithTOML(t, "[app]\nipv6 = true\n", "--ipv6=false")
		assert.False(t, cfg.App.IPv6)
		assert.False(t, cfg.IPv6)
		assert.NotContains(t, warns, warnExperimental)
	})

	t.Run("non-bool value", func(t *testing.T) {
		_, _, err := runCmd(t, "[app]\nipv6 = \"yes\"\n")
		assert.ErrorContains(t, err, `field "ipv6"`)
	})
}

func TestIPv6Option_Rules(t *testing.T) {
	const rules = `
[[connection.rules]]
name = "unset"
match = { domains = ["a.example"] }

[[connection.rules]]
name = "on"
match = { domains = ["b.example"] }
ipv6 = true

[[connection.rules]]
name = "off"
match = { domains = ["c.example"] }
ipv6 = false
`

	tcs := []struct {
		name   string
		global string
		want   []bool // per rule: unset, on, off
	}{
		{"global off", "[app]\nipv6 = false\n", []bool{false, true, false}},
		{"global on", "", []bool{true, true, false}},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			cfg, _ := runWithTOML(t, tc.global+rules)
			require.Len(t, cfg.Rules.Conn, len(tc.want))
			for i, want := range tc.want {
				assert.Equal(t, want, cfg.Rules.Conn[i].Settings.IPv6, cfg.Rules.Conn[i].Name)
			}
		})
	}

	t.Run("only a rule's own ipv6 is kept", func(t *testing.T) {
		cfg, _ := runWithTOML(t, rules, "--ipv6")
		require.Len(t, cfg.Rules.Conn, 3)
		assert.False(t, cfg.Rules.Conn[0].Settings.IPv4Only)
		assert.False(t, cfg.Rules.Conn[1].Settings.IPv4Only)
		assert.True(t, cfg.Rules.Conn[2].Settings.IPv4Only)
	})

	t.Run("rule inherits the flag", func(t *testing.T) {
		cfg, _ := runWithTOML(t, rules, "--ipv6")
		require.Len(t, cfg.Rules.Conn, 3)
		assert.True(t, cfg.Rules.Conn[0].Settings.IPv6)
		assert.False(t, cfg.Rules.Conn[2].Settings.IPv6)
	})

	t.Run("non-bool value", func(t *testing.T) {
		_, _, err := runCmd(t, `
[[connection.rules]]
match = { domains = ["a.example"] }
ipv6 = 1
`)
		assert.ErrorContains(t, err, "connection.rules[0]")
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
		assert.Equal(t, uint8(3), cfg.Desync.TLS.FakePreflight)
		assert.Equal(t, uint8(4), cfg.Desync.UDP.FakePreflight)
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
			"[desync.tls]\nfake-preflight = 3\n[desync.udp]\nfake-preflight = 4\n",
		)
		assert.Equal(t, uint8(3), cfg.Desync.TLS.FakePreflight)
		assert.Equal(t, uint8(4), cfg.Desync.UDP.FakePreflight)
		assert.Empty(t, warns)
	})

	t.Run("fake-preflight-data in toml", func(t *testing.T) {
		cfg, _ := runWithTOML(t, `
[desync.tls]
fake-preflight-data = [0x01]
[desync.udp]
fake-preflight-data = [0x02]
`)
		assert.Equal(t, []byte{1}, cfg.Desync.TLS.FakePreflightData)
		assert.Equal(t, []byte{2}, cfg.Desync.UDP.FakePreflightData)
	})

	t.Run("rule", func(t *testing.T) {
		cfg, _ := runWithTOML(t, `
[[desync.tls.rules]]
name = "r"
match = { domains = ["example.com"] }
fake-preflight = 3
`)
		require.Len(t, cfg.Rules.TLS, 1)
		assert.Equal(t, uint8(3), cfg.Rules.TLS[0].Settings.TLS.FakePreflight)
	})
}

func TestSplitModeChunkSize(t *testing.T) {
	t.Run("chunk:N sets the size", func(t *testing.T) {
		cfg, warns := runWithTOML(t, "", "--desync-tls-split-mode", "chunk:12")
		assert.Equal(t, HTTPSSplitModeChunk, cfg.Desync.TLS.SplitMode)
		assert.Equal(t, uint8(12), cfg.Desync.TLS.ChunkSize)
		assert.Empty(t, warns)
	})

	t.Run("toml chunk:N", func(t *testing.T) {
		cfg, _ := runWithTOML(t, "[desync.tls]\nsplit-mode = \"chunk:12\"\n")
		assert.Equal(t, uint8(12), cfg.Desync.TLS.ChunkSize)
	})

	t.Run("chunk alone always uses the default size", func(t *testing.T) {
		cfg, _ := runWithTOML(t, "[desync.tls]\nsplit-mode = \"chunk\"\n")
		assert.Equal(t, HTTPSSplitModeChunk, cfg.Desync.TLS.SplitMode)
		assert.Equal(t, DefaultChunkSize, cfg.Desync.TLS.ChunkSize)

		cfg, _ = runWithTOML(
			t,
			"[desync.tls]\nsplit-mode = \"chunk:12\"\n",
			"--desync-tls-split-mode",
			"chunk",
		)
		assert.Equal(t, DefaultChunkSize, cfg.Desync.TLS.ChunkSize, "not the TOML size")

		cfg, _ = runWithTOML(t, `
[desync.tls]
split-mode = "chunk:1"

[[desync.tls.rules]]
name = "r"
match = { domains = ["example.com"] }
split-mode = "chunk"
`)
		require.Len(t, cfg.Rules.TLS, 1)
		assert.Equal(
			t,
			DefaultChunkSize,
			cfg.Rules.TLS[0].Settings.TLS.ChunkSize,
			"not the base size",
		)
	})

	t.Run("invalid values are rejected", func(t *testing.T) {
		for _, v := range []string{"chunk:0", "chunk:256", "chunk:abc", "chunk:", "chunk=12", "sni:3"} {
			_, _, err := runCmd(t, "", "--desync-tls-split-mode", v)
			assert.Error(t, err, v)
			_, _, err = runCmd(t, "[desync.tls]\nsplit-mode = \""+v+"\"\n")
			assert.Error(t, err, v)
		}
	})

	t.Run("chunk-size is not an option", func(t *testing.T) {
		for _, toml := range []string{
			"[desync.tls]\nsplit-mode = \"chunk\"\nchunk-size = 12\n",
			"[[desync.tls.rules]]\nmatch = { domains = [\"example.com\"] }\nchunk-size = 12\n",
		} {
			_, _, err := runCmd(t, toml)
			assert.ErrorContains(t, err, "chunk-size", toml)
		}
		_, _, err := runCmd(t, "", "--https-chunk-size", "12")
		assert.Error(t, err)
	})

	t.Run("--desync-tls-chunk-size does not exist", func(t *testing.T) {
		_, _, err := runCmd(t, "", "--desync-tls-chunk-size", "12")
		assert.Error(t, err)
	})
}

func TestCustomSplit(t *testing.T) {
	const plans = `{ from = "head", at = 1 }, { from = "sni", at = 2, lazy = true }`

	t.Run("custom-split", func(t *testing.T) {
		cfg, warns := runWithTOML(
			t,
			"[desync.tls]\nsplit-mode = \"custom\"\ncustom-split = ["+plans+"]\n",
		)
		assert.Len(t, cfg.Desync.TLS.CustomSplit, 2)
		assert.Empty(t, warns)
	})

	t.Run("custom-segments is not an option", func(t *testing.T) {
		_, _, err := runCmd(
			t,
			"[desync.tls]\nsplit-mode = \"custom\"\ncustom-segments = ["+plans+"]\n",
		)
		assert.ErrorContains(t, err, "desync.tls.custom-segments")
	})

	t.Run("custom without custom-split is an error", func(t *testing.T) {
		_, _, err := runCmd(t, "[desync.tls]\nsplit-mode = \"custom\"\n")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "custom-split must be provided")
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
		"--desync-tls-disorder", "--desync-tls-split-mode", "--desync-tls-skip",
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
	} {
		assert.NotContains(t, out.String(), name)
	}
	assert.NotContains(t, out.String(), "--desync-udp-idle-timeout")
	assert.Contains(t, out.String(), "chunk:N")
}

func TestFakeTTLDefault(t *testing.T) {
	t.Run("flag", func(t *testing.T) {
		cfg, warns := runWithTOML(t, "", "--desync-fake-ttl-default", "12")
		assert.Equal(t, uint8(12), cfg.Desync.FakeTTL.Default)
		assert.Empty(t, warns)
	})

	t.Run("toml", func(t *testing.T) {
		cfg, warns := runWithTOML(t, "[desync.fake-ttl]\ndefault = 12\n")
		assert.Equal(t, uint8(12), cfg.Desync.FakeTTL.Default)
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
		assert.Equal(t, uint8(3), cfg.Desync.TLS.FakePreflight)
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
	t.Run("new sections", func(t *testing.T) {
		cfg, warns := runWithTOML(t, `
[desync.fake-ttl]
default = 12
offset = -2

[desync.tls]
fake-preflight = 3

[desync.udp]
fake-preflight = 4
skip = true

[connection]
tcp-timeout = 1000
`)
		assert.Equal(t, uint8(12), cfg.Desync.FakeTTL.Default)
		assert.Equal(t, int8(-2), cfg.Desync.FakeTTL.Offset)
		assert.Equal(t, uint8(3), cfg.Desync.TLS.FakePreflight)
		assert.Equal(t, uint8(4), cfg.Desync.UDP.FakePreflight)
		assert.True(t, cfg.Desync.UDP.Skip)
		assert.Equal(t, time.Second, cfg.Conn.TCPTimeout)
		assert.Empty(t, warns)
	})

	t.Run("fake-ttl in dotted and inline forms", func(t *testing.T) {
		for name, toml := range map[string]string{
			"dotted": "desync.fake-ttl.offset = -3\ndesync.fake-ttl.max = 20\n",
			"inline": "desync = { fake-ttl = { offset = -3, max = 20 } }\n",
		} {
			t.Run(name, func(t *testing.T) {
				cfg, warns := runWithTOML(t, toml)
				want := DefaultConfig().Desync.FakeTTL
				want.Offset = -3
				want.Max = 20
				assert.Equal(t, want, cfg.Desync.FakeTTL)
				assert.Empty(t, warns)
			})
		}
	})

	t.Run("flat fake-ttl keys of [desync] are errors", func(t *testing.T) {
		for _, key := range []string{
			"fake-ttl-default", "fake-ttl-min", "fake-ttl-max", "fake-ttl-offset",
		} {
			_, _, err := runCmd(t, "[desync]\n"+key+" = 12\n")
			assert.ErrorContains(t, err, "unknown key 'desync."+key+"'")
		}
	})

	t.Run("wrong types are errors", func(t *testing.T) {
		for toml, want := range map[string]string{
			"desync = 1\n":          "'desync' must be table type",
			"desync.tls = 1\n":      "must be table type",
			"desync.udp = 1\n":      "must be table type",
			"connection = 1\n":      "non-table type connection config",
			"desync.tls.skip = 1\n": "skip",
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
[desync.fake-ttl]
offset = -5
[desync.tls]
fake-preflight = 3
disorder = true

[[desync.tls.rules]]
`+match+`
disorder = false
`)
		require.Len(t, cfg.Rules.TLS, 1)
		got := cfg.Rules.TLS[0].Settings
		assert.Equal(t, int8(-5), got.FakeTTL.Offset)
		assert.Equal(t, uint8(3), got.TLS.FakePreflight)
		assert.False(t, got.TLS.Disorder)
	})

	t.Run("skip is not inherited", func(t *testing.T) {
		cfg, _ := runWithTOML(t, `
[desync.tls]
skip = true
[desync.udp]
skip = true

[[desync.tls.rules]]
`+match+`

[[desync.udp.rules]]
`+match+`
`)
		assert.True(t, cfg.Desync.TLS.Skip)
		assert.True(t, cfg.Desync.UDP.Skip)
		assert.False(t, cfg.Rules.TLS[0].Settings.TLS.Skip)
		assert.False(t, cfg.Rules.UDP[0].Settings.UDP.Skip)
	})

	t.Run("hop count range is validated per rule", func(t *testing.T) {
		_, _, err := runCmd(
			t,
			"[[desync.tls.rules]]\n"+match+"\nfake-ttl = { min = 20, max = 10 }\n",
		)
		assert.ErrorContains(t, err,
			"desync.tls.rules[0]: fake TTL min (20) must not be greater than max (10)")
	})

	t.Run("wrong types are errors", func(t *testing.T) {
		for _, rule := range []string{"fake-ttl = 1", "disorder = 1"} {
			_, _, err := runCmd(t, "[[desync.tls.rules]]\n"+match+"\n"+rule+"\n")
			assert.Error(t, err, rule)
		}
	})
}

func TestFakeBadMD5SigOption(t *testing.T) {
	t.Run("default off", func(t *testing.T) {
		cfg, _ := runWithTOML(t, "")
		assert.False(t, cfg.Desync.TLS.FakeBadMD5Sig)
	})

	t.Run("cli", func(t *testing.T) {
		cfg, warns := runWithTOML(t, "", "--desync-tls-fake-bad-md5sig")
		assert.True(t, cfg.Desync.TLS.FakeBadMD5Sig)
		assert.Empty(t, warns)
	})

	t.Run("toml and rule", func(t *testing.T) {
		cfg, _ := runWithTOML(t, `
[desync.tls]
fake-bad-md5sig = true

[[desync.tls.rules]]
name = "r"
match = { domains = ["example.com"] }
fake-bad-md5sig = false
`)
		assert.True(t, cfg.Desync.TLS.FakeBadMD5Sig)
		require.Len(t, cfg.Rules.TLS, 1)
		assert.False(t, cfg.Rules.TLS[0].Settings.TLS.FakeBadMD5Sig)
	})

	t.Run("cli overrides toml", func(t *testing.T) {
		cfg, _ := runWithTOML(
			t,
			"[desync.tls]\nfake-bad-md5sig = true\n",
			"--desync-tls-fake-bad-md5sig=false",
		)
		assert.False(t, cfg.Desync.TLS.FakeBadMD5Sig)
	})

	t.Run("invalid values and no https alias", func(t *testing.T) {
		_, _, err := runCmd(t, "[desync.tls]\nfake-bad-md5sig = 1\n")
		assert.Error(t, err)
		_, _, err = runCmd(t, "", "--https-fake-bad-md5sig")
		assert.Error(t, err, "new option has no --https-* alias")
	})
}

func TestFakeStutterOption(t *testing.T) {
	t.Run("default off", func(t *testing.T) {
		cfg, _ := runWithTOML(t, "")
		assert.Equal(t, uint8(0), cfg.Desync.TLS.FakeStutter)
		assert.False(t, cfg.Desync.TLS.UsesFakes())
		assert.False(t, cfg.NeedsTCPStack())
	})

	t.Run("cli", func(t *testing.T) {
		cfg, warns := runWithTOML(t, "", "--desync-tls-fake-stutter", "2")
		assert.Equal(t, uint8(2), cfg.Desync.TLS.FakeStutter)
		assert.True(t, cfg.Desync.TLS.UsesFakes())
		assert.True(t, cfg.NeedsTCPStack(), "stutter alone needs packet capture")
		assert.Empty(t, warns)
	})

	t.Run("toml and rule", func(t *testing.T) {
		cfg, _ := runWithTOML(t, `
[desync.tls]
fake-stutter = 2

[[desync.tls.rules]]
name = "r"
match = { domains = ["example.com"] }
fake-stutter = 3
`)
		assert.Equal(t, uint8(2), cfg.Desync.TLS.FakeStutter)
		require.Len(t, cfg.Rules.TLS, 1)
		assert.Equal(t, uint8(3), cfg.Rules.TLS[0].Settings.TLS.FakeStutter)
	})

	t.Run("rule-only stutter needs packet capture", func(t *testing.T) {
		cfg, _ := runWithTOML(t, `
[[desync.tls.rules]]
name = "r"
match = { domains = ["example.com"] }
fake-stutter = 1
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
		assert.Equal(t, int64(0), cfg.Desync.TLS.FakeSeqOffset)
		assert.Equal(t, int64(0), cfg.Desync.TLS.FakeAckOffset)
		assert.Equal(t, 100*time.Millisecond, cfg.Desync.TLS.SynAckTimeout)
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
			cfg.Desync.TLS.FakeSeqOffset,
			"negative value after a space",
		)
		assert.Equal(t, int64(-1073741824), cfg.Desync.TLS.FakeAckOffset)
		assert.Equal(t, time.Duration(0), cfg.Desync.TLS.SynAckTimeout)
	})

	t.Run("toml and rule", func(t *testing.T) {
		cfg, _ := runWithTOML(t, `
[desync.tls]
fake-seq-offset = 10
fake-ack-offset = 66000
syn-ack-timeout = 50

[[desync.tls.rules]]
name = "r"
match = { domains = ["example.com"] }
fake-seq-offset = -10000
`)
		assert.Equal(t, int64(10), cfg.Desync.TLS.FakeSeqOffset)
		assert.Equal(t, int64(66000), cfg.Desync.TLS.FakeAckOffset)
		assert.Equal(t, 50*time.Millisecond, cfg.Desync.TLS.SynAckTimeout)

		require.Len(t, cfg.Rules.TLS, 1)
		r := cfg.Rules.TLS[0].Settings.TLS
		assert.Equal(t, int64(-10000), r.FakeSeqOffset)
		assert.Equal(t, int64(66000), r.FakeAckOffset, "rule inherits fake-ack-offset")
		assert.Equal(
			t,
			50*time.Millisecond,
			r.SynAckTimeout,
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
		_, _, err := runCmd(t, "[desync.tls]\nfake-ack-offset = 4294967296\n")
		assert.Error(t, err)
		_, _, err = runCmd(t, "[desync.tls]\nfake-ack-offset = \"offset:0\"\n")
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

func TestFakeTTLOptions(t *testing.T) {
	t.Run("defaults", func(t *testing.T) {
		cfg, _ := runWithTOML(t, "")
		assert.Equal(t, uint8(8), cfg.Desync.FakeTTL.Default)
		assert.Equal(t, uint8(1), cfg.Desync.FakeTTL.Min)
		assert.Equal(t, uint8(255), cfg.Desync.FakeTTL.Max)
		assert.Equal(t, int8(0), cfg.Desync.FakeTTL.Offset)
	})

	t.Run("zero offset in a rule overrides the base offset", func(t *testing.T) {
		cfg, _ := runWithTOML(t, `
[desync.fake-ttl]
offset = 1

[[desync.tls.rules]]
name = "r"
match = { domains = ["example.com"] }
fake-ttl = { offset = 0 }
`)
		assert.Equal(t, int8(1), cfg.Desync.FakeTTL.Offset)
		require.Len(t, cfg.Rules.TLS, 1)
		assert.Equal(t, int8(0), cfg.Rules.TLS[0].Settings.FakeTTL.Offset)

		cfg, _ = runWithTOML(t, "", "--desync-fake-ttl-offset", "1")
		assert.Equal(t, int8(1), cfg.Desync.FakeTTL.Offset)
	})

	t.Run("cli", func(t *testing.T) {
		cfg, _ := runWithTOML(t, "",
			"--desync-fake-ttl-min", "3",
			"--desync-fake-ttl-max", "20",
			"--desync-fake-ttl-offset=-5",
		)
		assert.Equal(t, uint8(3), cfg.Desync.FakeTTL.Min)
		assert.Equal(t, uint8(20), cfg.Desync.FakeTTL.Max)
		assert.Equal(t, int8(-5), cfg.Desync.FakeTTL.Offset)
	})

	t.Run("cli negative offset as a separate argument", func(t *testing.T) {
		cfg, _, err := runCmd(t, "", "--desync-fake-ttl-offset", "-5")
		require.NoError(t, err)
		assert.Equal(t, int8(-5), cfg.Desync.FakeTTL.Offset)
	})

	t.Run("toml and rule", func(t *testing.T) {
		cfg, _ := runWithTOML(t, `
[desync.fake-ttl]
min = 3
max = 20
offset = -5

[[desync.tls.rules]]
name = "r"
match = { domains = ["example.com"] }
fake-ttl = { max = 12 }
`)
		assert.Equal(t, uint8(3), cfg.Desync.FakeTTL.Min)
		assert.Equal(t, uint8(20), cfg.Desync.FakeTTL.Max)
		assert.Equal(t, int8(-5), cfg.Desync.FakeTTL.Offset)
		require.Len(t, cfg.Rules.TLS, 1)
		assert.Equal(t, uint8(12), cfg.Rules.TLS[0].Settings.FakeTTL.Max)
		assert.Equal(
			t,
			int8(-5),
			cfg.Rules.TLS[0].Settings.FakeTTL.Offset,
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
		_, _, err := runCmd(t, "[desync.fake-ttl]\nmin = 20\nmax = 10\n")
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
		check:   func(t *testing.T, c *Config) { assert.Equal(t, uint8(3), c.Desync.TLS.FakePreflight) },
	},
	{
		name:    "tls fake-preflight-data",
		newArgs: []string{"--desync-tls-fake-preflight-data", "0x01,0x02"},
		check:   func(t *testing.T, c *Config) { assert.Equal(t, []byte{1, 2}, c.Desync.TLS.FakePreflightData) },
	},
	{
		name:    "tls disorder",
		newArgs: []string{"--desync-tls-disorder"},
		check:   func(t *testing.T, c *Config) { assert.True(t, c.Desync.TLS.Disorder) },
	},
	{
		name:    "tls split-mode",
		newArgs: []string{"--desync-tls-split-mode", "chunk:7"},
		check: func(t *testing.T, c *Config) {
			assert.Equal(t, HTTPSSplitModeChunk, c.Desync.TLS.SplitMode)
			assert.Equal(t, uint8(7), c.Desync.TLS.ChunkSize)
		},
	},
	{
		name:    "tls skip",
		newArgs: []string{"--desync-tls-skip"},
		check:   func(t *testing.T, c *Config) { assert.True(t, c.Desync.TLS.Skip) },
	},
	{
		name:    "udp fake-preflight",
		newArgs: []string{"--desync-udp-fake-preflight", "3"},
		check:   func(t *testing.T, c *Config) { assert.Equal(t, uint8(3), c.Desync.UDP.FakePreflight) },
	},
	{
		name:    "udp fake-preflight-data",
		newArgs: []string{"--desync-udp-fake-preflight-data", "0x01,0x02"},
		check:   func(t *testing.T, c *Config) { assert.Equal(t, []byte{1, 2}, c.Desync.UDP.FakePreflightData) },
	},
	{
		name:    "udp skip",
		newArgs: []string{"--desync-udp-skip"},
		check:   func(t *testing.T, c *Config) { assert.True(t, c.Desync.UDP.Skip) },
	},
	{
		name:    "fake-ttl-default",
		newArgs: []string{"--desync-fake-ttl-default", "12"},
		check:   func(t *testing.T, c *Config) { assert.Equal(t, uint8(12), c.Desync.FakeTTL.Default) },
	},
	{
		name:    "fake-ttl-min",
		newArgs: []string{"--desync-fake-ttl-min", "4"},
		check:   func(t *testing.T, c *Config) { assert.Equal(t, uint8(4), c.Desync.FakeTTL.Min) },
	},
	{
		name:    "fake-ttl-max",
		newArgs: []string{"--desync-fake-ttl-max", "40"},
		check:   func(t *testing.T, c *Config) { assert.Equal(t, uint8(40), c.Desync.FakeTTL.Max) },
	},
	{
		name:    "fake-ttl-offset",
		newArgs: []string{"--desync-fake-ttl-offset=-3"},
		check:   func(t *testing.T, c *Config) { assert.Equal(t, int8(-3), c.Desync.FakeTTL.Offset) },
	},
	{
		name:    "tls fake-stutter",
		newArgs: []string{"--desync-tls-fake-stutter", "2"},
		check:   func(t *testing.T, c *Config) { assert.Equal(t, uint8(2), c.Desync.TLS.FakeStutter) },
	},
	{
		name:    "tls fake-seq-offset",
		newArgs: []string{"--desync-tls-fake-seq-offset", "-5"},
		check:   func(t *testing.T, c *Config) { assert.Equal(t, int64(-5), c.Desync.TLS.FakeSeqOffset) },
	},
	{
		name:    "tls fake-ack-offset",
		newArgs: []string{"--desync-tls-fake-ack-offset", "-6"},
		check:   func(t *testing.T, c *Config) { assert.Equal(t, int64(-6), c.Desync.TLS.FakeAckOffset) },
	},
	{
		name:    "tls fake-bad-md5sig",
		newArgs: []string{"--desync-tls-fake-bad-md5sig"},
		check:   func(t *testing.T, c *Config) { assert.True(t, c.Desync.TLS.FakeBadMD5Sig) },
	},
	{
		name:    "tls syn-ack-timeout",
		newArgs: []string{"--desync-tls-syn-ack-timeout", "70"},
		check: func(t *testing.T, c *Config) {
			assert.Equal(t, 70*time.Millisecond, c.Desync.TLS.SynAckTimeout)
		},
	},
}

func TestDesyncFlags(t *testing.T) {
	// The TOML sets every option to a value that differs from the flags'
	// (the booleans are false, the flags set true).
	const toml = `
[desync.fake-ttl]
default = 99
min = 2
max = 90
offset = -9
[desync.tls]
fake-preflight = 8
fake-preflight-data = [0xaa]
disorder = false
split-mode = "sni"
skip = false
fake-stutter = 8
fake-seq-offset = 8
fake-ack-offset = 8
fake-bad-md5sig = false
syn-ack-timeout = 88
[desync.udp]
fake-preflight = 8
fake-preflight-data = [0xaa]
skip = false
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
		"--desync-udp-idle-timeout",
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
