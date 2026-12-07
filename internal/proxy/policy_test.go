package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
)

// tlsRule returns a tls rule that tags its settings with its name, as SafeSNI.
func tlsRule(
	name string,
	priority uint16,
	domains, cidrs []string,
) config.Rule[config.DesyncOptions] {
	return kindRule(name, priority, domains, cidrs, config.DesyncOptions{SafeSNI: name})
}

func newTestPolicy(t *testing.T, rules config.RuleSets) *Policy {
	t.Helper()
	base := &config.RuntimeConfig{}
	base.Desync.SafeSNI = "base"
	p, err := NewPolicy(base, rules, nil)
	require.NoError(t, err)
	return p
}

func TestPolicy_TLSFor(t *testing.T) {
	const (
		host = "example.com"
		cidr = "192.0.2.0/24"
	)
	inCIDR := ips("192.0.2.7")

	tcs := []struct {
		name     string
		rules    []config.Rule[config.DesyncOptions]
		sni      string
		hostName string
		addrs    []netip.Addr
		want     string
	}{
		{
			name: "name only",
			rules: []config.Rule[config.DesyncOptions]{
				tlsRule("domain", 0, []string{host}, nil),
			},
			hostName: host,
			want:     "domain",
		},
		{
			name: "address only",
			rules: []config.Rule[config.DesyncOptions]{
				tlsRule("addr", 0, nil, []string{cidr}),
			},
			addrs: inCIDR,
			want:  "addr",
		},
		{
			name: "both, the domain has the higher priority",
			rules: []config.Rule[config.DesyncOptions]{
				tlsRule("domain", 2, []string{host}, nil),
				tlsRule("addr", 1, nil, []string{cidr}),
			},
			hostName: host,
			addrs:    inCIDR,
			want:     "domain",
		},
		{
			name: "both, the address has the higher priority",
			rules: []config.Rule[config.DesyncOptions]{
				tlsRule("domain", 1, []string{host}, nil),
				tlsRule("addr", 2, nil, []string{cidr}),
			},
			hostName: host,
			addrs:    inCIDR,
			want:     "addr",
		},
		{
			name: "a tie goes to the address",
			rules: []config.Rule[config.DesyncOptions]{
				tlsRule("domain", 1, []string{host}, nil),
				tlsRule("addr", 1, nil, []string{cidr}),
			},
			hostName: host,
			addrs:    inCIDR,
			want:     "addr",
		},
		{
			name: "no rule matches",
			rules: []config.Rule[config.DesyncOptions]{
				tlsRule("domain", 0, []string{host}, nil),
			},
			hostName: "other.test",
			addrs:    ips("198.51.100.1"),
			want:     "base",
		},
		{
			name: "the sni is matched before the name",
			rules: []config.Rule[config.DesyncOptions]{
				tlsRule("by-sni", 0, []string{host}, nil),
				tlsRule("by-name", 0, []string{"requested.test"}, nil),
			},
			sni:      host,
			hostName: "requested.test",
			want:     "by-sni",
		},
		{
			name: "an empty sni falls back to the name",
			rules: []config.Rule[config.DesyncOptions]{
				tlsRule("by-name", 0, []string{host}, nil),
			},
			hostName: host,
			want:     "by-name",
		},
		{
			name: "an IP-literal sni falls back to the name",
			rules: []config.Rule[config.DesyncOptions]{
				tlsRule("by-name", 0, []string{host}, nil),
			},
			sni:      "192.0.2.7",
			hostName: host,
			want:     "by-name",
		},
		{
			name: "an IP-literal name is the address",
			rules: []config.Rule[config.DesyncOptions]{
				tlsRule("addr", 0, nil, []string{cidr}),
			},
			hostName: "192.0.2.7",
			want:     "addr",
		},
		{
			name: "an IPv4-mapped IPv6 name is the IPv4 address",
			rules: []config.Rule[config.DesyncOptions]{
				tlsRule("addr", 0, nil, []string{cidr}),
			},
			hostName: "::ffff:192.0.2.7",
			want:     "addr",
		},
		{
			name: "an IP-literal name is not a domain",
			rules: []config.Rule[config.DesyncOptions]{
				tlsRule("domain", 0, []string{"**"}, nil),
			},
			hostName: "192.0.2.7",
			want:     "base",
		},
		{
			name: "a zoned IP-literal name is matched as a domain name",
			rules: []config.Rule[config.DesyncOptions]{
				tlsRule("zoned", 0, []string{"fe80::1%en0"}, nil),
			},
			hostName: "fe80::1%en0",
			want:     "zoned",
		},
		{
			name: "given addresses win over an IP-literal name",
			rules: []config.Rule[config.DesyncOptions]{
				tlsRule("addr", 0, nil, []string{cidr}),
			},
			hostName: "192.0.2.7",
			addrs:    ips("198.51.100.1"),
			want:     "base",
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			p := newTestPolicy(t, config.RuleSets{TLS: tc.rules})
			got := p.TLSFor(zerolog.Nop(), tc.sni, tc.hostName, tc.addrs)
			require.NotNil(t, got)
			assert.Equal(t, tc.want, got.SafeSNI)
		})
	}
}

func TestNewPolicy_NoRules(t *testing.T) {
	p := newTestPolicy(t, config.RuleSets{})
	l := zerolog.Nop()
	addrs := ips("192.0.2.7")

	assert.Same(t, &p.base.dns, p.DNSFor(l, "example.com"))
	assert.Same(t, &p.base.conn, p.ConnFor(l, "example.com", addrs))
	assert.Same(t, &p.base.desync, p.TLSFor(l, "example.com", "example.com", addrs))
	assert.Same(t, &p.base.desync, p.QUICFor(l, "example.com", "example.com", addrs))
	assert.Same(t, &p.base.desync, p.UDPFor(l, "example.com", addrs))
}

func TestPolicy_ConnFor(t *testing.T) {
	l := zerolog.Nop()
	cidr, host := []string{"192.0.2.0/24"}, []string{"example.com"}
	p := newTestPolicy(t, config.RuleSets{
		Conn: []config.Rule[config.ConnSettings]{
			kindRule("conn-domain", 1, host, nil, config.ConnSettings{IPv6: true}),
			kindRule("conn-addr", 1, nil, cidr, config.ConnSettings{IPv4Only: true}),
		},
	})

	// The address wins the tie.
	assert.True(t, p.ConnFor(l, "example.com", ips("192.0.2.7")).IPv4Only)
	assert.True(t, p.ConnFor(l, "example.com", nil).IPv6)
	assert.Same(t, &p.base.conn, p.ConnFor(l, "other.test", nil))
}

func TestPolicy_QUICFor(t *testing.T) {
	l := zerolog.Nop()
	p := newTestPolicy(t, config.RuleSets{
		QUIC: []config.Rule[config.DesyncOptions]{
			kindRule("quic-domain", 0, []string{"example.com"}, nil,
				config.DesyncOptions{SafeSNI: "quic-domain"}),
			kindRule("quic-sni", 0, []string{"sni.test"}, nil,
				config.DesyncOptions{SafeSNI: "quic-sni"}),
		},
	})

	assert.Equal(t, "quic-domain", p.QUICFor(l, "", "example.com", nil).SafeSNI)
	assert.Equal(t, "quic-sni", p.QUICFor(l, "sni.test", "example.com", nil).SafeSNI)
	assert.Same(t, &p.base.desync, p.QUICFor(l, "", "other.test", nil))
}

func TestPolicy_UDPFor(t *testing.T) {
	l := zerolog.Nop()
	p := newTestPolicy(t, config.RuleSets{
		UDP: []config.Rule[config.DesyncOptions]{
			kindRule("udp-addr", 0, nil, []string{"192.0.2.0/24"},
				config.DesyncOptions{UDPFakePreflight: 7}),
		},
	})

	assert.Equal(t, uint8(7), p.UDPFor(l, "", ips("192.0.2.7")).UDPFakePreflight)
	assert.Same(t, &p.base.desync, p.UDPFor(l, "example.com", nil))
}

func TestPolicy_DNSFor(t *testing.T) {
	const host = "example.com"
	connRule := func(domain string, s config.ConnSettings) []config.Rule[config.ConnSettings] {
		return []config.Rule[config.ConnSettings]{
			kindRule("c", 0, []string{domain}, nil, s),
		}
	}
	// dnsRule has the record types opposite to the base's (A and AAAA).
	dnsRule := func(domain string, qType config.DNSQueryType) config.Rule[config.DNSOptions] {
		return kindRule("dns", 0, []string{domain}, nil,
			config.DNSOptions{HTTPSURL: "rule-url", QType: qType})
	}

	tcs := []struct {
		name      string
		dns       []config.Rule[config.DNSOptions]
		conn      []config.Rule[config.ConnSettings]
		query     string
		wantURL   string
		wantQType config.DNSQueryType
		wantShare bool // the result is the shared options, not a copy
	}{
		{
			name:      "no rule gives the base options",
			query:     "other.test",
			wantURL:   "base-url",
			wantQType: config.DNSQueryIPv4,
			wantShare: true,
		},
		{
			name: "a dns rule alone gives its own options and types",
			dns: []config.Rule[config.DNSOptions]{
				dnsRule(host, config.DNSQueryAll),
			},
			query:     host,
			wantURL:   "rule-url",
			wantQType: config.DNSQueryAll,
		},
		{
			name: "an IP-literal name is not matched as a domain",
			dns: []config.Rule[config.DNSOptions]{
				dnsRule("**", config.DNSQueryAll),
			},
			query:     "192.0.2.7",
			wantURL:   "base-url",
			wantQType: config.DNSQueryIPv4,
			wantShare: true,
		},
		{
			name:      "ipv6 on gives both types",
			conn:      connRule(host, config.ConnSettings{IPv6: true}),
			query:     host,
			wantURL:   "base-url",
			wantQType: config.DNSQueryAll,
		},
		{
			name:      "ipv6 off keeps the base A type without a copy",
			conn:      connRule(host, config.ConnSettings{IPv4Only: true}),
			query:     host,
			wantURL:   "base-url",
			wantQType: config.DNSQueryIPv4,
			wantShare: true,
		},
		{
			name: "ipv6 on overrides the types of the dns rule",
			dns: []config.Rule[config.DNSOptions]{
				dnsRule(host, config.DNSQueryIPv4),
			},
			conn:      connRule(host, config.ConnSettings{IPv6: true}),
			query:     host,
			wantURL:   "rule-url",
			wantQType: config.DNSQueryAll,
		},
		{
			name: "ipv6 off overrides the types of the dns rule",
			dns: []config.Rule[config.DNSOptions]{
				dnsRule(host, config.DNSQueryAll),
			},
			conn:      connRule(host, config.ConnSettings{IPv4Only: true}),
			query:     host,
			wantURL:   "rule-url",
			wantQType: config.DNSQueryIPv4,
		},
		{
			name: "an address rule is not matched by name",
			conn: []config.Rule[config.ConnSettings]{
				kindRule(
					"c",
					0,
					nil,
					[]string{"192.0.2.0/24"},
					config.ConnSettings{IPv6: true},
				),
			},
			query:     "192.0.2.7",
			wantURL:   "base-url",
			wantQType: config.DNSQueryIPv4,
			wantShare: true,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			base := &config.RuntimeConfig{}
			base.DNS = config.DNSOptions{HTTPSURL: "base-url", QType: config.DNSQueryIPv4}
			rules := config.RuleSets{DNS: tc.dns, Conn: tc.conn}
			p, err := NewPolicy(base, rules, nil)
			require.NoError(t, err)
			wantRuleQTypes := map[string]config.DNSQueryType{}
			for _, r := range tc.dns {
				wantRuleQTypes[r.Name] = r.Settings.QType
			}

			got := p.DNSFor(zerolog.Nop(), tc.query)
			require.NotNil(t, got)
			assert.Equal(t, tc.wantURL, got.HTTPSURL)
			assert.Equal(t, tc.wantQType, got.QType)
			if tc.wantShare {
				assert.Same(t, &p.base.dns, got)
			}

			// The shared options keep their own types.
			assert.Equal(t, config.DNSQueryIPv4, base.DNS.QType)
			assert.Equal(t, config.DNSQueryIPv4, p.base.dns.QType)
			for _, r := range tc.dns {
				assert.Equal(t, wantRuleQTypes[r.Name], r.Settings.QType)
			}
		})
	}
}

// Of two rules with the same pattern and priority, the first one applies.
func TestNewPolicy_samePatternAndPriority(t *testing.T) {
	p := newTestPolicy(t, config.RuleSets{
		TLS: []config.Rule[config.DesyncOptions]{
			tlsRule("a", 1, []string{"example.com"}, nil),
			tlsRule("b", 1, []string{"example.com"}, nil),
		},
	})

	got := p.TLSFor(zerolog.Nop(), "", "example.com", nil)
	assert.Equal(t, "a", got.SafeSNI)
}

// loadConfig loads the config of the TOML text src as the server does.
func loadConfig(t *testing.T, src string) *config.Config {
	t.Helper()
	path := filepath.Join(t.TempDir(), "spoofdpi.toml")
	require.NoError(t, os.WriteFile(path, []byte(src), 0o644))

	var cfg *config.Config
	cmd := config.CreateCommand(
		func(_ context.Context, _ string, c *config.Config) error {
			cfg = c
			return nil
		},
		"", "", "")
	require.NoError(
		t,
		cmd.Run(context.Background(), []string{"spoofdpi", "--config", path}),
	)
	require.NotNil(t, cfg)
	return cfg
}

// TestNewPolicy_desyncRules checks how the [[desync.rules]] entries apply to
// each kind of flow: a rule applies to the kinds whose keys it sets, and to
// every kind when it sets a common key, and a flow takes only the keys of its
// kind and the common keys.
func TestNewPolicy_desyncRules(t *testing.T) {
	cfg := loadConfig(t, `
[desync]
tls-skip = true
quic-skip = true
udp-skip = true
fake-ttl-offset = 2

[[desync.rules]]
name = "quic only"
match.domains = ["quic.example"]
quic-skip = false
quic-fake-preflight = 3

[[desync.rules]]
name = "common only"
match = { domains = ["common.example"] }
fake-ttl-offset = -1
`)
	p, err := NewPolicy(&cfg.RuntimeConfig, cfg.Rules, nil)
	require.NoError(t, err)
	log := zerolog.Nop()
	base := &cfg.RuntimeConfig

	t.Run(
		"a rule with quic keys alone leaves tls and udp at the base",
		func(t *testing.T) {
			tls := p.TLSFor(log, "quic.example", "quic.example", nil)
			assert.Same(t, &p.base.desync, tls)
			assert.Equal(t, base.Desync, *tls)
			assert.True(t, tls.TLSSkip)
			assert.Same(t, &p.base.desync, p.UDPFor(log, "quic.example", nil))

			quic := p.QUICFor(log, "quic.example", "quic.example", nil)
			assert.False(t, quic.QUICSkip)
			assert.Equal(t, uint8(3), quic.QUICFakePreflight)
			assert.Equal(t, int8(2), quic.FakeTTLOffset)
		},
	)

	t.Run("a rule with common keys alone applies to every kind", func(t *testing.T) {
		const host = "common.example"
		tls := p.TLSFor(log, host, host, nil)
		quic := p.QUICFor(log, host, host, nil)
		udp := p.UDPFor(log, host, nil)

		assert.Equal(t, int8(-1), tls.FakeTTLOffset)
		assert.Equal(t, int8(-1), quic.FakeTTLOffset)
		assert.Equal(t, int8(-1), udp.FakeTTLOffset)
		assert.True(t, tls.TLSSkip, "skip is not reset")
		assert.True(t, quic.QUICSkip, "skip is not reset")
		assert.True(t, udp.UDPSkip, "skip is not reset")
		want := base.Desync
		want.FakeTTLOffset = -1
		assert.Equal(t, want, *tls)
		assert.Equal(t, want, *quic)
		assert.Equal(t, want, *udp)
	})
}

func TestNewPolicy_Translator(t *testing.T) {
	rules := config.RuleSets{
		TLS: []config.Rule[config.DesyncOptions]{
			tlsRule("addr", 0, nil, []string{"192.0.2.0/24"}),
		},
	}
	p, err := NewPolicy(&config.RuntimeConfig{}, rules, wellKnownTranslator(t))
	require.NoError(t, err)

	got := p.TLSFor(zerolog.Nop(), "", "", ips("64:ff9b::c000:207"))
	assert.Equal(t, "addr", got.SafeSNI)
}

func TestPolicy_TLSFor_LogsMatch(t *testing.T) {
	p := newTestPolicy(t, config.RuleSets{
		TLS: []config.Rule[config.DesyncOptions]{
			tlsRule("by-sni", 3, []string{"example.com"}, nil),
			tlsRule("by-addr", 5, nil, []string{"192.0.2.0/24"}),
		},
	})

	tcs := []struct {
		name     string
		level    zerolog.Level
		sni      string
		hostName string
		addrs    []netip.Addr
		wantBy   string
		wantName string
	}{
		{"sni", zerolog.TraceLevel, "example.com", "requested.test", nil, "sni", "by-sni"},
		{"domain", zerolog.TraceLevel, "", "example.com", nil, "domain", "by-sni"},
		{"addr", zerolog.TraceLevel, "", "", ips("192.0.2.7"), "addr", "by-addr"},
		{"base logs nothing", zerolog.TraceLevel, "", "other.test", nil, "", ""},
		{"not at debug level", zerolog.DebugLevel, "", "example.com", nil, "", ""},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			l := zerolog.New(&buf).Level(tc.level)
			p.TLSFor(l, tc.sni, tc.hostName, tc.addrs)

			if tc.wantBy == "" {
				assert.Empty(t, buf.String())
				return
			}
			var line struct {
				Message string `json:"message"`
				Summary struct {
					Kind     string `json:"kind"`
					By       string `json:"by"`
					Name     string `json:"name"`
					Priority uint16 `json:"priority"`
				} `json:"summary"`
			}
			require.NoError(t, json.Unmarshal(buf.Bytes(), &line))
			assert.Equal(t, "match", line.Message)
			assert.Equal(t, "tls", line.Summary.Kind)
			assert.Equal(t, tc.wantBy, line.Summary.By)
			assert.Equal(t, tc.wantName, line.Summary.Name)
		})
	}
}
