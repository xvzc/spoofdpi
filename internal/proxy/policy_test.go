package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
)

// tlsRule returns a tls rule that tags its settings with its name, as SafeSNI.
func tlsRule(
	name string,
	domains, cidrs []string,
) config.Rule[config.DesyncPatch] {
	return kindRule[config.DesyncPatch](
		name,
		domains,
		cidrs,
		config.DesyncOptions{SafeSNI: name},
	)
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
		rules    []config.Rule[config.DesyncPatch]
		sni      string
		hostName string
		addrs    []netip.Addr
		want     string
	}{
		{
			name: "name only",
			rules: []config.Rule[config.DesyncPatch]{
				tlsRule("domain", []string{host}, nil),
			},
			hostName: host,
			want:     "domain",
		},
		{
			name: "address only",
			rules: []config.Rule[config.DesyncPatch]{
				tlsRule("addr", nil, []string{cidr}),
			},
			addrs: inCIDR,
			want:  "addr",
		},
		{
			name: "both: the domain is more specific",
			rules: []config.Rule[config.DesyncPatch]{
				tlsRule("domain", []string{host}, nil),
				tlsRule("addr", nil, []string{cidr}),
			},
			hostName: host,
			addrs:    inCIDR,
			want:     "domain",
		},
		{
			name: "both: the domain is more specific whatever the order",
			rules: []config.Rule[config.DesyncPatch]{
				tlsRule("addr", nil, []string{cidr}),
				tlsRule("domain", []string{host}, nil),
			},
			hostName: host,
			addrs:    inCIDR,
			want:     "domain",
		},
		{
			name: "no rule matches",
			rules: []config.Rule[config.DesyncPatch]{
				tlsRule("domain", []string{host}, nil),
			},
			hostName: "other.test",
			addrs:    ips("198.51.100.1"),
			want:     "base",
		},
		{
			name: "the sni is matched before the name",
			rules: []config.Rule[config.DesyncPatch]{
				tlsRule("by-sni", []string{host}, nil),
				tlsRule("by-name", []string{"requested.test"}, nil),
			},
			sni:      host,
			hostName: "requested.test",
			want:     "by-sni",
		},
		{
			name: "an empty sni falls back to the name",
			rules: []config.Rule[config.DesyncPatch]{
				tlsRule("by-name", []string{host}, nil),
			},
			hostName: host,
			want:     "by-name",
		},
		{
			name: "an IP-literal sni falls back to the name",
			rules: []config.Rule[config.DesyncPatch]{
				tlsRule("by-name", []string{host}, nil),
			},
			sni:      "192.0.2.7",
			hostName: host,
			want:     "by-name",
		},
		{
			name: "an IP-literal name is the address",
			rules: []config.Rule[config.DesyncPatch]{
				tlsRule("addr", nil, []string{cidr}),
			},
			hostName: "192.0.2.7",
			want:     "addr",
		},
		{
			name: "an IPv4-mapped IPv6 name is the IPv4 address",
			rules: []config.Rule[config.DesyncPatch]{
				tlsRule("addr", nil, []string{cidr}),
			},
			hostName: "::ffff:192.0.2.7",
			want:     "addr",
		},
		{
			name: "an IP-literal name is not a domain",
			rules: []config.Rule[config.DesyncPatch]{
				tlsRule("domain", []string{"**"}, nil),
			},
			hostName: "192.0.2.7",
			want:     "base",
		},
		{
			name: "a zoned IP-literal name is matched as a domain name",
			rules: []config.Rule[config.DesyncPatch]{
				tlsRule("zoned", []string{"fe80::1%en0"}, nil),
			},
			hostName: "fe80::1%en0",
			want:     "zoned",
		},
		{
			name: "given addresses win over an IP-literal name",
			rules: []config.Rule[config.DesyncPatch]{
				tlsRule("addr", nil, []string{cidr}),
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

	dnsOpts, _ := p.DNSFor(l, "example.com")
	assert.Same(t, &p.base.dns, dnsOpts)
	assert.Same(t, &p.base.conn, p.ConnFor(l, "example.com", addrs))
	assert.Same(t, &p.base.desync, p.TLSFor(l, "example.com", "example.com", addrs))
	assert.Same(t, &p.base.desync, p.QUICFor(l, "example.com", "example.com", addrs))
	assert.Same(t, &p.base.desync, p.UDPFor(l, "example.com", addrs))
}

func TestPolicy_ConnFor(t *testing.T) {
	l := zerolog.Nop()
	cidr, host := []string{"192.0.2.0/24"}, []string{"example.com"}
	p := newTestPolicy(t, config.RuleSets{
		Conn: []config.Rule[config.ConnPatch]{
			kindRule[config.ConnPatch](
				"conn-domain",
				host,
				nil,
				config.ConnOptions{IPFamilies: bothFamilies},
			),
			kindRule[config.ConnPatch](
				"conn-addr",
				nil,
				cidr,
				config.ConnOptions{IPFamilies: config.IPFamilyIPv4},
			),
		},
	})

	// The domain rule is the more specific.
	assert.Equal(t, config.ConnOptions{IPFamilies: bothFamilies},
		*p.ConnFor(l, "example.com", ips("192.0.2.7")))
	assert.Equal(
		t,
		config.IPFamilyIPv4,
		p.ConnFor(l, "other.test", ips("192.0.2.7")).IPFamilies,
	)
	assert.Equal(t, bothFamilies, p.ConnFor(l, "example.com", nil).IPFamilies)
	assert.Same(t, &p.base.conn, p.ConnFor(l, "other.test", nil))
}

func TestPolicy_QUICFor(t *testing.T) {
	l := zerolog.Nop()
	p := newTestPolicy(t, config.RuleSets{
		QUIC: []config.Rule[config.DesyncPatch]{
			kindRule[config.DesyncPatch]("quic-domain", []string{"example.com"}, nil,
				config.DesyncOptions{SafeSNI: "quic-domain"}),
			kindRule[config.DesyncPatch]("quic-sni", []string{"sni.test"}, nil,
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
		UDP: []config.Rule[config.DesyncPatch]{
			kindRule[config.DesyncPatch]("udp-addr", nil, []string{"192.0.2.0/24"},
				config.DesyncOptions{UDPFakePreflight: 7}),
		},
	})

	assert.Equal(t, uint8(7), p.UDPFor(l, "", ips("192.0.2.7")).UDPFakePreflight)
	assert.Same(t, &p.base.desync, p.UDPFor(l, "example.com", nil))
}

func TestPolicy_DNSFor(t *testing.T) {
	const host = "example.com"
	connRule := func(
		domain string,
		families config.IPFamily,
	) []config.Rule[config.ConnPatch] {
		return []config.Rule[config.ConnPatch]{
			kindRule[config.ConnPatch](
				"c",
				[]string{domain},
				nil,
				config.ConnOptions{IPFamilies: families},
			),
		}
	}
	dnsRule := func(domain string) config.Rule[config.DNSPatch] {
		return kindRule[config.DNSPatch](
			"dns",
			[]string{domain},
			nil,
			config.DNSOptions{HTTPSURL: "rule-url"},
		)
	}

	tcs := []struct {
		name         string
		dns          []config.Rule[config.DNSPatch]
		conn         []config.Rule[config.ConnPatch]
		query        string
		wantURL      string
		wantFamilies config.IPFamily
		wantShare    bool // the result is the shared options
	}{
		{
			name:         "no rule gives the base options",
			query:        "other.test",
			wantURL:      "base-url",
			wantFamilies: config.IPFamilyIPv4,
			wantShare:    true,
		},
		{
			name: "a dns rule alone gives its own options and the base families",
			dns: []config.Rule[config.DNSPatch]{
				dnsRule(host),
			},
			query:        host,
			wantURL:      "rule-url",
			wantFamilies: config.IPFamilyIPv4,
		},
		{
			name: "an IP-literal name is not matched as a domain",
			dns: []config.Rule[config.DNSPatch]{
				dnsRule("**"),
			},
			query:        "192.0.2.7",
			wantURL:      "base-url",
			wantFamilies: config.IPFamilyIPv4,
			wantShare:    true,
		},
		{
			name:         "a rule with both families gives both",
			conn:         connRule(host, bothFamilies),
			query:        host,
			wantURL:      "base-url",
			wantFamilies: bothFamilies,
		},
		{
			name:         "a rule with ipv6 alone gives ipv6",
			conn:         connRule(host, config.IPFamilyIPv6),
			query:        host,
			wantURL:      "base-url",
			wantFamilies: config.IPFamilyIPv6,
		},
		{
			name:         "a rule with ipv4 alone gives ipv4",
			conn:         connRule(host, config.IPFamilyIPv4),
			query:        host,
			wantURL:      "base-url",
			wantFamilies: config.IPFamilyIPv4,
			wantShare:    true,
		},
		{
			name: "the families come from the conn rule, not the dns rule",
			dns: []config.Rule[config.DNSPatch]{
				dnsRule(host),
			},
			conn:         connRule(host, bothFamilies),
			query:        host,
			wantURL:      "rule-url",
			wantFamilies: bothFamilies,
		},
		{
			name: "ipv4 alone from the conn rule with a dns rule",
			dns: []config.Rule[config.DNSPatch]{
				dnsRule(host),
			},
			conn:         connRule(host, config.IPFamilyIPv4),
			query:        host,
			wantURL:      "rule-url",
			wantFamilies: config.IPFamilyIPv4,
		},
		{
			name: "an address rule is not matched by name",
			conn: []config.Rule[config.ConnPatch]{
				kindRule[config.ConnPatch]("c",
					nil,
					[]string{"192.0.2.0/24"},
					config.ConnOptions{IPFamilies: bothFamilies},
				),
			},
			query:        "192.0.2.7",
			wantURL:      "base-url",
			wantFamilies: config.IPFamilyIPv4,
			wantShare:    true,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			base := &config.RuntimeConfig{}
			base.DNS = config.DNSOptions{HTTPSURL: "base-url"}
			base.Conn.IPFamilies = config.IPFamilyIPv4
			rules := config.RuleSets{DNS: tc.dns, Conn: tc.conn}
			p, err := NewPolicy(base, rules, nil)
			require.NoError(t, err)

			got, families := p.DNSFor(zerolog.Nop(), tc.query)
			require.NotNil(t, got)
			assert.Equal(t, tc.wantURL, got.HTTPSURL)
			assert.Equal(t, tc.wantFamilies, families)
			if tc.wantShare {
				assert.Same(t, &p.base.dns, got)
			}
		})
	}
}

// With a translator, on an IPv6-only network, an ip-families with ipv6 asks
// for ipv4 too, for the translator to synthesize from; ipv4 alone stays as
// it is.
func TestPolicy_DNSFor_NAT64(t *testing.T) {
	const host = "example.com"
	tcs := []struct {
		name         string
		base         config.IPFamily
		rule         config.IPFamily
		wantFamilies config.IPFamily
	}{
		{name: "global ipv6", base: config.IPFamilyIPv6, wantFamilies: bothFamilies},
		{name: "global both", base: bothFamilies, wantFamilies: bothFamilies},
		{name: "global ipv4", base: config.IPFamilyIPv4, wantFamilies: config.IPFamilyIPv4},
		{
			name:         "a rule with ipv6",
			base:         config.IPFamilyIPv4,
			rule:         config.IPFamilyIPv6,
			wantFamilies: bothFamilies,
		},
		{
			name:         "a rule with ipv4",
			base:         config.IPFamilyIPv6,
			rule:         config.IPFamilyIPv4,
			wantFamilies: config.IPFamilyIPv4,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			base := &config.RuntimeConfig{}
			base.Conn.IPFamilies = tc.base
			var rules config.RuleSets
			if tc.rule != 0 {
				rules.Conn = []config.Rule[config.ConnPatch]{
					kindRule[config.ConnPatch](
						"c",
						[]string{host},
						nil,
						config.ConnOptions{IPFamilies: tc.rule},
					),
				}
			}
			p, err := NewPolicy(base, rules, wellKnownTranslator(t))
			require.NoError(t, err)

			_, families := p.DNSFor(zerolog.Nop(), host)
			assert.Equal(t, tc.wantFamilies, families)
			assert.Equal(t, tc.base, base.Conn.IPFamilies, "the base ip-families is kept")
		})
	}
}

// Of two rules with the same pattern, the later one wins.
func TestNewPolicy_samePattern(t *testing.T) {
	p := newTestPolicy(t, config.RuleSets{
		TLS: []config.Rule[config.DesyncPatch]{
			tlsRule("a", []string{"example.com"}, nil),
			tlsRule("b", []string{"example.com"}, nil),
		},
	})

	got := p.TLSFor(zerolog.Nop(), "", "example.com", nil)
	assert.Equal(t, "b", got.SafeSNI)
}

// loadConfig loads the config of the TOML text src, with the flags args, as
// the server does.
func loadConfig(t testing.TB, src string, args ...string) *config.Config {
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
		cmd.Run(
			context.Background(),
			append([]string{"spoofdpi", "--config", path}, args...),
		),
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
		TLS: []config.Rule[config.DesyncPatch]{
			tlsRule("addr", nil, []string{"192.0.2.0/24"}),
		},
	}
	p, err := NewPolicy(&config.RuntimeConfig{}, rules, wellKnownTranslator(t))
	require.NoError(t, err)

	got := p.TLSFor(zerolog.Nop(), "", "", ips("64:ff9b::c000:207"))
	assert.Equal(t, "addr", got.SafeSNI)
}

// mergeConfig is the [desync] table of the merge examples, before its
// rules.
const mergeConfig = `
[desync]
tls-split           = "mode=sni"
tls-split-disorder  = false
quic-fake-preflight = 0
`

// mergeRules are the rules of mergeConfig, which a test writes in either
// order.
var mergeRules = [2]string{`
[[desync.rules]]
match.domains      = ["example.ru"]
tls-split-disorder = true
`, `
[[desync.rules]]
match.domains       = ["*.ru"]
tls-split           = "mode=chunk:size=35"
quic-fake-preflight = 3
`}

// Every rule that matches applies, the more specific over the less, whatever
// their order in the file.
func TestNewPolicy_mergesRules(t *testing.T) {
	for _, reversed := range []bool{false, true} {
		name := "exact rule first"
		rules := mergeRules[0] + mergeRules[1]
		if reversed {
			name = "exact rule last"
			rules = mergeRules[1] + mergeRules[0]
		}
		t.Run(name, func(t *testing.T) {
			cfg := loadConfig(t, mergeConfig+rules)
			p, err := NewPolicy(&cfg.RuntimeConfig, cfg.Rules, nil)
			require.NoError(t, err)
			log := zerolog.Nop()

			tls := p.TLSFor(log, "example.ru", "example.ru", nil)
			assert.Equal(t, "mode=chunk:size=35", tls.TLSSplit.String())
			assert.True(t, tls.TLSSplitDisorder)
			quic := p.QUICFor(log, "example.ru", "example.ru", nil)
			assert.Equal(t, uint8(3), quic.QUICFakePreflight)

			other := p.TLSFor(log, "other.ru", "other.ru", nil)
			assert.Equal(t, "mode=chunk:size=35", other.TLSSplit.String())
			assert.False(t, other.TLSSplitDisorder)
		})
	}
}

// The rules of the rule flags come after the file's: of two equally specific
// rules, the flag's wins, but a more specific rule of the file wins over a
// less specific one of a flag.
func TestNewPolicy_ruleFlags(t *testing.T) {
	cfg := loadConfig(t, `
[[desync.rules]]
match.domains      = ["example.ru"]
tls-split-disorder = false

[[desync.rules]]
match.domains      = ["www.example.ru"]
tls-split-disorder = false
`,
		"--desync-rule", `match.domains=["example.ru"], tls-split-disorder=true`,
		"--desync-rule", `match.domains=["*.example.ru"], tls-split-disorder=true`,
	)
	p, err := NewPolicy(&cfg.RuntimeConfig, cfg.Rules, nil)
	require.NoError(t, err)
	log := zerolog.Nop()

	for host, want := range map[string]bool{
		"example.ru":     true,
		"www.example.ru": false,
		"api.example.ru": true,
	} {
		t.Run(host, func(t *testing.T) {
			assert.Equal(t, want, p.TLSFor(log, host, host, nil).TLSSplitDisorder)
		})
	}
}

// The dns and connection rules merge as the desync rules do.
func TestNewPolicy_mergesDNSAndConnRules(t *testing.T) {
	cfg := loadConfig(t, `
[[dns.rules]]
match.domains = ["a.example.com"]
timeout = 300

[[dns.rules]]
match.domains = ["*.example.com"]
mode = "https"
timeout = 200

[[conn.rules]]
match.domains = ["a.example.com"]
tcp-timeout = 300

[[conn.rules]]
match.cidrs = ["192.0.2.0/24"]
tcp-timeout = 100
udp-idle-timeout = 100

[[conn.rules]]
match.domains = ["**.example.com"]
tcp-timeout = 200
`)
	p, err := NewPolicy(&cfg.RuntimeConfig, cfg.Rules, nil)
	require.NoError(t, err)
	log := zerolog.Nop()

	dns, _ := p.DNSFor(log, "a.example.com")
	assert.Equal(t, config.DNSModeHTTPS, dns.Mode)
	assert.Equal(t, 300*time.Millisecond, dns.Timeout)
	dns, _ = p.DNSFor(log, "b.example.com")
	assert.Equal(t, 200*time.Millisecond, dns.Timeout)

	conn := p.ConnFor(log, "a.example.com", ips("192.0.2.7"))
	assert.Equal(t, 300*time.Millisecond, conn.TCPTimeout)
	assert.Equal(t, 100*time.Millisecond, conn.UDPIdleTimeout)
	conn = p.ConnFor(log, "b.example.com", ips("192.0.2.7"))
	assert.Equal(t, 200*time.Millisecond, conn.TCPTimeout)
	assert.Equal(t, 100*time.Millisecond, conn.UDPIdleTimeout)
}

// A kind's skip is off when a matched rule sets a key of the kind and none
// sets the skip, and otherwise comes from the rules or the base.
func TestNewPolicy_skip(t *testing.T) {
	cfg := loadConfig(t, `
[desync]
tls-skip = true
quic-skip = true
udp-skip = true

[[desync.rules]]
name = "tls"
match.domains = ["*.example.com"]
tls-split-disorder = true

[[desync.rules]]
name = "tls skip"
match.domains = ["skip.example.com"]
tls-skip = true

[[desync.rules]]
name = "quic"
match.domains = ["quic.example.org"]
quic-fake-preflight = 2

[[desync.rules]]
name = "common"
match.domains = ["**.example.org"]
fake-ttl-offset = 1
`)
	p, err := NewPolicy(&cfg.RuntimeConfig, cfg.Rules, nil)
	require.NoError(t, err)
	log := zerolog.Nop()

	tcs := []struct {
		name               string
		host               string
		tls, quic, udpSkip bool
	}{
		{"a tls rule clears tls-skip alone", "a.example.com", false, true, true},
		{"a more specific tls-skip wins", "skip.example.com", true, true, true},
		{"a quic rule does not clear tls-skip", "quic.example.org", true, false, true},
		{"a common-key rule clears no skip", "a.example.org", true, true, true},
		{"no rule keeps the base", "other.test", true, true, true},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.tls, p.TLSFor(log, tc.host, tc.host, nil).TLSSkip)
			assert.Equal(t, tc.quic, p.QUICFor(log, tc.host, tc.host, nil).QUICSkip)
			assert.Equal(t, tc.udpSkip, p.UDPFor(log, tc.host, nil).UDPSkip)
		})
	}
}

// traceLine is a trace "match" line.
type traceLine struct {
	Message string `json:"message"`
	Summary struct {
		Kind   string `json:"kind"`
		Target struct {
			Name  string   `json:"name"`
			SNI   string   `json:"sni"`
			Addrs []string `json:"addrs"`
		} `json:"target"`
		Rules []struct {
			Rule    string `json:"rule"`
			Name    string `json:"name"`
			By      string `json:"by"`
			Pattern string `json:"pattern"`
		} `json:"rules"`
		Settings map[string]struct {
			Value any    `json:"value"`
			From  string `json:"from"`
		} `json:"settings"`
	} `json:"summary"`
}

func TestPolicy_TLSFor_LogsMatch(t *testing.T) {
	cfg := loadConfig(t, mergeConfig+mergeRules[0]+mergeRules[1]+`
[[desync.rules]]
name = "addr"
match.cidrs = ["203.0.113.0/24"]
quic-fake-preflight = 1
`)
	p, err := NewPolicy(&cfg.RuntimeConfig, cfg.Rules, nil)
	require.NoError(t, err)

	t.Run("summary", func(t *testing.T) {
		var buf bytes.Buffer
		l := zerolog.New(&buf).Level(zerolog.TraceLevel)
		p.TLSFor(l, "example.ru", "example.ru", ips("203.0.113.7"))

		var line traceLine
		require.NoError(t, json.Unmarshal(buf.Bytes(), &line))
		assert.Equal(t, "match", line.Message)
		sum := line.Summary
		assert.Equal(t, "tls", sum.Kind)
		assert.Equal(t, "example.ru", sum.Target.Name)
		assert.Equal(t, "example.ru", sum.Target.SNI)
		assert.Equal(t, []string{"203.0.113.7"}, sum.Target.Addrs)

		// The quic-only address rule is not a tls rule.
		type ruleLine struct{ Rule, Name, By, Pattern string }
		var rules []ruleLine
		for _, r := range sum.Rules {
			rules = append(rules, ruleLine{r.Rule, r.Name, r.By, r.Pattern})
		}
		assert.Equal(t, []ruleLine{
			{"desync.rules[1]", "", "sni", "*.ru"},
			{"desync.rules[0]", "", "sni", "example.ru"},
		}, rules)

		assert.Len(t, sum.Settings, len(config.TLSRuleKind.Keys))
		assert.Equal(t, "mode=chunk:size=35", sum.Settings["tls-split"].Value)
		assert.Equal(t, "desync.rules[1]", sum.Settings["tls-split"].From)
		assert.Equal(t, true, sum.Settings["tls-split-disorder"].Value)
		assert.Equal(t, "desync.rules[0]", sum.Settings["tls-split-disorder"].From)
		// The skip that the rules clear comes from the last of them.
		assert.Equal(t, false, sum.Settings["tls-skip"].Value)
		assert.Equal(t, "desync.rules[0]", sum.Settings["tls-skip"].From)
		assert.Equal(t, "base", sum.Settings["fake-ttl-min"].From)
		assert.NotContains(t, sum.Settings, "quic-fake-preflight")
	})

	tcs := []struct {
		name     string
		level    zerolog.Level
		sni      string
		hostName string
		addrs    []netip.Addr
		wantBy   []string
	}{
		{
			"by sni",
			zerolog.TraceLevel,
			"example.ru",
			"requested.test",
			nil,
			[]string{"sni", "sni"},
		},
		{
			"by domain",
			zerolog.TraceLevel,
			"",
			"example.ru",
			nil,
			[]string{"domain", "domain"},
		},
		{"no rule logs nothing", zerolog.TraceLevel, "", "other.test", nil, nil},
		{"not at debug level", zerolog.DebugLevel, "", "example.ru", nil, nil},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			l := zerolog.New(&buf).Level(tc.level)
			p.TLSFor(l, tc.sni, tc.hostName, tc.addrs)

			if tc.wantBy == nil {
				assert.Empty(t, buf.String())
				return
			}
			var line traceLine
			require.NoError(t, json.Unmarshal(buf.Bytes(), &line))
			var by []string
			for _, r := range line.Summary.Rules {
				by = append(by, r.By)
			}
			assert.Equal(t, tc.wantBy, by)
		})
	}

	t.Run("by addr, with the rule's name", func(t *testing.T) {
		var buf bytes.Buffer
		l := zerolog.New(&buf).Level(zerolog.TraceLevel)
		p.QUICFor(l, "", "", ips("203.0.113.7"))

		var line traceLine
		require.NoError(t, json.Unmarshal(buf.Bytes(), &line))
		assert.Equal(t, "quic", line.Summary.Kind)
		require.Len(t, line.Summary.Rules, 1)
		assert.Equal(t, "addr", line.Summary.Rules[0].Name)
		assert.Equal(t, "addr", line.Summary.Rules[0].By)
		assert.Equal(t, "203.0.113.0/24", line.Summary.Rules[0].Pattern)
		assert.Equal(t, float64(1), line.Summary.Settings["quic-fake-preflight"].Value)
		assert.Equal(
			t,
			"desync.rules[2]",
			line.Summary.Settings["quic-fake-preflight"].From,
		)
	})
}

// The connection and dns rules log their own options.
func TestPolicy_ConnFor_LogsMatch(t *testing.T) {
	cfg := loadConfig(t, `
[[conn.rules]]
match.domains = ["example.com"]
ip-families = ["ipv4"]

[[dns.rules]]
match.domains = ["example.com"]
timeout = 300
`)
	p, err := NewPolicy(&cfg.RuntimeConfig, cfg.Rules, nil)
	require.NoError(t, err)

	var buf bytes.Buffer
	l := zerolog.New(&buf).Level(zerolog.TraceLevel)
	p.ConnFor(l, "example.com", nil)
	var line traceLine
	require.NoError(t, json.Unmarshal(buf.Bytes(), &line))
	assert.Equal(t, "conn", line.Summary.Kind)
	assert.Equal(t, []string{}, line.Summary.Target.Addrs)
	assert.Len(t, line.Summary.Settings, 3)
	assert.Equal(t, []any{"ipv4"}, line.Summary.Settings["ip-families"].Value)
	assert.Equal(t, "conn.rules[0]", line.Summary.Settings["ip-families"].From)
	assert.Equal(t, "10s", line.Summary.Settings["tcp-timeout"].Value)
	assert.Equal(t, "2m0s", line.Summary.Settings["udp-idle-timeout"].Value)
	assert.Equal(t, "base", line.Summary.Settings["tcp-timeout"].From)

	buf.Reset()
	p.DNSFor(l, "example.com")
	line = traceLine{}
	require.NoError(t, json.Unmarshal(buf.Bytes(), &line))
	assert.Equal(t, "dns", line.Summary.Kind)
	assert.Len(t, line.Summary.Settings, 4)
	assert.Equal(t, "300ms", line.Summary.Settings["timeout"].Value)
	assert.Equal(t, "dns.rules[0]", line.Summary.Settings["timeout"].From)
}

func BenchmarkPolicy_TLSFor(b *testing.B) {
	var src strings.Builder
	for i := range 63 {
		fmt.Fprintf(
			&src,
			"[[desync.rules]]\nname = \"domain-%d\"\nmatch.domains = [\"d%d.example\"]\ntls-fake-preflight = %d\n\n",
			i,
			i,
			i%8,
		)
	}
	for i := range 16 {
		fmt.Fprintf(
			&src,
			"[[desync.rules]]\nname = \"cidr-%d\"\nmatch.cidrs = [\"10.%d.0.0/16\"]\ntls-fake-stutter = %d\n\n",
			i,
			i,
			i%8,
		)
	}
	// 63 literal names and a wildcard make 64 domain rules. Three match: the
	// literal name, the wildcard that includes it, and a CIDR that holds the
	// address.
	src.WriteString(
		"[[desync.rules]]\nname = \"wildcard\"\nmatch.domains = [\"*.example\"]\ntls-split-disorder = true\n",
	)
	cfg := loadConfig(b, src.String())
	p, err := NewPolicy(&cfg.RuntimeConfig, cfg.Rules, nil)
	require.NoError(b, err)

	logger := zerolog.Nop()
	addrs := ips("10.3.1.1")
	require.Len(b, p.tls.set.Match("d5.example", addrs), 3)
	b.ReportAllocs()
	for b.Loop() {
		p.TLSFor(logger, "d5.example", "d5.example", addrs)
	}
}

// The trace lines of each kind, written in full, pin the keys and the form of
// every value.
func TestPolicyKind_logMatch(t *testing.T) {
	cfg := loadConfig(t, `
[desync]
tls-skip = true
fake-ttl-min = 2

[[desync.rules]]
name = "wide"
match.domains = ["*.example.com"]
tls-split = "mode=chunk:size=35"
tls-fake-preflight-data = [0x16, 0x03, 0x01]

[[desync.rules]]
match.domains = ["a.example.com"]
tls-syn-ack-timeout = 50
safe-sni = "safe.example"

[[conn.rules]]
match.domains = ["a.example.com"]
ip-families = ["ipv4"]

[[dns.rules]]
match.domains = ["a.example.com"]
addr = "1.1.1.1:53"
`)
	p, err := NewPolicy(&cfg.RuntimeConfig, cfg.Rules, nil)
	require.NoError(t, err)

	var buf bytes.Buffer
	l := zerolog.New(&buf).Level(zerolog.TraceLevel)
	p.TLSFor(l, "a.example.com", "a.example.com", nil)
	p.ConnFor(l, "a.example.com", nil)
	p.DNSFor(l, "a.example.com")

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	require.Len(t, lines, 3)
	assert.JSONEq(t, `{
	"level": "trace",
	"summary": {
		"kind": "tls",
		"target": {"name": "a.example.com", "sni": "a.example.com", "addrs": []},
		"rules": [
			{
				"rule": "desync.rules[0]", "name": "wide",
				"by": "sni", "pattern": "*.example.com"
			},
			{
				"rule": "desync.rules[1]", "name": "",
				"by": "sni", "pattern": "a.example.com"
			}
		],
		"settings": {
			"fake-ttl-default": {"value": 8, "from": "base"},
			"fake-ttl-max": {"value": 255, "from": "base"},
			"fake-ttl-min": {"value": 2, "from": "base"},
			"fake-ttl-offset": {"value": 0, "from": "base"},
			"safe-sni": {"value": "safe.example", "from": "desync.rules[1]"},
			"tls-fake-ack-offset": {"value": 0, "from": "base"},
			"tls-fake-bad-md5sig": {"value": false, "from": "base"},
			"tls-fake-preflight": {"value": 0, "from": "base"},
			"tls-fake-preflight-data": {"value": 3, "from": "desync.rules[0]"},
			"tls-fake-seq-offset": {"value": 0, "from": "base"},
			"tls-fake-stutter": {"value": 0, "from": "base"},
			"tls-skip": {"value": false, "from": "desync.rules[1]"},
			"tls-split": {"value": "mode=chunk:size=35", "from": "desync.rules[0]"},
			"tls-split-disorder": {"value": false, "from": "base"},
			"tls-syn-ack-timeout": {"value": "50ms", "from": "desync.rules[1]"}
		}
	},
	"message": "match"
}`, lines[0])
	assert.JSONEq(t, `{
	"level": "trace",
	"summary": {
		"kind": "conn",
		"target": {"name": "a.example.com", "sni": "", "addrs": []},
		"rules": [
			{
				"rule": "conn.rules[0]", "name": "",
				"by": "domain", "pattern": "a.example.com"
			}
		],
		"settings": {
			"ip-families": {"value": ["ipv4"], "from": "conn.rules[0]"},
			"tcp-timeout": {"value": "10s", "from": "base"},
			"udp-idle-timeout": {"value": "2m0s", "from": "base"}
		}
	},
	"message": "match"
}`, lines[1])
	assert.JSONEq(t, `{
	"level": "trace",
	"summary": {
		"kind": "dns",
		"target": {"name": "a.example.com", "sni": "", "addrs": []},
		"rules": [
			{
				"rule": "dns.rules[0]", "name": "",
				"by": "domain", "pattern": "a.example.com"
			}
		],
		"settings": {
			"addr": {"value": "1.1.1.1:53", "from": "dns.rules[0]"},
			"https-url": {"value": "https://dns.google/dns-query", "from": "base"},
			"mode": {"value": "udp", "from": "base"},
			"timeout": {"value": "5s", "from": "base"}
		}
	},
	"message": "match"
}`, lines[2])
}
