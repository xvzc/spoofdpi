package proxy

import (
	"bytes"
	"net/netip"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/ipv6/nat64"
	"github.com/xvzc/spoofdpi/internal/rule"
)

// wellKnownTranslator returns a Translator for 64:ff9b::/96.
func wellKnownTranslator(t *testing.T) *nat64.Translator {
	t.Helper()
	p, err := nat64.ParsePrefix("64:ff9b::/96")
	require.NoError(t, err)
	return nat64.NewTranslator([]nat64.Prefix{p})
}

// selectionRule returns a rule whose DNS options are tagged with its name.
func selectionRule(
	name string,
	priority uint16,
	domains, cidrs []string,
) *config.Rule {
	r := &config.Rule{
		Name:     name,
		Priority: priority,
		Match:    &config.MatchAttrs{Domains: domains, CIDRs: cidrs},
	}
	r.Config.DNS.HTTPSURL = name
	return r
}

func ips(ss ...string) []netip.Addr {
	out := make([]netip.Addr, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParseAddr(s)
	}
	return out
}

func newRuleSet(t *testing.T, rules ...*config.Rule) *rule.RuleSet {
	t.Helper()
	rs := rule.NewRuleSet()
	for _, r := range rules {
		require.NoError(t, rs.Add(r))
	}
	return rs
}

func TestRuleSelector_Select(t *testing.T) {
	const name = "example.com"

	domain := func(priority uint16) *config.Rule {
		return selectionRule("domain", priority, []string{name}, nil)
	}
	addr := func(priority uint16) *config.Rule {
		return selectionRule("addr", priority, nil, []string{"192.0.2.0/24"})
	}

	tcs := []struct {
		name     string
		rules    []*config.Rule
		host     string
		addrs    []netip.Addr
		wantRule string // "" for no rule
	}{
		{
			name:     "domain rule matches the name",
			rules:    []*config.Rule{domain(10)},
			host:     name,
			wantRule: "domain",
		},
		{
			name:     "address rule matches the addresses",
			rules:    []*config.Rule{addr(10)},
			host:     name,
			addrs:    ips("192.0.2.1"),
			wantRule: "addr",
		},
		{
			name:     "higher-priority domain rule wins",
			rules:    []*config.Rule{domain(20), addr(10)},
			host:     name,
			addrs:    ips("192.0.2.1"),
			wantRule: "domain",
		},
		{
			name:     "higher-priority address rule wins",
			rules:    []*config.Rule{domain(10), addr(20)},
			host:     name,
			addrs:    ips("192.0.2.1"),
			wantRule: "addr",
		},
		{
			name:     "address rule wins a tie",
			rules:    []*config.Rule{domain(10), addr(10)},
			host:     name,
			addrs:    ips("192.0.2.1"),
			wantRule: "addr",
		},
		{
			name:     "any address matches",
			rules:    []*config.Rule{addr(10)},
			addrs:    ips("198.51.100.1", "192.0.2.1"),
			wantRule: "addr",
		},
		{
			name:     "addresses only",
			rules:    []*config.Rule{domain(20), addr(10)},
			addrs:    ips("192.0.2.1"),
			wantRule: "addr",
		},
		{
			name: "ip literal name without addresses is the address",
			rules: []*config.Rule{
				selectionRule("literal", 20, []string{"192.0.2.1"}, nil),
				addr(10),
			},
			host:     "192.0.2.1",
			wantRule: "addr",
		},
		{
			name: "ip literal name with addresses is ignored",
			rules: []*config.Rule{
				selectionRule("literal", 20, []string{"192.0.2.1"}, nil),
				addr(10),
			},
			host:  "192.0.2.1",
			addrs: ips("198.51.100.1"),
		},
		{
			name: "zoned ip literal name is matched as a name",
			rules: []*config.Rule{
				selectionRule("zoned", 10, []string{"fe80::1%en0"}, nil),
			},
			host:     "fe80::1%en0",
			wantRule: "zoned",
		},
		{
			name:  "no rule matches",
			rules: []*config.Rule{domain(10), addr(10)},
			host:  "other.test",
			addrs: ips("198.51.100.1"),
		},
		{
			name: "no name or address",
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			selector := &RuleSelector{
				Rules: newRuleSet(t, tc.rules...),
				Base:  &config.RuntimeConfig{},
			}

			got := selector.Select(zerolog.Nop(), tc.host, tc.addrs)

			if tc.wantRule == "" {
				assert.Nil(t, got.Rule)
				assert.Same(t, selector.Base, got.Config)
			} else if assert.NotNil(t, got.Rule) {
				assert.Equal(t, tc.wantRule, got.Rule.Name)
				assert.Same(t, &got.Rule.Config, got.Config)
			}
		})
	}
}

func TestRuleSelector_NilRuleSet(t *testing.T) {
	base := &config.RuntimeConfig{}
	selector := &RuleSelector{Base: base}

	got := selector.Select(zerolog.Nop(), "example.com", ips("192.0.2.1"))

	assert.Nil(t, got.Rule)
	assert.Same(t, base, got.Config)
	assert.Same(t, &base.DNS, selector.DNSOptions("example.com"))
}

// Selecting with the name and the addresses gives the rule that matching
// the name first and passing its rule as a candidate gives.
func TestRuleSelector_SelectEqualsNameCandidate(t *testing.T) {
	const name = "example.com"
	hostAddrs := ips("192.0.2.1")

	for _, domPriority := range []uint16{5, 10, 20} {
		for _, addrPriority := range []uint16{5, 10, 20} {
			dom := selectionRule("domain", domPriority, []string{name}, nil)
			addr := selectionRule("addr", addrPriority, nil, []string{"192.0.2.0/24"})
			rs := newRuleSet(t, dom, addr)
			base := &config.RuntimeConfig{}
			selector := &RuleSelector{Rules: rs, Base: base}

			nameRule, _ := SelectRule(rs, base, name, nil)
			want, wantCfg := SelectRule(rs, base, "", hostAddrs, nameRule)
			got := selector.Select(zerolog.Nop(), name, hostAddrs)

			// The rule set returns copies, so compare by content.
			require.NotNil(t, got.Rule)
			assert.Equal(t, want.Name, got.Rule.Name,
				"domain %d, addr %d", domPriority, addrPriority)
			assert.Equal(t, wantCfg.DNS.HTTPSURL, got.Config.DNS.HTTPSURL)
		}
	}
}

func TestRuleSelector_SelectLog(t *testing.T) {
	r := selectionRule("domain", 10, []string{"example.com"}, nil)
	selector := &RuleSelector{Rules: newRuleSet(t, r), Base: &config.RuntimeConfig{}}

	tcs := []struct {
		name    string
		level   zerolog.Level
		host    string
		wantLog bool
	}{
		{"match at trace level", zerolog.TraceLevel, "example.com", true},
		{"match below trace level", zerolog.DebugLevel, "example.com", false},
		{"no match at trace level", zerolog.TraceLevel, "other.test", false},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			logger := zerolog.New(&buf).Level(tc.level)

			got := selector.Select(logger, tc.host, nil)

			if !tc.wantLog {
				assert.Empty(t, buf.String())
				return
			}
			require.NotNil(t, got.Rule)
			assert.Equal(t,
				`{"level":"trace","summary":`+string(got.Rule.JSON())+
					`,"message":"match"}`+"\n",
				buf.String())
		})
	}
}

func TestRuleSelector_DNSOptions(t *testing.T) {
	rs := newRuleSet(t,
		selectionRule("domain", 10, []string{"example.com"}, nil),
		selectionRule("addr", 20, nil, []string{"0.0.0.0/0"}),
	)

	tcs := []struct {
		name    string
		host    string
		wantDNS string // HTTPSURL tag of the DNS options
	}{
		{"domain match gives the domain rule's options", "example.com", "domain"},
		{"no domain match gives base's", "other.test", "base"},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			base := &config.RuntimeConfig{}
			base.DNS.HTTPSURL = "base"
			selector := &RuleSelector{Rules: rs, Base: base}

			got := selector.DNSOptions(tc.host)

			assert.Equal(t, tc.wantDNS, got.HTTPSURL)
			if tc.wantDNS == "base" {
				assert.Same(t, &base.DNS, got)
			}
		})
	}
}

// An IPv4 CIDR rule selects a destination given as an IPv4 literal that is
// dialed through NAT64.
func TestRuleSelector_NAT64Literal(t *testing.T) {
	translator := wellKnownTranslator(t)
	rs := newRuleSet(t, selectionRule("v4", 10, nil, []string{"1.2.3.0/24"}))
	rs.SetTranslator(translator)
	selector := &RuleSelector{Rules: rs, Base: &config.RuntimeConfig{}}

	dialed := literalDialAddr(zerolog.Nop(), translator, netip.MustParseAddr("1.2.3.4"))
	got := selector.Select(zerolog.Nop(), "", []netip.Addr{dialed})

	require.NotNil(t, got.Rule)
	assert.Equal(t, "v4", got.Rule.Name)
}
