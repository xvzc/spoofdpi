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
	requested := func(priority uint16) *config.Rule {
		return selectionRule("requested", priority, []string{"requested.test"}, nil)
	}
	// earlier is the selection made from the addresses and prevName, as a
	// first selection for the same destination.
	earlier := func(prevName string) func(*RuleSelector, []netip.Addr) RuleSelection {
		return func(s *RuleSelector, addrs []netip.Addr) RuleSelection {
			return s.Select(zerolog.Nop(), prevName, addrs, RuleSelection{})
		}
	}

	// given is an earlier selection of a rule the selector does not hold.
	given := func(ruleName string, priority uint16) func(*RuleSelector, []netip.Addr) RuleSelection {
		return func(*RuleSelector, []netip.Addr) RuleSelection {
			r := selectionRule(ruleName, priority, []string{"given.test"}, nil)
			return RuleSelection{Rule: r, Config: &r.Config}
		}
	}

	tcs := []struct {
		name  string
		rules []*config.Rule
		host  string
		addrs []netip.Addr
		// prev makes the earlier selection; nil for none.
		prev func(*RuleSelector, []netip.Addr) RuleSelection
		// debug sets the logger below trace level.
		debug    bool
		wantRule string // "" for no rule
		wantLog  bool   // whether the selected rule is logged
		wantPrev bool   // whether the selection is prev itself
	}{
		// No earlier selection.
		{
			name:     "domain rule matches the name",
			rules:    []*config.Rule{domain(10)},
			host:     name,
			wantRule: "domain",
			wantLog:  true,
		},
		{
			name:     "address rule matches the addresses",
			rules:    []*config.Rule{addr(10)},
			host:     name,
			addrs:    ips("192.0.2.1"),
			wantRule: "addr",
			wantLog:  true,
		},
		{
			name:     "higher-priority domain rule wins",
			rules:    []*config.Rule{domain(20), addr(10)},
			host:     name,
			addrs:    ips("192.0.2.1"),
			wantRule: "domain",
			wantLog:  true,
		},
		{
			name:     "higher-priority address rule wins",
			rules:    []*config.Rule{domain(10), addr(20)},
			host:     name,
			addrs:    ips("192.0.2.1"),
			wantRule: "addr",
			wantLog:  true,
		},
		{
			name:     "address rule wins a tie",
			rules:    []*config.Rule{domain(10), addr(10)},
			host:     name,
			addrs:    ips("192.0.2.1"),
			wantRule: "addr",
			wantLog:  true,
		},
		{
			name:     "any address matches",
			rules:    []*config.Rule{addr(10)},
			addrs:    ips("198.51.100.1", "192.0.2.1"),
			wantRule: "addr",
			wantLog:  true,
		},
		{
			name:     "addresses only",
			rules:    []*config.Rule{domain(20), addr(10)},
			addrs:    ips("192.0.2.1"),
			wantRule: "addr",
			wantLog:  true,
		},
		{
			name: "ip literal name without addresses is the address",
			rules: []*config.Rule{
				selectionRule("literal", 20, []string{"192.0.2.1"}, nil),
				addr(10),
			},
			host:     "192.0.2.1",
			wantRule: "addr",
			wantLog:  true,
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
			wantLog:  true,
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
		{
			name:     "match is not logged below trace level",
			rules:    []*config.Rule{domain(10)},
			host:     name,
			debug:    true,
			wantRule: "domain",
		},

		// An earlier selection made from the addresses.
		{
			name:     "same rule as before is not logged",
			rules:    []*config.Rule{addr(10)},
			host:     name,
			addrs:    ips("192.0.2.1"),
			prev:     earlier(""),
			wantRule: "addr",
		},
		{
			name:     "higher-priority rule replaces it and is logged",
			rules:    []*config.Rule{addr(10), domain(20)},
			host:     name,
			addrs:    ips("192.0.2.1"),
			prev:     earlier(""),
			wantRule: "domain",
			wantLog:  true,
		},
		{
			name:     "rule of an equal priority loses to prev",
			rules:    []*config.Rule{domain(10)},
			host:     name,
			addrs:    ips("192.0.2.1"),
			prev:     given("prev", 10),
			wantRule: "prev",
			wantPrev: true,
		},
		{
			name:     "lower-priority rule loses to prev",
			rules:    []*config.Rule{domain(5)},
			host:     name,
			addrs:    ips("192.0.2.1"),
			prev:     given("prev", 10),
			wantRule: "prev",
			wantPrev: true,
		},
		{
			name:     "rule is logged when there was none before",
			rules:    []*config.Rule{domain(5)},
			host:     name,
			addrs:    ips("192.0.2.1"),
			prev:     earlier(""),
			wantRule: "domain",
			wantLog:  true,
		},
		{
			name:     "prev is kept when nothing matches",
			rules:    []*config.Rule{domain(10)},
			host:     "other.test",
			addrs:    ips("198.51.100.1"),
			prev:     given("prev", 10),
			wantRule: "prev",
			wantPrev: true,
		},
		{
			name:  "base is kept when nothing matches",
			rules: []*config.Rule{requested(10)},
			host:  name,
			addrs: ips("192.0.2.1"),
			prev:  earlier(""),
		},

		// An earlier selection made from the addresses and a requested name.
		{
			name:     "requested name rule wins a tie",
			rules:    []*config.Rule{requested(10), domain(10)},
			host:     name,
			addrs:    ips("192.0.2.1"),
			prev:     earlier("requested.test"),
			wantRule: "requested",
		},
		{
			name:     "higher-priority rule replaces the requested name rule",
			rules:    []*config.Rule{requested(10), domain(20)},
			host:     name,
			addrs:    ips("192.0.2.1"),
			prev:     earlier("requested.test"),
			wantRule: "domain",
			wantLog:  true,
		},
		{
			name:     "lower-priority rule loses to the requested name rule",
			rules:    []*config.Rule{requested(20), domain(10)},
			host:     name,
			addrs:    ips("192.0.2.1"),
			prev:     earlier("requested.test"),
			wantRule: "requested",
		},

		// An earlier selection that the selector did not make.
		{
			name:  "higher-priority rule replaces a lower-priority prev",
			rules: []*config.Rule{selectionRule("domain", 20, []string{name}, nil)},
			host:  name,
			prev: func(*RuleSelector, []netip.Addr) RuleSelection {
				low := selectionRule("low", 5, []string{name}, nil)
				return RuleSelection{Rule: low, Config: &low.Config}
			},
			wantRule: "domain",
			wantLog:  true,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			selector := &RuleSelector{
				Rules: newRuleSet(t, tc.rules...),
				Base:  &config.RuntimeConfig{},
			}
			var prev RuleSelection
			if tc.prev != nil {
				prev = tc.prev(selector, tc.addrs)
			}

			var buf bytes.Buffer
			level := zerolog.TraceLevel
			if tc.debug {
				level = zerolog.DebugLevel
			}
			logger := zerolog.New(&buf).Level(level)
			got := selector.Select(logger, tc.host, tc.addrs, prev)

			if tc.wantRule == "" {
				assert.Nil(t, got.Rule)
				assert.Same(t, selector.Base, got.Config)
			} else if assert.NotNil(t, got.Rule) {
				assert.Equal(t, tc.wantRule, got.Rule.Name)
				assert.Same(t, &got.Rule.Config, got.Config)
			}
			if tc.wantPrev {
				assert.Same(t, prev.Rule, got.Rule)
				assert.Same(t, prev.Config, got.Config)
			}
			if tc.wantLog {
				assert.Equal(t,
					`{"level":"trace","summary":`+string(got.Rule.JSON())+
						`,"message":"match"}`+"\n",
					buf.String())
			} else {
				assert.Empty(t, buf.String())
			}
		})
	}
}

func TestRuleSelector_NilRuleSet(t *testing.T) {
	base := &config.RuntimeConfig{}
	selector := &RuleSelector{Base: base}

	got := selector.Select(
		zerolog.Nop(),
		"example.com",
		ips("192.0.2.1"),
		RuleSelection{},
	)

	assert.Nil(t, got.Rule)
	assert.Same(t, base, got.Config)
	assert.Same(t, &base.DNS, selector.DNSOptions("example.com"))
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

	dialed := nat64LiteralAddr(zerolog.Nop(), translator, netip.MustParseAddr("1.2.3.4"))
	got := selector.Select(zerolog.Nop(), "", []netip.Addr{dialed}, RuleSelection{})

	require.NotNil(t, got.Rule)
	assert.Equal(t, "v4", got.Rule.Name)
}
