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

func TestRuleSelector_Reselect(t *testing.T) {
	const name = "example.com"
	addrs := ips("192.0.2.1")

	addrRule := func() *config.Rule {
		return selectionRule("addr", 10, nil, []string{"192.0.2.0/24"})
	}
	domainRule := func(priority uint16) *config.Rule {
		return selectionRule("domain", priority, []string{name}, nil)
	}

	tcs := []struct {
		name  string
		rules []*config.Rule
		// wantRule is the rule Reselect selects; wantLog whether it logs it.
		wantRule string // "" for no rule
		wantLog  bool
	}{
		{"same rule as before is not logged", []*config.Rule{addrRule()}, "addr", false},
		{
			"another rule is logged",
			[]*config.Rule{addrRule(), domainRule(20)},
			"domain", true,
		},
		{
			"lower-priority name rule keeps the same rule",
			[]*config.Rule{addrRule(), domainRule(5)},
			"addr", false,
		},
		{
			"no rule is not logged",
			[]*config.Rule{selectionRule("other", 5, []string{"other.test"}, nil)},
			"",
			false,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			selector := &RuleSelector{
				Rules: newRuleSet(t, tc.rules...),
				Base:  &config.RuntimeConfig{},
			}
			prev := selector.Select(zerolog.Nop(), "", addrs)

			var buf bytes.Buffer
			logger := zerolog.New(&buf).Level(zerolog.TraceLevel)
			got := selector.Reselect(logger, name, addrs, prev)

			if tc.wantRule == "" {
				assert.Nil(t, got.Rule)
				assert.Same(t, selector.Base, got.Config)
			} else if assert.NotNil(t, got.Rule) {
				assert.Equal(t, tc.wantRule, got.Rule.Name)
				assert.Same(t, &got.Rule.Config, got.Config)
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

	t.Run("a rule is logged when there was none before", func(t *testing.T) {
		selector := &RuleSelector{
			Rules: newRuleSet(t, domainRule(5)),
			Base:  &config.RuntimeConfig{},
		}
		prev := selector.Select(zerolog.Nop(), "", addrs)
		require.Nil(t, prev.Rule)

		var buf bytes.Buffer
		logger := zerolog.New(&buf).Level(zerolog.TraceLevel)
		got := selector.Reselect(logger, name, addrs, prev)

		require.NotNil(t, got.Rule)
		assert.Contains(t, buf.String(), `"message":"match"`)
	})

	t.Run("a higher-priority rule replaces a lower-priority prev", func(t *testing.T) {
		low := selectionRule("domain", 5, []string{name}, nil)
		high := selectionRule("domain", 20, []string{name}, nil)
		prev := RuleSelection{Rule: low, Config: &low.Config}
		selector := &RuleSelector{
			Rules: newRuleSet(t, high),
			Base:  &config.RuntimeConfig{},
		}

		var buf bytes.Buffer
		logger := zerolog.New(&buf).Level(zerolog.TraceLevel)
		selector.Reselect(logger, name, nil, prev)

		assert.Contains(t, buf.String(), `"message":"match"`)
	})
}

// prev may be a selection made from the address and a name; the rule of the
// SNI replaces it only with a strictly higher priority.
func TestRuleSelector_ReselectPrev(t *testing.T) {
	const sni = "example.com"
	addrs := ips("192.0.2.1")

	sniRule := func(priority uint16) *config.Rule {
		return selectionRule("sni", priority, []string{sni}, nil)
	}
	nameRule := func(priority uint16) *config.Rule {
		return selectionRule("name", priority, []string{"requested.test"}, nil)
	}
	addrRule := func(priority uint16) *config.Rule {
		return selectionRule("addr", priority, nil, []string{"192.0.2.0/24"})
	}

	tcs := []struct {
		name     string
		rules    []*config.Rule
		prevName string // name of Select for prev
		wantRule string // "" for no rule
	}{
		{
			"name rule wins a tie with the sni rule",
			[]*config.Rule{nameRule(10), sniRule(10)},
			"requested.test", "name",
		},
		{
			"higher-priority sni rule wins",
			[]*config.Rule{nameRule(10), sniRule(20)},
			"requested.test", "sni",
		},
		{
			"lower-priority sni rule loses",
			[]*config.Rule{nameRule(20), sniRule(10)},
			"requested.test", "name",
		},
		{
			"address rule wins a tie with the sni rule",
			[]*config.Rule{addrRule(10), sniRule(10)},
			"", "addr",
		},
		{
			"higher-priority sni rule wins over the address rule",
			[]*config.Rule{addrRule(10), sniRule(20)},
			"", "sni",
		},
		{
			"sni rule wins when prev has no rule",
			[]*config.Rule{sniRule(5)},
			"", "sni",
		},
		{
			"prev stays when the sni matches nothing",
			[]*config.Rule{addrRule(10)},
			"", "addr",
		},
		{
			"base stays when nothing matches",
			[]*config.Rule{nameRule(10)},
			"", "",
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			selector := &RuleSelector{
				Rules: newRuleSet(t, tc.rules...),
				Base:  &config.RuntimeConfig{},
			}
			prev := selector.Select(zerolog.Nop(), tc.prevName, addrs)

			got := selector.Reselect(zerolog.Nop(), sni, addrs, prev)

			if tc.wantRule == "" {
				assert.Nil(t, got.Rule)
				assert.Same(t, selector.Base, got.Config)
				return
			}
			require.NotNil(t, got.Rule)
			assert.Equal(t, tc.wantRule, got.Rule.Name)
			assert.Same(t, &got.Rule.Config, got.Config)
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

	dialed := nat64LiteralAddr(zerolog.Nop(), translator, netip.MustParseAddr("1.2.3.4"))
	got := selector.Select(zerolog.Nop(), "", []netip.Addr{dialed})

	require.NotNil(t, got.Rule)
	assert.Equal(t, "v4", got.Rule.Name)
}
