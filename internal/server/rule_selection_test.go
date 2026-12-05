package server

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

func TestSelectRule(t *testing.T) {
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
			rs := newRuleSet(t, tc.rules...)
			base := &config.RuntimeConfig{}

			matched, cfg := SelectRule(rs, base, tc.host, tc.addrs)

			if tc.wantRule == "" {
				assert.Nil(t, matched)
				assert.Same(t, base, cfg)
			} else if assert.NotNil(t, matched) {
				assert.Equal(t, tc.wantRule, matched.Name)
				assert.Same(t, &matched.Config, cfg)
			}
		})
	}
}

func TestSelectRule_NilRuleSet(t *testing.T) {
	base := &config.RuntimeConfig{}

	matched, cfg := SelectRule(nil, base, "example.com", ips("192.0.2.1"))

	assert.Nil(t, matched)
	assert.Same(t, base, cfg)
}

func TestSelectRule_NameOnlyGivesLookupConfig(t *testing.T) {
	rs := newRuleSet(t,
		selectionRule("domain", 10, []string{"example.com"}, nil),
		selectionRule("addr", 20, nil, []string{"0.0.0.0/0"}),
	)

	tcs := []struct {
		name    string
		host    string
		wantDNS string // HTTPSURL tag of the config's DNS options
	}{
		{"domain match gives the domain rule's config", "example.com", "domain"},
		{"no domain match gives base", "other.test", "base"},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			base := &config.RuntimeConfig{}
			base.DNS.HTTPSURL = "base"

			_, cfg := SelectRule(rs, base, tc.host, nil)

			assert.Equal(t, tc.wantDNS, cfg.DNS.HTTPSURL)
			if tc.wantDNS == "base" {
				assert.Same(t, base, cfg)
			}
		})
	}
}

func TestSelectRule_Candidates(t *testing.T) {
	const name = "example.com"
	hostAddrs := ips("192.0.2.1")

	t.Run("candidate beats a lower-priority address match", func(t *testing.T) {
		cand := selectionRule("cand", 20, []string{name}, nil)
		addr := selectionRule("addr", 10, nil, []string{"192.0.2.0/24"})
		rs := newRuleSet(t, cand, addr)

		matched, cfg := SelectRule(
			rs,
			&config.RuntimeConfig{},
			"",
			hostAddrs,
			cand,
		)

		assert.Same(t, cand, matched)
		assert.Same(t, &cand.Config, cfg)
	})

	t.Run("address match wins a tie with a candidate", func(t *testing.T) {
		cand := selectionRule("cand", 10, []string{name}, nil)
		addr := selectionRule("addr", 10, nil, []string{"192.0.2.0/24"})
		rs := newRuleSet(t, cand, addr)

		matched, _ := SelectRule(
			rs,
			&config.RuntimeConfig{},
			"",
			hostAddrs,
			cand,
		)

		require.NotNil(t, matched)
		assert.Equal(t, addr.Name, matched.Name)
	})

	t.Run("candidate wins a tie with the name match", func(t *testing.T) {
		cand := selectionRule("cand", 10, nil, nil)
		dom := selectionRule("domain", 10, []string{name}, nil)
		rs := newRuleSet(t, dom)

		matched, _ := SelectRule(
			rs,
			&config.RuntimeConfig{},
			name,
			nil,
			cand,
		)

		assert.Same(t, cand, matched)
	})

	t.Run("nil candidate is ignored", func(t *testing.T) {
		base := &config.RuntimeConfig{}
		addr := selectionRule("addr", 10, nil, []string{"192.0.2.0/24"})
		rs := newRuleSet(t, addr)

		matched, _ := SelectRule(rs, base, "", hostAddrs, nil)
		require.NotNil(t, matched)
		assert.Equal(t, addr.Name, matched.Name)

		matched, cfg := SelectRule(rs, base, "", ips("198.51.100.1"), nil)
		assert.Nil(t, matched)
		assert.Same(t, base, cfg)
	})

	t.Run("candidate with an empty name equals the two-call result", func(t *testing.T) {
		for _, domPriority := range []uint16{5, 10, 20} {
			dom := selectionRule("domain", domPriority, []string{name}, nil)
			addr := selectionRule("addr", 10, nil, []string{"192.0.2.0/24"})
			rs := newRuleSet(t, dom, addr)
			base := &config.RuntimeConfig{}

			domRule, _ := SelectRule(rs, base, name, nil)
			want, wantCfg := SelectRule(rs, base, name, hostAddrs)
			got, gotCfg := SelectRule(rs, base, "", hostAddrs, domRule)

			// The rule set returns copies, so compare by content.
			assert.Equal(t, want.Name, got.Name)
			assert.Equal(t, wantCfg.DNS.HTTPSURL, gotCfg.DNS.HTTPSURL)
		}
	})
}

func TestAllowedAddrs(t *testing.T) {
	ruleWith := func(ipv6 *bool) *config.Rule {
		r := &config.Rule{IPv6: ipv6}
		if ipv6 != nil {
			r.Config.IPv6 = *ipv6
		}
		return r
	}
	off, on := false, true

	tcs := []struct {
		name    string
		matched *config.Rule
		addrs   []netip.Addr
		want    []netip.Addr
		wantErr error
	}{
		{
			"no rule",
			nil,
			ips("2001:db8::1", "192.0.2.1"),
			ips("2001:db8::1", "192.0.2.1"),
			nil,
		},
		{"inherited off", ruleWith(nil), ips("2001:db8::1"), ips("2001:db8::1"), nil},
		{"rule on", ruleWith(&on), ips("2001:db8::1"), ips("2001:db8::1"), nil},
		{
			"rule off drops IPv6",
			ruleWith(&off),
			ips("2001:db8::1", "192.0.2.1", "2001:db8::2", "192.0.2.2"),
			ips("192.0.2.1", "192.0.2.2"),
			nil,
		},
		{
			"rule off keeps an IPv4-mapped address",
			ruleWith(&off),
			ips("::ffff:192.0.2.1"),
			ips("::ffff:192.0.2.1"),
			nil,
		},
		{"rule off without IPv4", ruleWith(&off), ips("2001:db8::1"), nil, ErrIPv4Only},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			got, err := AllowedAddrs(tc.matched, tc.addrs, nil)
			assert.ErrorIs(t, err, tc.wantErr)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestAllowedAddrs_NAT64(t *testing.T) {
	off := false
	ipv4Only := &config.Rule{IPv6: &off}
	translator := wellKnownTranslator(t)

	got, err := AllowedAddrs(
		ipv4Only,
		ips("2001:db8::1", "64:ff9b::102:304", "192.0.2.1"),
		translator,
	)
	require.NoError(t, err)
	assert.Equal(t, ips("64:ff9b::102:304", "192.0.2.1"), got,
		"a NAT64 address counts as IPv4")

	_, err = AllowedAddrs(ipv4Only, ips("64:ff9b::102:304"), nil)
	assert.ErrorIs(t, err, ErrIPv4Only, "without a translator it is IPv6")
}

// An IPv4 CIDR rule selects a destination given as an IPv4 literal that is
// dialed through NAT64.
func TestSelectRule_NAT64Literal(t *testing.T) {
	translator := wellKnownTranslator(t)
	rs := newRuleSet(t, selectionRule("v4", 10, nil, []string{"1.2.3.0/24"}))
	rs.SetTranslator(translator)
	base := &config.RuntimeConfig{}

	dialed := DialLiteral(zerolog.Nop(), translator, netip.MustParseAddr("1.2.3.4"))
	matched, _ := SelectRule(rs, base, "", []netip.Addr{dialed})

	require.NotNil(t, matched)
	assert.Equal(t, "v4", matched.Name)
}

func TestDialLiteral(t *testing.T) {
	translator := wellKnownTranslator(t)
	tcs := []struct {
		name    string
		in      string
		want    string
		wantLog bool
	}{
		{"global IPv4", "1.2.3.4", "64:ff9b::102:304", true},
		{"private IPv4 kept", "10.0.0.1", "10.0.0.1", false},
		{"loopback kept", "127.0.0.1", "127.0.0.1", false},
		{"IPv6 kept", "2001:db8::1", "2001:db8::1", false},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			logger := zerolog.New(&buf).Level(zerolog.DebugLevel)

			got := DialLiteral(logger, translator, netip.MustParseAddr(tc.in))

			assert.Equal(t, tc.want, got.String())
			if tc.wantLog {
				assert.Contains(t, buf.String(),
					`"dst":"`+tc.in+`","via":"`+tc.want+`","message":"dial via nat64"`)
			} else {
				assert.Empty(t, buf.String())
			}
		})
	}

	t.Run("nil translator", func(t *testing.T) {
		ip := netip.MustParseAddr("1.2.3.4")
		assert.Equal(t, ip, DialLiteral(zerolog.Nop(), nil, ip))
	})
}

func TestNAT64Answer(t *testing.T) {
	off := false
	ipv4Only := &config.Rule{IPv6: &off}
	translator := wellKnownTranslator(t)
	tcs := []struct {
		name    string
		matched *config.Rule
		in      []netip.Addr
		want    []netip.Addr
		wantErr error
		// wantVia is the address the debug line names, "" for no line.
		wantVia string
	}{
		{
			name: "A and AAAA: AAAA dialed",
			in:   ips("2001:db8::5", "1.2.3.5"),
			want: ips("2001:db8::5"),
		},
		{
			name:    "A only: synthesized",
			in:      ips("1.2.3.5", "1.2.3.6"),
			want:    ips("64:ff9b::102:305", "64:ff9b::102:306"),
			wantVia: "64:ff9b::102:305",
		},
		{
			name: "DNS64 answer: NAT64 address dialed",
			in:   ips("64:ff9b::102:305", "1.2.3.5"),
			want: ips("64:ff9b::102:305"),
		},
		{
			name:    "ipv6 = false, A and AAAA: NAT64 form of the A record",
			matched: ipv4Only,
			in:      ips("2001:db8::5", "1.2.3.5"),
			want:    ips("64:ff9b::102:305"),
			wantVia: "64:ff9b::102:305",
		},
		{
			name:    "ipv6 = false, AAAA only: left to AllowedAddrs",
			matched: ipv4Only,
			in:      ips("2001:db8::5"),
			want:    ips("2001:db8::5"),
		},
		{
			name:    "private A only: not found",
			in:      ips("10.0.0.1"),
			wantErr: ErrNoNAT64Address,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			logger := zerolog.New(&buf).Level(zerolog.DebugLevel)

			got, err := NAT64Answer(logger, tc.matched, "example.com", tc.in, translator)

			assert.ErrorIs(t, err, tc.wantErr)
			assert.Equal(t, tc.want, got)
			if tc.wantVia == "" {
				assert.Empty(t, buf.String())
				return
			}
			assert.Equal(t,
				`{"level":"debug","name":"example.com","via":"`+tc.wantVia+
					`","message":"dial via nat64"}`+"\n",
				buf.String())
		})
	}

	t.Run("nil translator: unchanged", func(t *testing.T) {
		var buf bytes.Buffer
		logger := zerolog.New(&buf).Level(zerolog.DebugLevel)
		in := ips("2001:db8::5", "1.2.3.5", "10.0.0.1")

		got, err := NAT64Answer(logger, ipv4Only, "example.com", in, nil)

		require.NoError(t, err)
		assert.Equal(t, in, got)
		assert.Empty(t, buf.String())
	})
}
