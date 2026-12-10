package proxy

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/ipv6/nat64"
)

// wellKnownTranslator returns a Translator for 64:ff9b::/96.
func wellKnownTranslator(t *testing.T) *nat64.Translator {
	t.Helper()
	p, err := nat64.ParsePrefix("64:ff9b::/96")
	require.NoError(t, err)
	return nat64.NewTranslator([]nat64.Prefix{p})
}

func ips(ss ...string) []netip.Addr {
	out := make([]netip.Addr, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParseAddr(s)
	}
	return out
}

// kindRule returns a rule of settings s that matches domains and CIDRs and
// sets every option of its kind, so that it applies s whole.
func kindRule[S any](
	name string,
	domains []string,
	cidrs []string,
	s S,
) config.Rule[S] {
	match := config.RuleMatch{Domains: domains}
	for _, c := range cidrs {
		match.CIDRs = append(match.CIDRs, netip.MustParsePrefix(c))
	}
	return config.Rule[S]{Name: name, Match: match, Settings: s, Keys: allRuleKeys[S]()}
}

// allRuleKeys returns the key of every option of the rules of settings S.
func allRuleKeys[S any]() map[string]bool {
	var keys []string
	switch any(*new(S)).(type) {
	case config.DNSOptions:
		keys = optionKeys(config.DNSRuleOptions.Options)
	case config.ConnOptions:
		keys = optionKeys(config.ConnRuleOptions.Options)
	case config.DesyncOptions:
		keys = slices.Concat(
			optionKeys(config.TLSRuleOptions.Options),
			optionKeys(config.QUICRuleOptions.Options),
			optionKeys(config.UDPRuleOptions.Options),
		)
	}
	set := map[string]bool{}
	for _, key := range keys {
		set[key] = true
	}
	return set
}

func optionKeys[S any](options []config.RuleOption[S]) []string {
	keys := make([]string, len(options))
	for i, opt := range options {
		keys[i] = opt.Key
	}
	return keys
}

// bothFamilies is the ip-families of both IPv4 and IPv6, the default.
const bothFamilies = config.IPFamilyIPv4 | config.IPFamilyIPv6

// connRule returns a connection rule of the ip-families families that tags its
// settings with timeout, as the tcp-timeout, so that a test tells which rule
// applies.
func connRule(
	timeout time.Duration,
	domains, cidrs []string,
	families config.IPFamily,
) config.Rule[config.ConnOptions] {
	return kindRule("conn", domains, cidrs, config.ConnOptions{
		TCPTimeout: timeout,
		IPFamilies: families,
	})
}

// baseWithBothFamilies returns a base config whose connections use both IP
// families, as by default, and is otherwise zero.
func baseWithBothFamilies() *config.RuntimeConfig {
	return &config.RuntimeConfig{Conn: config.ConnOptions{IPFamilies: bothFamilies}}
}

// connRules returns the rule sets of rules, connection rules alone.
func connRules(rules ...config.Rule[config.ConnOptions]) config.RuleSets {
	return config.RuleSets{Conn: rules}
}
