package proxy

import (
	"net/netip"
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

// kindRule returns a rule of settings s that matches domains and CIDRs.
func kindRule[S any](
	name string,
	priority uint16,
	domains []string,
	cidrs []string,
	s S,
) config.KindRule[S] {
	match := config.RuleMatch{Domains: domains}
	for _, c := range cidrs {
		match.CIDRs = append(match.CIDRs, netip.MustParsePrefix(c))
	}
	return config.KindRule[S]{Name: name, Priority: priority, Match: match, Settings: s}
}

// connRule returns a connection rule that tags its settings with timeout,
// as the tcp-timeout, so that a test tells which rule applies.
func connRule(
	timeout time.Duration,
	priority uint16,
	domains, cidrs []string,
	ipv4Only bool,
) config.KindRule[config.ConnSettings] {
	return kindRule("conn", priority, domains, cidrs, config.ConnSettings{
		Conn:     config.ConnOptions{TCPTimeout: timeout},
		IPv6:     !ipv4Only,
		IPv4Only: ipv4Only,
	})
}

// connRules returns the rule sets of rules, connection rules alone.
func connRules(rules ...config.KindRule[config.ConnSettings]) config.RuleSets {
	return config.RuleSets{Conn: rules}
}
