package proxy

import (
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/ipv6/nat64"
	"github.com/xvzc/spoofdpi/internal/testutil"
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

// kindRule returns a rule of the patch P that matches domains and CIDRs and
// sets every option of the settings s, so that it applies s whole.
func kindRule[P any](name string, domains, cidrs []string, s any) config.Rule[P] {
	match := config.RuleMatch{Domains: domains}
	for _, c := range cidrs {
		match.CIDRs = append(match.CIDRs, netip.MustParsePrefix(c))
	}
	return config.Rule[P]{Name: name, Match: match, Patch: testutil.PatchOf[P](s)}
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
) config.Rule[config.ConnPatch] {
	return kindRule[config.ConnPatch]("conn", domains, cidrs, config.ConnOptions{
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
func connRules(rules ...config.Rule[config.ConnPatch]) config.RuleSets {
	return config.RuleSets{Conn: rules}
}
