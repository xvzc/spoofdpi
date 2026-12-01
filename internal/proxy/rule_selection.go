package proxy

import (
	"net/netip"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/ipv6/nat64"
	"github.com/xvzc/spoofdpi/internal/rule"
)

// SelectRule selects the rule for a destination given by its name, its
// addresses, or both, without resolving anything. The name is matched
// against the domain rules and the addresses against the CIDR rules, and
// the highest-priority of the two matches and the candidates is selected.
//
// The candidates are rules the caller already matched. A caller that
// already matched the name passes that rule as a candidate with an empty
// name, so the name is not matched twice. Nil candidates are ignored.
//
// A tie goes to the address match, then to the candidates in the order
// given, then to the name match.
//
// A name that is an IP literal without a zone is not matched as a domain
// name; it is the address when no addresses are given.
//
// It returns the selected rule, or nil when no rule matches, and the config
// to apply: the rule's config, or base when no rule matches. With a domain
// name and no addresses, only the name is matched, so the config's DNS
// options are the ones to resolve the name with.
func SelectRule(
	rules *rule.RuleSet,
	base *config.RuntimeConfig,
	name string,
	addrs []netip.Addr,
	candidates ...*config.Rule,
) (*config.Rule, *config.RuntimeConfig) {
	if ip, err := netip.ParseAddr(name); err == nil && ip.Zone() == "" {
		if len(addrs) == 0 {
			addrs = []netip.Addr{ip.Unmap()}
		}
		name = ""
	}

	matched := rules.MatchAddrs(addrs)
	for _, candidate := range candidates {
		matched = rule.HigherPriority(matched, candidate)
	}
	matched = rule.HigherPriority(matched, rules.MatchName(name))
	if matched == nil {
		return nil, base
	}

	return matched, &matched.Config
}

// AllowedAddrs returns the addresses of addrs that a connection under the
// selected rule matched may use, with allowedAddrs.
func AllowedAddrs(
	matched *config.Rule,
	addrs []netip.Addr,
	translator *nat64.Translator,
) ([]netip.Addr, error) {
	return allowedAddrs(matched, addrs, translator)
}

// DialLiteral returns the address to dial for ip, a destination that a
// client gave as an IP literal, with literalDialAddr.
func DialLiteral(
	logger zerolog.Logger,
	translator *nat64.Translator,
	ip netip.Addr,
) netip.Addr {
	return literalDialAddr(logger, translator, ip)
}

// NAT64Answer returns the addresses to dial for addrs, the unmapped DNS
// answer of name, with answerDialAddrs.
func NAT64Answer(
	logger zerolog.Logger,
	matched *config.Rule,
	name string,
	addrs []netip.Addr,
	translator *nat64.Translator,
) ([]netip.Addr, error) {
	return answerDialAddrs(logger, matched, name, addrs, translator)
}
