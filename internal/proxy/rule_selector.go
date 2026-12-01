package proxy

import (
	"net/netip"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/rule"
)

// RuleSelector selects the rule of a destination from Rules, and the
// config to apply to it. Rules may be nil, so no rule matches; Base is
// required.
type RuleSelector struct {
	// Rules are the rules to select from.
	Rules *rule.RuleSet
	// Base is the config that applies when no rule matches.
	Base *config.RuntimeConfig
}

// RuleSelection is the rule that RuleSelector selects for a destination.
type RuleSelection struct {
	// Rule is the selected rule, nil when none matches.
	Rule *config.Rule
	// Config is the config to apply: Rule's, or the selector's Base when
	// no rule matches.
	Config *config.RuntimeConfig
}

// Select selects the rule for a destination given by its name, its
// addresses, or both, without resolving anything. The name is matched
// against the domain rules and the addresses against the CIDR rules, and
// the higher-priority match is selected; a tie goes to the address match.
//
// A name that is an IP literal without a zone is not matched as a domain
// name; it is the address when no addresses are given.
//
// The selected rule, if any, is logged at trace level.
func (s *RuleSelector) Select(
	logger zerolog.Logger,
	name string,
	addrs []netip.Addr,
) RuleSelection {
	if ip, err := netip.ParseAddr(name); err == nil && ip.Zone() == "" {
		if len(addrs) == 0 {
			addrs = []netip.Addr{ip.Unmap()}
		}
		name = ""
	}

	matched := rule.HigherPriority(s.Rules.MatchAddrs(addrs), s.Rules.MatchName(name))
	if matched == nil {
		return RuleSelection{Config: s.Base}
	}

	if logger.GetLevel() == zerolog.TraceLevel {
		logger.Trace().RawJSON("summary", matched.JSON()).Msg("match")
	}

	return RuleSelection{Rule: matched, Config: &matched.Config}
}

// DNSOptions returns the DNS options to look name, a domain name, up
// with: those of the domain rule it matches, else Base's.
func (s *RuleSelector) DNSOptions(name string) *config.DNSOptions {
	if matched := s.Rules.MatchName(name); matched != nil {
		return &matched.Config.DNS
	}
	return &s.Base.DNS
}
