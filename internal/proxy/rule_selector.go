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
// prev is an earlier selection for the same destination, made from less
// information, or the zero RuleSelection; it is kept unless the new rule
// has a strictly higher priority.
//
// The selected rule, if any, is logged at trace level, unless it is the
// rule of prev, so that a rule is not logged twice for a destination.
func (s *RuleSelector) Select(
	logger zerolog.Logger,
	name string,
	addrs []netip.Addr,
	prev RuleSelection,
) RuleSelection {
	sel := s.pick(name, addrs)
	if prev.Config != nil && rule.HigherPriority(prev.Rule, sel.Rule) == prev.Rule {
		return prev
	}
	logMatch(logger, sel.Rule)
	return sel
}

// pick selects the rule for name and addrs, without logging.
func (s *RuleSelector) pick(name string, addrs []netip.Addr) RuleSelection {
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

	return RuleSelection{Rule: matched, Config: &matched.Config}
}

// logMatch logs the selected rule at trace level; nothing for a nil rule.
func logMatch(logger zerolog.Logger, r *config.Rule) {
	if r != nil && logger.GetLevel() == zerolog.TraceLevel {
		logger.Trace().RawJSON("summary", r.JSON()).Msg("match")
	}
}

// DNSOptions returns the DNS options to look name, a domain name, up
// with: those of the domain rule it matches, else Base's.
func (s *RuleSelector) DNSOptions(name string) *config.DNSOptions {
	if matched := s.Rules.MatchName(name); matched != nil {
		return &matched.Config.DNS
	}
	return &s.Base.DNS
}
