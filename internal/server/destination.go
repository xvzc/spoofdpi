package server

import (
	"context"
	"errors"
	"net/netip"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/dns"
	"github.com/xvzc/spoofdpi/internal/ipv6/nat64"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/rule"
)

// Resolution is a destination host as ResolveDestination resolves it.
type Resolution struct {
	// Addrs are the addresses to dial, unmapped; only the address of an
	// IPv6 link-local literal host has a zone, the zone of the host.
	Addrs []netip.Addr
	// Matched is the selected rule, nil when none matches.
	Matched *config.Rule
	// Config is the config to apply: Matched's, or base when no rule
	// matches.
	Config *config.RuntimeConfig
	// IsName reports whether the host is a domain name, not an IP literal.
	IsName bool
}

// ResolveDestination resolves host, a domain name or an IP literal that a
// client gave as its destination, and selects its rule with SelectRule.
//
// An IP literal is not looked up; it is normalized with
// netutil.NormalizeAddr, so it keeps its zone only when it is link-local,
// and dialed at the address translator gives it (DialLiteral). A domain
// name is resolved by resolver with the DNS options of the domain rule it
// matches, else with base's; its answer is unmapped and stripped of
// zones, the rule is selected with the whole answer, which is then dialed
// as NAT64Answer gives it. The selected rule, if any, is logged at trace
// level before the NAT64 addresses are synthesized.
//
// An empty host is an error, and so is a failed lookup or a NAT64Answer
// error.
func ResolveDestination(
	ctx context.Context,
	logger zerolog.Logger,
	rules *rule.RuleSet,
	resolver dns.Resolver,
	translator *nat64.Translator,
	base *config.RuntimeConfig,
	host string,
) (Resolution, error) {
	var res Resolution
	var nameRule *config.Rule

	if ip, err := netip.ParseAddr(host); err == nil {
		res.Addrs = []netip.Addr{DialLiteral(logger, translator, netutil.NormalizeAddr(ip))}
	} else {
		if host == "" {
			return Resolution{}, errors.New("no host to look up")
		}

		// Matching the name alone gives the DNS options to resolve it with.
		var nameCfg *config.RuntimeConfig
		nameRule, nameCfg = SelectRule(rules, base, host, nil)
		resolved, err := resolver.Resolve(ctx, &nameCfg.DNS, host)
		if err != nil {
			return Resolution{}, err
		}
		// A new slice, as the resolver may return its cached answer.
		//
		// TODO: keep the zone of link-local answers (netutil.NormalizeAddr)
		// once the system resolver returns it; see the TODO in dns/system.go.
		res.Addrs = make([]netip.Addr, len(resolved))
		for i, a := range resolved {
			res.Addrs[i] = a.Unmap().WithZone("")
		}
		res.IsName = true
	}

	res.Matched, res.Config = SelectRule(rules, base, "", res.Addrs, nameRule)

	if res.Matched != nil && logger.GetLevel() == zerolog.TraceLevel {
		logger.Trace().RawJSON("summary", res.Matched.JSON()).Msg("match")
	}

	if res.IsName {
		dialed, err := NAT64Answer(logger, res.Matched, host, res.Addrs, translator)
		if err != nil {
			return Resolution{}, err
		}
		res.Addrs = dialed
	}

	return res, nil
}
