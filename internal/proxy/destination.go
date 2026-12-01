package proxy

import (
	"context"
	"net/netip"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/ipv6/nat64"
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
// client gave as its destination, with HostResolver.Resolve, selecting its
// rule from rules, else base.
func ResolveDestination(
	ctx context.Context,
	logger zerolog.Logger,
	rules *rule.RuleSet,
	resolver NameResolver,
	translator *nat64.Translator,
	base *config.RuntimeConfig,
	host string,
) (Resolution, error) {
	hosts := &HostResolver{
		Selector:   &RuleSelector{Rules: rules, Base: base},
		Names:      resolver,
		Translator: translator,
	}
	resolved, err := hosts.Resolve(ctx, logger, host)
	if err != nil {
		return Resolution{}, err
	}
	return Resolution{
		Addrs:   resolved.Addrs,
		Matched: resolved.Rule,
		Config:  resolved.Config,
		IsName:  resolved.IsName,
	}, nil
}
