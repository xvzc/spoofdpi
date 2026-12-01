package proxy

import (
	"context"
	"net/netip"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/ipv6/nat64"
	"github.com/xvzc/spoofdpi/internal/rule"
)

// NameResolver looks a domain name up with the given DNS options.
// *dns.Client implements it. The addresses of a name are unmapped and
// have no zones, in a slice that the caller owns.
type NameResolver interface {
	Resolve(
		ctx context.Context,
		opts *config.DNSOptions,
		name string,
	) ([]netip.Addr, error)
}

// Destinations is what the proxy handlers need to resolve a destination
// that a client gave, to select its rule, and to choose the addresses to
// dial. Translator may be nil; the other fields are required.
type Destinations struct {
	// Rules selects the rule of a destination.
	Rules *rule.RuleSet
	// Resolver resolves the destinations that clients send as domain names.
	Resolver NameResolver
	// Translator is the NAT64 translator of an IPv6-only network, else
	// nil.
	Translator *nat64.Translator
	// Base is the config that applies when no rule matches.
	Base *config.RuntimeConfig
}

// Resolve resolves host with ResolveDestination.
func (d *Destinations) Resolve(
	ctx context.Context,
	logger zerolog.Logger,
	host string,
) (Resolution, error) {
	return ResolveDestination(
		ctx, logger, d.Rules, d.Resolver, d.Translator, d.Base, host,
	)
}

// Allowed returns the addresses of addrs that a connection under the
// selected rule matched may use, with AllowedAddrs.
func (d *Destinations) Allowed(
	matched *config.Rule,
	addrs []netip.Addr,
) ([]netip.Addr, error) {
	return AllowedAddrs(matched, addrs, d.Translator)
}
