package server

import (
	"errors"
	"net"
	"net/netip"
	"slices"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/ipv6/nat64"
	"github.com/xvzc/spoofdpi/internal/netutil"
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
// A name that is an IP literal is not matched as a domain name; it is the
// address when no addresses are given.
//
// It returns the selected rule, or nil when no rule matches, and the config
// to apply: the rule's config, or base when no rule matches. With a domain
// name and no addresses, only the name is matched, so the config's DNS
// options are the ones to resolve the name with.
func SelectRule(
	rules *rule.RuleSet,
	base *config.RuntimeConfig,
	name string,
	addrs []net.IP,
	candidates ...*config.Rule,
) (*config.Rule, *config.RuntimeConfig) {
	if ip := net.ParseIP(name); ip != nil {
		if len(addrs) == 0 {
			addrs = []net.IP{ip}
		}
		name = ""
	}

	matched := rules.MatchAddrs(netutil.AddrsFromIPs(addrs))
	for _, candidate := range candidates {
		matched = rule.HigherPriority(matched, candidate)
	}
	matched = rule.HigherPriority(matched, rules.MatchName(name))
	if matched == nil {
		return nil, base
	}

	return matched, &matched.Config
}

// ErrIPv4Only is the error of a destination that has no IPv4 address, while
// the selected rule sets ipv6 = false.
var ErrIPv4Only = errors.New(
	"the rule sets ipv6 = false and the destination has no IPv4 address",
)

// AllowedAddrs returns the addresses of addrs that a connection under the
// selected rule matched (nil when none matches) may use: only the IPv4
// ones when the rule sets ipv6 = false itself, else all of them, in the
// same order. An IPv4-mapped IPv6 address counts as IPv4, and so does a
// NAT64 address of translator (nat64.Translator.CountsAsIPv4), which is
// nil on a network with IPv4. It returns ErrIPv4Only when the rule leaves
// no address.
func AllowedAddrs(
	matched *config.Rule,
	addrs []net.IP,
	translator *nat64.Translator,
) ([]net.IP, error) {
	if !matched.IPv4Only() {
		return addrs, nil
	}

	allowed := make([]net.IP, 0, len(addrs))
	for _, ip := range addrs {
		if a, ok := netip.AddrFromSlice(ip); ok && translator.CountsAsIPv4(a) {
			allowed = append(allowed, ip)
		}
	}
	if len(allowed) == 0 {
		return nil, ErrIPv4Only
	}
	return allowed, nil
}

// DialLiteral returns the address to dial for ip, a destination that a
// client gave as an IP literal: its NAT64 address when translator
// translates it (nat64.Translator.DialAddr), else ip. It logs the
// translation at debug level.
func DialLiteral(
	logger zerolog.Logger,
	translator *nat64.Translator,
	ip net.IP,
) net.IP {
	a, ok := netip.AddrFromSlice(ip)
	if !ok {
		return ip
	}
	dialed := net.IP(translator.DialAddr(a).AsSlice())
	if !dialed.Equal(ip) {
		logger.Debug().Stringer("dst", ip).Stringer("via", dialed).Msg("dial via nat64")
	}
	return dialed
}

// ErrNoNAT64Address is the error of a DNS answer that, on an IPv6-only
// network, has no IPv6 address and no IPv4 address that NAT64 reaches,
// such as one with private IPv4 addresses only.
var ErrNoNAT64Address = errors.New(
	"record not found: no IPv6 address, and no IPv4 address that NAT64 reaches",
)

// NAT64Answer returns the addresses to dial for addrs, the DNS answer of a
// name, under the selected rule matched (nil when none matches): on an
// IPv6-only network, the answer as translator synthesizes it, as DNS64
// would (nat64.Translator.SynthesizeAnswers), from the addresses that
// count as IPv4 alone when the rule sets ipv6 = false and the answer has
// any; else addrs itself. Rules are matched with the whole answer instead
// (rule.RuleSet.SetTranslator). It fails with ErrNoNAT64Address when
// nothing is left to dial. When it synthesizes NAT64 addresses for name,
// it logs the first one at debug level.
func NAT64Answer(
	logger zerolog.Logger,
	matched *config.Rule,
	name string,
	addrs []net.IP,
	translator *nat64.Translator,
) ([]net.IP, error) {
	if !translator.Active() {
		return addrs, nil
	}
	if matched.IPv4Only() {
		// AllowedAddrs refuses the answer later when it has no IPv4
		// address.
		if v4 := slices.DeleteFunc(slices.Clone(addrs), func(ip net.IP) bool {
			a, ok := netip.AddrFromSlice(ip)
			return !ok || !translator.CountsAsIPv4(a)
		}); len(v4) > 0 {
			addrs = v4
		}
	}
	answer := make([]netip.Addr, 0, len(addrs))
	for _, ip := range addrs {
		if a, ok := netip.AddrFromSlice(ip); ok {
			answer = append(answer, a.Unmap())
		}
	}
	dial := translator.SynthesizeAnswers(answer)
	if len(dial) == 0 {
		return nil, ErrNoNAT64Address
	}
	// An address that the answer does not hold is a synthesized one; a
	// DNS64 answer is dialed as it is.
	if i := slices.IndexFunc(dial, func(a netip.Addr) bool {
		return !slices.Contains(answer, a)
	}); i >= 0 {
		logger.Debug().Str("name", name).Stringer("via", dial[i]).Msg("dial via nat64")
	}
	return netutil.IPsFromAddrs(dial), nil
}
