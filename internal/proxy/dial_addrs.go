package proxy

import (
	"errors"
	"net/netip"
	"slices"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/ipv6/nat64"
)

// ErrIPv4Only is the error of a destination that has no IPv4 address, while
// the selected rule sets ipv6 = false.
var ErrIPv4Only = errors.New(
	"the rule sets ipv6 = false and the destination has no IPv4 address",
)

// allowedAddrs returns the addresses of addrs that a connection under the
// selected rule matched (nil when none matches) may use: only the IPv4
// ones when the rule sets ipv6 = false itself, else all of them, in the
// same order. An IPv4-mapped IPv6 address counts as IPv4, and so does a
// NAT64 address of translator (nat64.Translator.CountsAsIPv4), which is
// nil on a network with IPv4. It returns ErrIPv4Only when the rule leaves
// no address.
func allowedAddrs(
	matched *config.Rule,
	addrs []netip.Addr,
	translator *nat64.Translator,
) ([]netip.Addr, error) {
	if !matched.IPv4Only() {
		return addrs, nil
	}

	allowed := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		if translator.CountsAsIPv4(a) {
			allowed = append(allowed, a)
		}
	}
	if len(allowed) == 0 {
		return nil, ErrIPv4Only
	}
	return allowed, nil
}

// literalDialAddr returns the address to dial for ip, a destination that a
// client gave as an IP literal: its NAT64 address when translator
// translates it (nat64.Translator.DialAddr), else ip. It logs the
// translation at debug level.
func literalDialAddr(
	logger zerolog.Logger,
	translator *nat64.Translator,
	ip netip.Addr,
) netip.Addr {
	dialed := translator.DialAddr(ip)
	if dialed != ip {
		logger.Debug().
			Stringer("dst", ip.Unmap()).
			Stringer("via", dialed).
			Msg("dial via nat64")
	}
	return dialed
}

// ErrNoNAT64Address is the error of a DNS answer that, on an IPv6-only
// network, has no IPv6 address and no IPv4 address that NAT64 reaches,
// such as one with private IPv4 addresses only.
var ErrNoNAT64Address = errors.New(
	"record not found: no IPv6 address, and no IPv4 address that NAT64 reaches",
)

// answerDialAddrs returns the addresses to dial for addrs, the unmapped DNS
// answer of a name, under the selected rule matched (nil when none
// matches): on an IPv6-only network, the answer as translator synthesizes
// it, as DNS64 would (nat64.Translator.SynthesizeAnswers), from the
// addresses that count as IPv4 alone when the rule sets ipv6 = false and
// the answer has any; else addrs itself. Rules are matched with the whole
// answer instead (rule.RuleSet.SetTranslator). It fails with
// ErrNoNAT64Address when nothing is left to dial. When it synthesizes
// NAT64 addresses for name, it logs the first one at debug level.
func answerDialAddrs(
	logger zerolog.Logger,
	matched *config.Rule,
	name string,
	addrs []netip.Addr,
	translator *nat64.Translator,
) ([]netip.Addr, error) {
	if !translator.Active() {
		return addrs, nil
	}
	if matched.IPv4Only() {
		// allowedAddrs refuses the answer later when it has no IPv4
		// address.
		if v4 := slices.DeleteFunc(slices.Clone(addrs), func(a netip.Addr) bool {
			return !translator.CountsAsIPv4(a)
		}); len(v4) > 0 {
			addrs = v4
		}
	}
	dial := translator.SynthesizeAnswers(addrs)
	if len(dial) == 0 {
		return nil, ErrNoNAT64Address
	}
	// An address that the answer does not hold is a synthesized one; a
	// DNS64 answer is dialed as it is.
	if i := slices.IndexFunc(dial, func(a netip.Addr) bool {
		return !slices.Contains(addrs, a)
	}); i >= 0 {
		logger.Debug().Str("name", name).Stringer("via", dial[i]).Msg("dial via nat64")
	}
	return dial, nil
}
