package proxy

import (
	"context"
	"errors"
	"net/netip"
	"slices"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/ipv6/nat64"
	"github.com/xvzc/spoofdpi/internal/netutil"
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

// HostResolver resolves a destination host that a client gave, selects
// its connection settings, and chooses the addresses to dial. Translator
// may be nil; the other fields are required.
type HostResolver struct {
	// Policy selects the settings of a destination.
	Policy *Policy
	// Names looks up the destinations that clients send as domain names.
	Names NameResolver
	// Translator is the NAT64 translator of an IPv6-only network, else
	// nil.
	Translator *nat64.Translator
}

// ResolvedHost is a destination host as HostResolver.Resolve resolves it.
type ResolvedHost struct {
	// Name is the domain name the client gave, "" for an IP literal.
	Name string
	// RuleAddrs are the addresses that rules match the host by: the address
	// an IP literal is dialed at, or the whole DNS answer of a name, before
	// NAT64 synthesis.
	RuleAddrs []netip.Addr
	// Conn are the connection settings of the host, selected with Name and
	// RuleAddrs.
	Conn *config.ConnSettings
	// Addrs are the addresses to dial, unmapped; only the address of an
	// IPv6 link-local literal host has a zone, the zone of the host.
	Addrs []netip.Addr
	// IsName reports whether the host is a domain name, not an IP literal.
	IsName bool
}

// Resolve resolves host, a domain name or an IP literal that a client gave
// as its destination, and selects its connection settings with the policy.
//
// An IP literal is not looked up; it is normalized with
// netutil.NormalizeAddr, so it keeps its zone only when it is link-local,
// and dialed at the address the translator gives it. A domain name is
// looked up with the policy's DNS options for it; the connection settings
// are selected with the name and the whole answer, which is then dialed as
// the translator synthesizes it on an IPv6-only network.
//
// An empty host is an error, and so is a failed lookup or
// ErrNoNAT64Address.
func (r *HostResolver) Resolve(
	ctx context.Context,
	logger zerolog.Logger,
	host string,
) (ResolvedHost, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		addrs := []netip.Addr{
			nat64LiteralAddr(logger, r.Translator, netutil.NormalizeAddr(ip)),
		}
		return ResolvedHost{
			RuleAddrs: addrs,
			Conn:      r.Policy.ConnFor(logger, "", addrs),
			Addrs:     addrs,
		}, nil
	}

	if host == "" {
		return ResolvedHost{}, errors.New("no host to look up")
	}

	answer, err := r.Names.Resolve(ctx, r.Policy.DNSFor(logger, host), host)
	if err != nil {
		return ResolvedHost{}, err
	}
	conn := r.Policy.ConnFor(logger, host, answer)

	dialed, err := nat64AnswerAddrs(logger, conn.IPv4Only, host, answer, r.Translator)
	if err != nil {
		return ResolvedHost{}, err
	}

	return ResolvedHost{
		Name:      host,
		RuleAddrs: answer,
		Conn:      conn,
		Addrs:     dialed,
		IsName:    true,
	}, nil
}

// nat64LiteralAddr returns the address to dial for ip, a destination that a
// client gave as an IP literal: its NAT64 address when translator
// translates it (nat64.Translator.DialAddr), else ip. It logs the
// translation at debug level.
func nat64LiteralAddr(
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

// nat64AnswerAddrs returns the addresses to dial for addrs, the unmapped DNS
// answer of a name: on an IPv6-only network, the answer as translator
// synthesizes it, as DNS64 would (nat64.Translator.SynthesizeAnswers),
// from the addresses that count as IPv4 alone when ipv4Only, the
// connection rule's ipv6 = false, is set and the answer has any; else
// addrs itself. Rules are matched with the whole answer instead, each
// address as the real destination
// (nat64.Translator.RealDestinationAddrs). It fails with ErrNoNAT64Address
// when nothing is left to dial. When it synthesizes
// NAT64 addresses for name, it logs the first one at debug level.
func nat64AnswerAddrs(
	logger zerolog.Logger,
	ipv4Only bool,
	name string,
	addrs []netip.Addr,
	translator *nat64.Translator,
) ([]netip.Addr, error) {
	if !translator.Active() {
		return addrs, nil
	}
	if ipv4Only {
		// HostResolver.FilterIPv6Destinations refuses the answer later
		// when it has no IPv4 address.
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
