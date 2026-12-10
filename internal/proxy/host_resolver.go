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

// NameResolver looks a domain name up for the given IP families with the
// given DNS options. *dns.Client implements it. The addresses of a name are
// unmapped and have no zones, in a slice that the caller owns.
type NameResolver interface {
	Resolve(
		ctx context.Context,
		name string,
		families config.IPFamily,
		opts *config.DNSOptions,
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
	Conn *config.ConnOptions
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
// and, when the ip-families of its connection settings has ipv6, dialed at
// the address the translator gives it (nat64LiteralAddr). A domain name is
// looked up with the policy's DNS options and IP families for it; the
// connection settings are selected with the name and the whole answer, which
// is then dialed as the translator synthesizes it on an IPv6-only network
// (nat64AnswerAddrs).
//
// An empty host is an error, and so is a failed lookup or
// ErrNoNAT64Address.
func (r *HostResolver) Resolve(
	ctx context.Context,
	logger zerolog.Logger,
	host string,
) (ResolvedHost, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = netutil.NormalizeAddr(ip)
		// Rules match a NAT64 address as the IPv4 address it embeds, so the
		// literal selects the same settings before and after translation.
		conn := r.Policy.ConnFor(logger, "", []netip.Addr{ip})
		addrs := []netip.Addr{ip}
		if conn.IPFamilies.Has(config.IPFamilyIPv6) {
			addrs[0] = nat64LiteralAddr(logger, r.Translator, ip)
		}
		return ResolvedHost{RuleAddrs: addrs, Conn: conn, Addrs: addrs}, nil
	}

	if host == "" {
		return ResolvedHost{}, errors.New("no host to look up")
	}

	dnsOpts, families := r.Policy.DNSFor(logger, host)
	answer, err := r.Names.Resolve(ctx, host, families, dnsOpts)
	if err != nil {
		return ResolvedHost{}, err
	}
	conn := r.Policy.ConnFor(logger, host, answer)

	dialed, err := nat64AnswerAddrs(logger, host, answer, r.Translator, conn.IPFamilies)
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
// translates it (nat64.Translator.DialAddr), as a client synthesizes the
// address of an IPv4 literal on an IPv6-only network (RFC 8305, section 7),
// else ip. It logs the translation at debug level.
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
// answer of a name, under families, the ip-families of its connection
// settings. On an IPv6-only network, when families has ipv6, it is the
// answer as translator synthesizes it (nat64.Translator.SynthesizeAnswers):
// its IPv6 addresses, else the NAT64 address of each IPv4 one, as DNS64
// would answer (RFC 6147, section 5.1) and as a client synthesizes them
// itself there (RFC 8305, section 7). The synthesized addresses are IPv6
// ones, which the ip-families filter keeps (allowedFamilyAddrs). It fails
// with ErrNoNAT64Address when nothing is left to dial. Otherwise, as on a
// network with IPv4 or for ipv4 alone, it returns addrs itself, for
// HostResolver.FilterByIPFamily to filter: ipv4 alone dials the IPv4
// addresses as they are. Rules are matched with the whole answer instead,
// each address as the real destination
// (nat64.Translator.RealDestinationAddrs). When it synthesizes NAT64
// addresses for name, it logs the first one at debug level.
func nat64AnswerAddrs(
	logger zerolog.Logger,
	name string,
	addrs []netip.Addr,
	translator *nat64.Translator,
	families config.IPFamily,
) ([]netip.Addr, error) {
	if !translator.Active() || !families.Has(config.IPFamilyIPv6) ||
		len(addrs) == 0 {
		return addrs, nil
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
