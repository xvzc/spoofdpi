package proxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"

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
// its rule, and chooses the addresses to dial. Translator may be nil; the
// other fields are required.
type HostResolver struct {
	// Selector selects the rule of a destination.
	Selector *RuleSelector
	// Names looks up the destinations that clients send as domain names.
	Names NameResolver
	// Translator is the NAT64 translator of an IPv6-only network, else
	// nil.
	Translator *nat64.Translator
}

// ResolvedHost is a destination host as HostResolver.Resolve resolves it.
type ResolvedHost struct {
	// Rule is the rule selected for the host, nil when none matches.
	Rule *config.Rule
	// Config is the config to apply: Rule's, or the selector's Base when
	// no rule matches.
	Config *config.RuntimeConfig
	// Addrs are the addresses to dial, unmapped; only the address of an
	// IPv6 link-local literal host has a zone, the zone of the host.
	Addrs []netip.Addr
	// IsName reports whether the host is a domain name, not an IP literal.
	IsName bool
}

// Resolve resolves host, a domain name or an IP literal that a client gave
// as its destination, and selects its rule with the selector.
//
// An IP literal is not looked up; it is normalized with
// netutil.NormalizeAddr, so it keeps its zone only when it is link-local,
// and dialed at the address the translator gives it. A domain name is
// looked up with the selector's DNS options for it; the rule is selected
// with the name and the whole answer, which is then dialed as the
// translator synthesizes it on an IPv6-only network. The selected rule, if
// any, is logged at trace level before the NAT64 addresses are
// synthesized.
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
			literalDialAddr(logger, r.Translator, netutil.NormalizeAddr(ip)),
		}
		selection := r.Selector.Select(logger, "", addrs)
		return ResolvedHost{
			Rule:   selection.Rule,
			Config: selection.Config,
			Addrs:  addrs,
		}, nil
	}

	if host == "" {
		return ResolvedHost{}, errors.New("no host to look up")
	}

	answer, err := r.Names.Resolve(ctx, r.Selector.DNSOptions(host), host)
	if err != nil {
		return ResolvedHost{}, err
	}
	selection := r.Selector.Select(logger, host, answer)

	dialed, err := answerDialAddrs(logger, selection.Rule, host, answer, r.Translator)
	if err != nil {
		return ResolvedHost{}, err
	}

	return ResolvedHost{
		Rule:   selection.Rule,
		Config: selection.Config,
		Addrs:  dialed,
		IsName: true,
	}, nil
}

// AllowedAddrs returns the addresses of resolved that a connection under
// its rule may use: only the IPv4 ones when the rule sets ipv6 = false
// itself, else all of them, in the same order. An IPv4-mapped IPv6
// address counts as IPv4, and so does a NAT64 address of the translator.
// It returns ErrIPv4Only when the rule leaves no address.
func (r *HostResolver) AllowedAddrs(resolved ResolvedHost) ([]netip.Addr, error) {
	return allowedAddrs(resolved.Rule, resolved.Addrs, r.Translator)
}

// Verdict is what HostResolver.Check decides about a resolved host.
type Verdict int

const (
	// VerdictAllowed is a host that a connection may go on to.
	VerdictAllowed Verdict = iota
	// VerdictSelf is a host at the proxy's own address, or at an
	// unspecified one, which the proxy refuses so it doesn't connect to
	// itself. It is also the verdict when the local interface addresses
	// to compare the host with cannot be listed.
	VerdictSelf
	// VerdictIPv4Only is a host without an IPv4 address, while its rule
	// sets ipv6 = false.
	VerdictIPv4Only
)

// Check decides whether a connection may go on to resolved on port, for a
// proxy listening on listenAddr. It refuses the host as VerdictSelf when
// any of its addresses is unspecified, or is a loopback or local interface
// address on the listen port (checkSelf), with the reason, or when the
// local interface addresses cannot be listed to tell, with that error; this
// comes before the rule's ipv6 = false filter, so all the addresses count. Then it refuses the host as VerdictIPv4Only with
// ErrIPv4Only when AllowedAddrs leaves none. Else it returns the allowed
// addresses and VerdictAllowed. It logs nothing.
func (r *HostResolver) Check(
	resolved ResolvedHost,
	port int,
	listenAddr *net.TCPAddr,
) ([]netip.Addr, Verdict, error) {
	if ok, err := checkSelf(resolved.Addrs, port, listenAddr); !ok {
		return nil, VerdictSelf, err
	}

	allowed, err := r.AllowedAddrs(resolved)
	if err != nil {
		return nil, VerdictIPv4Only, err
	}

	return allowed, VerdictAllowed, nil
}

// checkSelf reports whether addrs on port may be dialed by a proxy
// listening on listenAddr. It refuses an unspecified address (0.0.0.0, ::)
// on any port, as Go dials it as the local host, and a loopback or local
// interface address on the listen port, which is the proxy itself.
func checkSelf(addrs []netip.Addr, port int, listenAddr *net.TCPAddr) (bool, error) {
	for _, ip := range addrs {
		ip = ip.Unmap()
		if ip.IsUnspecified() {
			return false, fmt.Errorf("unspecified addr detected %v", ip.String())
		}
	}

	if port != listenAddr.Port {
		return true, nil
	}

	ifAddrs, err := net.InterfaceAddrs()
	if err != nil {
		return false, err
	}

	for _, ip := range addrs {
		ip = ip.Unmap()
		if ip.IsLoopback() {
			return false, fmt.Errorf("loopback addr detected %v", ip.String())
		}

		for _, addr := range ifAddrs {
			ipnet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			ifaceAddr, ok := netip.AddrFromSlice(ipnet.IP)
			if ok && ifaceAddr.Unmap() == ip.WithZone("") {
				return false, fmt.Errorf("interface addr detected %v", ipnet.String())
			}
		}
	}

	return true, nil
}
