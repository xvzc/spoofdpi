package nat64

import (
	"net"
	"net/netip"
	"slices"
)

// Translator maps IPv4 destinations to the NAT64 addresses that reach them
// on an IPv6-only network, and back for policy decisions. It is immutable,
// so goroutines may share it. A nil *Translator, as on a network with IPv4,
// does nothing: each method returns its input unchanged, or what it means
// without NAT64.
type Translator struct {
	// prefix synthesizes the NAT64 addresses.
	prefix Prefix
	// others are the other prefixes of the network, which only count for
	// recognizing NAT64 addresses.
	others []Prefix
}

// NewTranslator returns a Translator for the NAT64 prefixes of the network,
// which synthesizes with the first and recognizes the addresses of all of
// them. It returns nil without prefixes.
func NewTranslator(prefixes []Prefix) *Translator {
	if len(prefixes) == 0 {
		return nil
	}
	return &Translator{prefix: prefixes[0], others: slices.Clone(prefixes[1:])}
}

// Active reports whether t translates anything: whether it is not nil.
func (t *Translator) Active() bool {
	return t != nil
}

// DialAddr returns the address to dial for ip: the NAT64 address of ip
// when it is an IPv4 address, or an IPv4-mapped one, that the prefix can
// translate, else ip itself.
func (t *Translator) DialAddr(ip net.IP) net.IP {
	if t == nil || ip.To4() == nil {
		return ip
	}
	v4, ok := netip.AddrFromSlice(ip.To4())
	if !ok || !t.prefix.Translatable(v4) {
		return ip
	}
	v6, _ := t.prefix.Synthesize(v4)
	return net.IP(v6.AsSlice())
}

// DialAddrs returns the addresses to dial for addrs, in the same order,
// each as DialAddr returns it. A nil t returns addrs itself.
func (t *Translator) DialAddrs(addrs []net.IP) []net.IP {
	if t == nil {
		return addrs
	}
	out := make([]net.IP, len(addrs))
	for i, ip := range addrs {
		out[i] = t.DialAddr(ip)
	}
	return out
}

// embeddedIPv4 returns the IPv4 address that ip embeds as a NAT64 address
// of any prefix of t, and false when ip is inside none.
func (t *Translator) embeddedIPv4(ip net.IP) (netip.Addr, bool) {
	if t == nil || ip.To4() != nil {
		return netip.Addr{}, false
	}
	a, ok := netip.AddrFromSlice(ip)
	if !ok {
		return netip.Addr{}, false
	}
	if v4, ok := t.prefix.Extract(a); ok {
		return v4, true
	}
	for _, p := range t.others {
		if v4, ok := p.Extract(a); ok {
			return v4, true
		}
	}
	return netip.Addr{}, false
}

// PolicyAddrs returns the addresses that rules match a destination at addrs
// by, whichever of them is dialed: each address as DialAddr gives it,
// then each IPv4 address that DialAddr translates, then the IPv4 address
// that each NAT64 address among addrs embeds. A rule for an IPv4 range
// thus applies to the NAT64 addresses of that range, and a rule for a
// NAT64 prefix to the IPv4 addresses that it reaches; as the NAT64 forms
// come first, a rule that matches one of them wins a tie of priority
// against a rule that matches only its IPv4 address. A nil t returns addrs
// itself.
func (t *Translator) PolicyAddrs(addrs []net.IP) []net.IP {
	if t == nil {
		return addrs
	}
	out := t.DialAddrs(addrs)
	for i, ip := range addrs {
		if !out[i].Equal(ip) {
			out = append(out, ip)
		}
	}
	for _, ip := range addrs {
		if v4, ok := t.embeddedIPv4(ip); ok {
			out = append(out, net.IP(v4.AsSlice()))
		}
	}
	return out
}

// CountsAsIPv4 reports whether ip stands for an IPv4 destination: an IPv4
// address, an IPv4-mapped one, or a NAT64 address of a prefix of t.
func (t *Translator) CountsAsIPv4(ip net.IP) bool {
	if ip.To4() != nil {
		return true
	}
	_, ok := t.embeddedIPv4(ip)
	return ok
}

// SynthesizeAnswers returns the addresses of a DNS answer to dial on an
// IPv6-only network, as DNS64 (RFC 6147, section 5.1) would answer: the
// IPv6 addresses when the answer has any, else the NAT64 address of each
// IPv4 address that the prefix can translate, in the same order. Other
// IPv4 addresses are dropped, so the result can be empty. A nil t returns
// addrs itself.
func (t *Translator) SynthesizeAnswers(addrs []netip.Addr) []netip.Addr {
	if t == nil {
		return addrs
	}
	isIPv6 := func(a netip.Addr) bool { return a.Is6() && !a.Is4In6() }
	if slices.ContainsFunc(addrs, isIPv6) {
		return slices.DeleteFunc(slices.Clone(addrs), func(a netip.Addr) bool {
			return !isIPv6(a)
		})
	}
	var out []netip.Addr
	for _, a := range addrs {
		if !t.prefix.Translatable(a) {
			continue
		}
		v6, _ := t.prefix.Synthesize(a)
		out = append(out, v6)
	}
	return out
}
