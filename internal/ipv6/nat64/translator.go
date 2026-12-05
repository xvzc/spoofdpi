package nat64

import (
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

// DialAddr returns the address to dial for a: the NAT64 address of a
// when it is an IPv4 address, or an IPv4-mapped one, that the prefix can
// translate, else a itself, zone included.
func (t *Translator) DialAddr(a netip.Addr) netip.Addr {
	if t == nil {
		return a
	}
	v4 := a.Unmap()
	if !v4.Is4() || !t.prefix.Translatable(v4) {
		return a
	}
	v6, _ := t.prefix.Synthesize(v4)
	return v6
}

// DialAddrs returns the addresses to dial for addrs, in the same order,
// each as DialAddr returns it. A nil t returns addrs itself.
func (t *Translator) DialAddrs(addrs []netip.Addr) []netip.Addr {
	if t == nil {
		return addrs
	}
	out := make([]netip.Addr, len(addrs))
	for i, a := range addrs {
		out[i] = t.DialAddr(a)
	}
	return out
}

// embeddedIPv4 returns the IPv4 address that a embeds as a NAT64 address
// of any prefix of t, and false when a is inside none. The zone of a is
// ignored.
func (t *Translator) embeddedIPv4(a netip.Addr) (netip.Addr, bool) {
	if t == nil || a.Unmap().Is4() {
		return netip.Addr{}, false
	}
	// Prefix.Contains is false for an address with a zone.
	a = a.WithZone("")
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
func (t *Translator) PolicyAddrs(addrs []netip.Addr) []netip.Addr {
	if t == nil {
		return addrs
	}
	out := t.DialAddrs(addrs)
	for i, a := range addrs {
		if out[i] != a {
			out = append(out, a)
		}
	}
	for _, a := range addrs {
		if v4, ok := t.embeddedIPv4(a); ok {
			out = append(out, v4)
		}
	}
	return out
}

// CountsAsIPv4 reports whether a stands for an IPv4 destination: an IPv4
// address, an IPv4-mapped one, or a NAT64 address of a prefix of t.
func (t *Translator) CountsAsIPv4(a netip.Addr) bool {
	if a.Unmap().Is4() {
		return true
	}
	_, ok := t.embeddedIPv4(a)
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
