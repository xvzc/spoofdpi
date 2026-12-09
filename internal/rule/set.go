package rule

import (
	"cmp"
	"fmt"
	"maps"
	"net/netip"
	"slices"

	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/ipv6/nat64"
)

// Set holds the rules of one kind, such as the [[desync.rules]] entries
// for TLS flows, and finds every rule that matches a destination by domain
// or CIDR, ordered by how specific its matching pattern is. Build it with
// NewSet; it does not change after.
type Set[S any] struct {
	rules  []config.Rule[S]
	domain *domainTrie[*pattern]
	cidr   *cidrTrie[*pattern]
	// translator gives the IPv4 address of a NAT64 address on an
	// IPv6-only network, which CIDR rules match too; it is nil elsewhere.
	translator *nat64.Translator
}

// pattern is one distinct domain pattern or CIDR of the rules of a Set.
type pattern struct {
	text   string
	byName bool
	// rank orders the patterns by specificity: of two patterns that match a
	// destination, the one with the higher rank is the more specific.
	rank int
	// rules are the indices of the rules that list the pattern, ascending.
	rules []int
}

// Match is a rule of a Set that matches a destination.
type Match[S any] struct {
	Rule *config.Rule[S]
	// Pattern is the most specific of the rule's patterns that matches: a
	// domain pattern, or a CIDR in canonical form.
	Pattern string
	// ByName reports whether Pattern is a domain pattern, which matched the
	// name.
	ByName bool
	rank   int
	index  int
}

// The ranks of CIDRs are the number of bits they fix of an IPv6 address,
// an IPv4 prefix /N counting as its IPv4-mapped /(N+96), so that a CIDR
// is more specific the fewer addresses it holds. Every domain pattern
// ranks above every CIDR.
const (
	ipv4MappedBits = 96
	domainRankBase = 129
)

// NewSet returns the Set of rules, the rule array named kind, which it reads
// and which must not change after. The translator, which may be nil, makes
// CIDR rules match a NAT64 address as the IPv4 address that it embeds
// (nat64.Translator.RealDestinationAddrs), so that a rule for an IPv4 range
// applies to the destinations of that range reached through NAT64. It fails
// on a rule without domains or CIDRs.
func NewSet[S any](
	kind string,
	rules []config.Rule[S],
	translator *nat64.Translator,
) (*Set[S], error) {
	s := &Set[S]{
		rules:      rules,
		domain:     newDomainTrie[*pattern](),
		cidr:       newCIDRTrie[*pattern](),
		translator: translator,
	}

	domains := map[string]*pattern{}
	cidrs := map[netip.Prefix]*pattern{}
	// cidrOrder holds the CIDRs in the order they first appear, so that the
	// trie takes them in the same order on every build.
	var cidrOrder []netip.Prefix
	for i := range rules {
		r := &rules[i]
		if len(r.Match.Domains) == 0 && len(r.Match.CIDRs) == 0 {
			return nil, fmt.Errorf(
				"invalid rule '%s' in %s: match must contain 'domains' or 'cidrs'",
				r.Name, kind,
			)
		}
		for _, d := range r.Match.Domains {
			p := domains[d]
			if p == nil {
				p = &pattern{text: d, byName: true}
				domains[d] = p
			}
			p.addRule(i)
		}
		for _, prefix := range r.Match.CIDRs {
			p := cidrs[prefix]
			if p == nil {
				bits := prefix.Bits()
				if prefix.Addr().Is4() {
					bits += ipv4MappedBits
				}
				p = &pattern{text: prefix.String(), rank: bits}
				cidrs[prefix] = p
				cidrOrder = append(cidrOrder, prefix)
			}
			p.addRule(i)
		}
	}

	byDomain := slices.SortedFunc(
		maps.Values(domains),
		func(a, b *pattern) int {
			return cmp.Or(compareDomainPatterns(a.text, b.text), cmp.Compare(a.text, b.text))
		},
	)
	rank := domainRankBase
	for i, p := range byDomain {
		if i > 0 && compareDomainPatterns(byDomain[i-1].text, p.text) != 0 {
			rank++
		}
		p.rank = rank
		if err := s.domain.Add(p.text, p); err != nil {
			return nil, err
		}
	}
	for _, prefix := range cidrOrder {
		s.cidr.Add(prefix, cidrs[prefix])
	}
	return s, nil
}

// addRule records that the rule at index i lists p.
func (p *pattern) addRule(i int) {
	if n := len(p.rules); n == 0 || p.rules[n-1] != i {
		p.rules = append(p.rules, i)
	}
}

// The specificity of a label of a domain pattern, at the first position,
// counted from the right, where two patterns differ.
const (
	labelGlobstar = iota
	labelWildcard
	labelEnd // the pattern has no more labels
	labelLiteral
)

// compareDomainPatterns compares the specificity of the domain patterns a
// and b: label by label from the right, at the first position where they
// differ, a literal label is more specific than the end of the pattern,
// which is more specific than *, which is more specific than **. Patterns
// whose labels differ only in their literal text compare equal, and of two
// such rules that match the same name, as **.a.**.com and **.b.**.com both
// match a.b.com, the later one wins, as for any tie.
func compareDomainPatterns(a, b string) int {
	la, lb := splitDomain(a), splitDomain(b)
	for i := 0; ; i++ {
		ka, kb := labelKind(la, i), labelKind(lb, i)
		if ka != kb {
			return cmp.Compare(ka, kb)
		}
		if ka == labelEnd {
			return 0
		}
	}
}

// labelKind returns the kind of the label at index i of the reversed
// labels, labelEnd past the last one.
func labelKind(labels []string, i int) int {
	if i >= len(labels) {
		return labelEnd
	}
	switch labels[i] {
	case "**":
		return labelGlobstar
	case "*":
		return labelWildcard
	default:
		return labelLiteral
	}
}

// Match returns every rule that matches name, a domain name, or any of
// addrs, where, with a translator, a NAT64 address counts as the IPv4
// address that it embeds. Each rule comes once, with its most specific
// matching pattern, and the rules come from the least specific to the most
// specific, those of equal specificity in their order in the Set. An empty
// name matches no domain pattern. It returns nil when no rule matches, and
// on a nil Set.
func (s *Set[S]) Match(name string, addrs []netip.Addr) []Match[S] {
	if s == nil {
		return nil
	}

	var matches []Match[S]
	add := func(p *pattern) {
		for _, i := range p.rules {
			j := slices.IndexFunc(matches, func(m Match[S]) bool { return m.index == i })
			if j < 0 {
				matches = append(matches, Match[S]{Rule: &s.rules[i], index: i})
				j = len(matches) - 1
			}
			if m := &matches[j]; m.Pattern == "" || p.rank > m.rank {
				m.Pattern, m.ByName, m.rank = p.text, p.byName, p.rank
			}
		}
	}
	if name != "" {
		for _, p := range s.domain.SearchAll(name) {
			add(p)
		}
	}
	if len(addrs) > 0 {
		for _, addr := range s.translator.RealDestinationAddrs(addrs) {
			for _, p := range s.cidr.SearchAll(addr) {
				add(p)
			}
		}
	}

	slices.SortFunc(matches, func(a, b Match[S]) int {
		return cmp.Or(cmp.Compare(a.rank, b.rank), cmp.Compare(a.index, b.index))
	})
	return matches
}
