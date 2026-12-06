package rule

import (
	"fmt"
	"net/netip"
	"sync"

	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/ipv6/nat64"
)

// RuleSet stores routing rules and resolves them by domain or CIDR.
//
// Domain rules use specificity-based matching (exact > * > **).
// CIDR rules use longest-prefix matching.
// Priority resolves conflicts at Add time and breaks ties when both
// a domain and a CIDR rule match the same request.
type RuleSet struct {
	mu         sync.RWMutex
	domain     *domainTrie[*config.Rule]
	cidr       *cidrTrie[*config.Rule]
	domainKeys map[string]*config.Rule
	// cidrKeys holds the rule of each prefix, by its canonical form.
	cidrKeys map[string]*config.Rule
	// translator gives the IPv4 address of a NAT64 address on an
	// IPv6-only network, which CIDR rules match too; it is nil elsewhere.
	translator *nat64.Translator
}

func NewRuleSet() *RuleSet {
	return &RuleSet{
		domain:     newDomainTrie[*config.Rule](),
		cidr:       newCIDRTrie[*config.Rule](),
		domainKeys: make(map[string]*config.Rule),
		cidrKeys:   make(map[string]*config.Rule),
	}
}

// SetTranslator makes MatchAddrs match each NAT64 address of t by its
// IPv4 address too (nat64.Translator.PolicyAddrs), so that a rule for an
// IPv4 range applies to the destinations of that range reached through
// NAT64. A nil t, the default, matches the addresses alone. It must be
// called before the set is used.
func (rs *RuleSet) SetTranslator(t *nat64.Translator) {
	rs.translator = t
}

func (rs *RuleSet) Add(r *config.Rule) error {
	if r.Match == nil {
		return fmt.Errorf("rule match attributes cannot be nil")
	}

	hasDomain := len(r.Match.Domains) > 0
	hasCIDR := len(r.Match.CIDRs) > 0

	if !hasDomain && !hasCIDR {
		return fmt.Errorf("invalid rule: match must contain 'domain' or 'cidrs'")
	}

	rs.mu.Lock()
	defer rs.mu.Unlock()

	for _, pattern := range r.Match.Domains {
		if existing, ok := rs.domainKeys[pattern]; ok {
			if existing.Priority == r.Priority {
				return fmt.Errorf(
					"rules '%s' and '%s' conflict on '%s' (priority %d)",
					existing.Name, r.Name, pattern, r.Priority,
				)
			}
			if r.Priority <= existing.Priority {
				continue
			}
		}
		if err := rs.domain.Add(pattern, r); err != nil {
			return err
		}
		rs.domainKeys[pattern] = r
	}

	for _, cidr := range r.Match.CIDRs {
		// Spellings of the same prefix share one entry of the trie.
		prefix, err := config.CanonicalCIDR(cidr)
		if err != nil {
			return fmt.Errorf("invalid cidr %q: %w", cidr, err)
		}
		key := prefix.String()
		if existing, ok := rs.cidrKeys[key]; ok {
			if existing.Priority == r.Priority {
				return fmt.Errorf(
					"rules '%s' and '%s' conflict on '%s' (priority %d)",
					existing.Name, r.Name, cidr, r.Priority,
				)
			}
			if r.Priority <= existing.Priority {
				continue
			}
		}
		rs.cidr.Add(prefix, r)
		rs.cidrKeys[key] = r
	}

	return nil
}

// search returns the best matching rule for the given queries.
// When both a domain and a CIDR rule match, the higher-priority rule wins.
// The returned rule is a clone; nil is returned when nothing matches.
func (rs *RuleSet) search(queries []query) *config.Rule {
	rs.mu.RLock()
	defer rs.mu.RUnlock()

	var best *config.Rule
	for _, q := range queries {
		r := lookup(rs.domain, rs.cidr, q)
		best = HigherPriority(best, r)
	}

	if best == nil {
		return nil
	}
	return best.Clone()
}

// MatchName returns the rule that matches the domain name, as search does.
// It returns nil for an empty name and on a nil RuleSet.
func (rs *RuleSet) MatchName(name string) *config.Rule {
	if rs == nil || name == "" {
		return nil
	}

	return rs.search([]query{{Type: matchTypeDomain, Value: name}})
}

// MatchAddrs returns the higher-priority rule that matches any of addrs, as
// search does, and, with a translator set (SetTranslator), any of the IPv4
// addresses that the NAT64 addresses among them embed. It returns nil for
// no addresses and on a nil RuleSet.
func (rs *RuleSet) MatchAddrs(addrs []netip.Addr) *config.Rule {
	if rs == nil || len(addrs) == 0 {
		return nil
	}
	return rs.search(addrQueries(rs.translator, addrs))
}

// HigherPriority returns whichever rule has the higher Priority field.
// nil is treated as lower than any non-nil rule.
func HigherPriority(a, b *config.Rule) *config.Rule {
	if a == nil {
		return b
	}
	if b == nil {
		return a
	}
	if a.Priority >= b.Priority {
		return a
	}
	return b
}

// lookup returns the value that the trie of q's type holds for q, and the
// zero value when none does.
func lookup[R any](domain *domainTrie[R], cidr *cidrTrie[R], q query) R {
	var r R
	switch q.Type {
	case matchTypeDomain:
		r, _ = domain.Search(q.Value)
	case matchTypeAddr:
		r, _ = cidr.Search(q.Value)
	}
	return r
}

// addrQueries returns an address query for each of addrs and, with a
// translator, for the IPv4 addresses that its NAT64 addresses embed.
func addrQueries(t *nat64.Translator, addrs []netip.Addr) []query {
	addrs = t.PolicyAddrs(addrs)

	queries := make([]query, len(addrs))
	for i, addr := range addrs {
		// The trie parses its keys with net.ParseIP, which rejects a zone.
		queries[i] = query{Type: matchTypeAddr, Value: addr.WithZone("").String()}
	}
	return queries
}

// Set stores the rules of one kind, such as [[desync.tls.rules]], and
// resolves them by domain or CIDR as RuleSet does.
type Set[S any] struct {
	mu sync.RWMutex
	// kind names the rule array in conflict errors, such as "desync.tls.rules".
	kind       string
	domain     *domainTrie[*config.KindRule[S]]
	cidr       *cidrTrie[*config.KindRule[S]]
	domainKeys map[string]*config.KindRule[S]
	cidrKeys   map[netip.Prefix]*config.KindRule[S]
	// translator gives the IPv4 address of a NAT64 address on an
	// IPv6-only network, which CIDR rules match too; it is nil elsewhere.
	translator *nat64.Translator
}

// NewSet returns an empty Set of the rules of the array named kind.
func NewSet[S any](kind string) *Set[S] {
	return &Set[S]{
		kind:       kind,
		domain:     newDomainTrie[*config.KindRule[S]](),
		cidr:       newCIDRTrie[*config.KindRule[S]](),
		domainKeys: make(map[string]*config.KindRule[S]),
		cidrKeys:   make(map[netip.Prefix]*config.KindRule[S]),
	}
}

// SetTranslator makes MatchAddrs match the NAT64 addresses by their IPv4
// address too, as RuleSet.SetTranslator does. It must be called before the
// set is used.
func (s *Set[S]) SetTranslator(t *nat64.Translator) {
	s.translator = t
}

// Add stores r under each of its domains and CIDRs. When another rule holds
// a pattern, the one with the higher priority keeps it, and two rules of the
// same priority conflict.
func (s *Set[S]) Add(r *config.KindRule[S]) error {
	if len(r.Match.Domains) == 0 && len(r.Match.CIDRs) == 0 {
		return fmt.Errorf(
			"invalid rule '%s' in %s: match must contain 'domains' or 'cidrs'",
			r.Name, s.kind,
		)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	for _, pattern := range r.Match.Domains {
		if existing, ok := s.domainKeys[pattern]; ok {
			if existing.Priority == r.Priority {
				return s.conflict(existing, r, pattern)
			}
			if r.Priority <= existing.Priority {
				continue
			}
		}
		if err := s.domain.Add(pattern, r); err != nil {
			return err
		}
		s.domainKeys[pattern] = r
	}

	for _, prefix := range r.Match.CIDRs {
		if existing, ok := s.cidrKeys[prefix]; ok {
			if existing.Priority == r.Priority {
				return s.conflict(existing, r, prefix.String())
			}
			if r.Priority <= existing.Priority {
				continue
			}
		}
		s.cidr.Add(prefix, r)
		s.cidrKeys[prefix] = r
	}

	return nil
}

func (s *Set[S]) conflict(existing, r *config.KindRule[S], pattern string) error {
	return fmt.Errorf(
		"rules '%s' and '%s' of %s conflict on '%s' (priority %d)",
		existing.Name, r.Name, s.kind, pattern, r.Priority,
	)
}

// search returns a copy of the best matching rule for the queries, as
// RuleSet.search does, and nil when nothing matches. The copy shares the
// rule's internal bookkeeping, which nothing writes after loading.
func (s *Set[S]) search(queries []query) *config.KindRule[S] {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var best *config.KindRule[S]
	for _, q := range queries {
		best = HigherKindPriority(best, lookup(s.domain, s.cidr, q))
	}

	if best == nil {
		return nil
	}
	c := *best
	return &c
}

// MatchName returns the rule that matches the domain name. It returns nil
// for an empty name and on a nil Set.
func (s *Set[S]) MatchName(name string) *config.KindRule[S] {
	if s == nil || name == "" {
		return nil
	}

	return s.search([]query{{Type: matchTypeDomain, Value: name}})
}

// MatchAddrs returns the higher-priority rule that matches any of addrs and,
// with a translator set, any of the IPv4 addresses that the NAT64 addresses
// among them embed. It returns nil for no addresses and on a nil Set.
func (s *Set[S]) MatchAddrs(addrs []netip.Addr) *config.KindRule[S] {
	if s == nil || len(addrs) == 0 {
		return nil
	}
	return s.search(addrQueries(s.translator, addrs))
}

// HigherKindPriority is HigherPriority for KindRule.
func HigherKindPriority[S any](a, b *config.KindRule[S]) *config.KindRule[S] {
	if a == nil {
		return b
	}
	if b == nil {
		return a
	}
	if a.Priority >= b.Priority {
		return a
	}
	return b
}
