package rule

import (
	"fmt"
	"net/netip"
	"sync"

	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/ipv6/nat64"
)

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
// resolves them by domain or CIDR.
//
// Domain rules use specificity-based matching (exact > * > **). CIDR rules
// use longest-prefix matching. Priority resolves conflicts at Add time and
// breaks ties when both a domain and a CIDR rule match the same request.
type Set[S any] struct {
	mu sync.RWMutex
	// kind names the rule array in conflict errors, such as "desync.tls.rules".
	kind       string
	domain     *domainTrie[*config.Rule[S]]
	cidr       *cidrTrie[*config.Rule[S]]
	domainKeys map[string]*config.Rule[S]
	cidrKeys   map[netip.Prefix]*config.Rule[S]
	// translator gives the IPv4 address of a NAT64 address on an
	// IPv6-only network, which CIDR rules match too; it is nil elsewhere.
	translator *nat64.Translator
}

// NewSet returns an empty Set of the rules of the array named kind.
func NewSet[S any](kind string) *Set[S] {
	return &Set[S]{
		kind:       kind,
		domain:     newDomainTrie[*config.Rule[S]](),
		cidr:       newCIDRTrie[*config.Rule[S]](),
		domainKeys: make(map[string]*config.Rule[S]),
		cidrKeys:   make(map[netip.Prefix]*config.Rule[S]),
	}
}

// SetTranslator makes MatchAddrs match each NAT64 address of t by its IPv4
// address too (nat64.Translator.PolicyAddrs), so that a rule for an IPv4
// range applies to the destinations of that range reached through NAT64. A
// nil t, the default, matches the addresses alone. It must be called before
// the set is used.
func (s *Set[S]) SetTranslator(t *nat64.Translator) {
	s.translator = t
}

// Add stores r under each of its domains and CIDRs. When another rule holds
// a pattern, the one with the higher priority keeps it, and two rules of the
// same priority conflict.
func (s *Set[S]) Add(r *config.Rule[S]) error {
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

func (s *Set[S]) conflict(existing, r *config.Rule[S], pattern string) error {
	return fmt.Errorf(
		"rules '%s' and '%s' of %s conflict on '%s' (priority %d)",
		existing.Name, r.Name, s.kind, pattern, r.Priority,
	)
}

// search returns a copy of the best matching rule for the queries, and nil
// when nothing matches. When both a domain and a CIDR rule match, the
// higher-priority rule wins. The copy shares the rule's internal bookkeeping,
// which nothing writes after loading.
func (s *Set[S]) search(queries []query) *config.Rule[S] {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var best *config.Rule[S]
	for _, q := range queries {
		best = HigherPriority(best, lookup(s.domain, s.cidr, q))
	}

	if best == nil {
		return nil
	}
	c := *best
	return &c
}

// MatchName returns the rule that matches the domain name. It returns nil
// for an empty name and on a nil Set.
func (s *Set[S]) MatchName(name string) *config.Rule[S] {
	if s == nil || name == "" {
		return nil
	}

	return s.search([]query{{Type: matchTypeDomain, Value: name}})
}

// MatchAddrs returns the higher-priority rule that matches any of addrs and,
// with a translator set, any of the IPv4 addresses that the NAT64 addresses
// among them embed. It returns nil for no addresses and on a nil Set.
func (s *Set[S]) MatchAddrs(addrs []netip.Addr) *config.Rule[S] {
	if s == nil || len(addrs) == 0 {
		return nil
	}
	return s.search(addrQueries(s.translator, addrs))
}

// HigherPriority returns whichever rule has the higher Priority field.
// nil is treated as lower than any non-nil rule.
func HigherPriority[S any](a, b *config.Rule[S]) *config.Rule[S] {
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
