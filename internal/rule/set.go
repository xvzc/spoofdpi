package rule

import (
	"fmt"
	"net/netip"
	"sync"

	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/ipv6/nat64"
	"github.com/xvzc/spoofdpi/internal/trie"
)

// RuleSet stores routing rules and resolves them by domain or CIDR.
//
// Domain rules use specificity-based matching (exact > * > **).
// CIDR rules use longest-prefix matching.
// Priority resolves conflicts at Add time and breaks ties when both
// a domain and a CIDR rule match the same request.
type RuleSet struct {
	mu         sync.RWMutex
	domain     *trie.DomainTrie[*config.Rule]
	cidr       *trie.CIDRTrie[*config.Rule]
	domainKeys map[string]*config.Rule
	// cidrKeys holds the rule of each prefix, by its canonical form.
	cidrKeys map[string]*config.Rule
	// translator gives the IPv4 address of a NAT64 address on an
	// IPv6-only network, which CIDR rules match too; it is nil elsewhere.
	translator *nat64.Translator
}

func NewRuleSet() *RuleSet {
	return &RuleSet{
		domain:     trie.NewDomainTrie[*config.Rule](),
		cidr:       trie.NewCIDRTrie[*config.Rule](),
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
		prefix, err := trie.CanonicalCIDR(cidr)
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
		if err := rs.cidr.Add(cidr, r); err != nil {
			return err
		}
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
		var r *config.Rule
		switch q.Type {
		case matchTypeDomain:
			if v, ok := rs.domain.Search(q.Value); ok {
				r = v
			}
		case matchTypeAddr:
			if v, ok := rs.cidr.Search(q.Value); ok {
				r = v
			}
		}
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
	addrs = rs.translator.PolicyAddrs(addrs)

	queries := make([]query, len(addrs))
	for i, addr := range addrs {
		// The trie parses its keys with net.ParseIP, which rejects a zone.
		queries[i] = query{Type: matchTypeAddr, Value: addr.WithZone("").String()}
	}

	return rs.search(queries)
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
