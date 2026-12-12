package config

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
)

// Rule is one entry of a rule array, such as [[desync.rules]]: the options
// that it sets, in place of the section's own, for the traffic it matches.
// Every rule that matches a flow applies, from the least specific to the
// most specific (see RuleKind.Merge).
type Rule[P any] struct {
	Name string `json:"name"`
	// Origin names the rule in errors and in the trace log, such as
	// "desync.rules[0]", or "--desync-rule[0]" for a rule of a flag.
	Origin string    `json:"origin"`
	Match  RuleMatch `json:"match"`
	// Patch holds the options that the rule's own entry sets.
	Patch P `json:"patch"`
}

// RuleMatch is what a Rule matches: domain patterns, and address prefixes
// in the canonical form of CanonicalCIDR.
type RuleMatch struct {
	Domains []string       `json:"domains,omitempty"`
	CIDRs   []netip.Prefix `json:"cidrs,omitempty"`
}

// RuleSets holds the rules of each kind, in the order of the TOML, then of
// the rule flags, such as --desync-rule.
type RuleSets struct {
	DNS  []Rule[DNSPatch]
	Conn []Rule[ConnPatch]
	// TLS, QUIC and UDP each hold the [[desync.rules]] entries of that kind,
	// with only the kind's keys and the common keys set, so one entry can be
	// in several of them.
	TLS, QUIC, UDP []Rule[DesyncPatch]
}

// The TOML paths of the rule arrays.
const (
	dnsRulesPath    = "dns.rules"
	connRulesPath   = "conn.rules"
	desyncRulesPath = "desync.rules"
)

// ruleArrayPaths lists the TOML paths of the rule arrays.
var ruleArrayPaths = []string{dnsRulesPath, connRulesPath, desyncRulesPath}

// rawRule is an entry of a rule array, as decoded from TOML, with the label
// that names it in errors and as the Rule's Origin, such as
// "desync.rules[0]" or "--desync-rule[0]".
type rawRule struct {
	label string
	table map[string]any
}

// The keys that each kind of rule takes besides name and match.
var (
	dnsRuleKeys  = []string{"mode", "addr", "https-url", "timeout"}
	connRuleKeys = []string{"tcp-timeout", "udp-idle-timeout", "ip-families"}
	// desyncKeys are the options of the [desync] table, which a
	// [[desync.rules]] entry takes too.
	desyncKeys = slices.Concat(
		[]string{"safe-sni"}, fakeTTLKeys, tlsRuleKeys, quicRuleKeys, udpRuleKeys,
	)
)

// The keys of the options of each kind of flow, and of the fake-ttl options,
// which are common to every kind, as is safe-sni.
var (
	tlsRuleKeys = []string{
		"tls-skip", "tls-split", "tls-split-disorder", "tls-fake-preflight",
		"tls-fake-preflight-data", "tls-fake-stutter", "tls-fake-seq-offset",
		"tls-fake-ack-offset", "tls-fake-bad-md5sig", "tls-syn-ack-timeout",
	}
	quicRuleKeys = []string{"quic-skip", "quic-mode", "quic-fake-preflight"}
	udpRuleKeys  = []string{"udp-skip", "udp-fake-preflight", "udp-fake-preflight-data"}
	fakeTTLKeys  = []string{
		"fake-ttl-default", "fake-ttl-offset", "fake-ttl-min", "fake-ttl-max",
	}
)

// The prefixes of the desync keys of each kind of flow, and of the fake-ttl
// keys, which are common to every kind, as is safe-sni.
const (
	tlsKeyPrefix     = "tls-"
	quicKeyPrefix    = "quic-"
	udpKeyPrefix     = "udp-"
	fakeTTLKeyPrefix = "fake-ttl-"
)

// RuleKind is one kind of rule, whose rules patch the options S with a P:
// the rules of the DNS lookups, of the connections, or of one kind of flow.
type RuleKind[S, P any] struct {
	// Name names the kind in the trace log, such as "tls".
	Name string
	// Keys are the keys of the options that the kind's rules may set.
	Keys []string

	apply   func(p *P, o *S)
	setKeys func(p *P) []string

	// skip points to the skip option of the kind, such as tls-skip, whose
	// key is skipKey. setsKind reports whether a patch sets an option of the
	// kind, such as a tls-* one, and setsSkip whether it sets the skip. They
	// are unset for a kind without a skip option.
	skip     func(o *S) *bool
	skipKey  string
	setsKind func(p *P) bool
	setsSkip func(p *P) bool

	// path is the TOML path of the kind's rule array, whose entries may set
	// entryKeys besides name and match, and cidrs tells whether a rule may
	// match cidrs. takes reports whether the entry m of the array is a rule
	// of this kind; nil takes every entry. parse parses the keys of m that
	// apply to the kind into p, and checks them against base, the options
	// that p applies over.
	path      string
	entryKeys []string
	cidrs     bool
	takes     func(m map[string]any) bool
	parse     func(p *P, m map[string]any, base *S) error
}

// Merge returns base with the patches of rules applied over it in order, so
// that of several rules that set an option, the last one wins.
//
// The skip option of the kind, such as tls-skip, is the exception: when a
// rule sets an option of the kind and none sets the skip, the skip is off
// rather than base's, so that a global skip = true leaves the unmatched
// traffic alone without turning those rules into no-ops.
func (k *RuleKind[S, P]) Merge(base *S, rules []*Rule[P]) S {
	merged := *base
	setsKind, setsSkip := false, false
	for _, r := range rules {
		k.apply(&r.Patch, &merged)
		if k.skip != nil {
			setsKind = setsKind || k.setsKind(&r.Patch)
			setsSkip = setsSkip || k.setsSkip(&r.Patch)
		}
	}
	if setsKind && !setsSkip {
		*k.skip(&merged) = false
	}
	return merged
}

// Sources returns, for each option whose value Merge takes from rules, the
// index in rules of the rule that it comes from: the last one that sets it.
// A skip that Merge turns off comes from the last rule that sets an option
// of the kind.
func (k *RuleKind[S, P]) Sources(rules []*Rule[P]) map[string]int {
	from := map[string]int{}
	setsKind, setsSkip := -1, false
	for i, r := range rules {
		for _, key := range k.setKeys(&r.Patch) {
			from[key] = i
		}
		if k.skip != nil && k.setsKind(&r.Patch) {
			setsKind = i
			setsSkip = setsSkip || k.setsSkip(&r.Patch)
		}
	}
	if setsKind >= 0 && !setsSkip {
		from[k.skipKey] = setsKind
	}
	return from
}

// The kinds of rule.
var (
	DNSRuleKind = RuleKind[DNSOptions, DNSPatch]{
		Name:      "dns",
		Keys:      dnsRuleKeys,
		apply:     (*DNSPatch).ApplyTo,
		setKeys:   (*DNSPatch).setKeys,
		path:      dnsRulesPath,
		entryKeys: dnsRuleKeys,
		cidrs:     false,
		parse: func(p *DNSPatch, m map[string]any, _ *DNSOptions) error {
			return p.UnmarshalTOML(m)
		},
	}
	ConnRuleKind = RuleKind[ConnOptions, ConnPatch]{
		Name:      "conn",
		Keys:      connRuleKeys,
		apply:     (*ConnPatch).ApplyTo,
		setKeys:   (*ConnPatch).setKeys,
		path:      connRulesPath,
		entryKeys: connRuleKeys,
		cidrs:     true,
		parse: func(p *ConnPatch, m map[string]any, _ *ConnOptions) error {
			return p.UnmarshalTOML(m)
		},
	}
	TLSRuleKind = RuleKind[DesyncOptions, DesyncPatch]{
		Name:      "tls",
		Keys:      slices.Concat([]string{"safe-sni"}, fakeTTLKeys, tlsRuleKeys),
		apply:     (*DesyncPatch).ApplyTo,
		setKeys:   (*DesyncPatch).setKeys,
		skip:      func(o *DesyncOptions) *bool { return &o.TLSSkip },
		skipKey:   "tls-skip",
		setsKind:  (*DesyncPatch).setsTLS,
		setsSkip:  func(p *DesyncPatch) bool { return p.TLSSkip != nil },
		path:      desyncRulesPath,
		entryKeys: desyncKeys,
		cidrs:     true,
		takes:     takesDesyncRule(tlsKeyPrefix, true),
		parse:     parseDesyncRule((*DesyncPatch).unmarshalTLS, true),
	}
	QUICRuleKind = RuleKind[DesyncOptions, DesyncPatch]{
		Name:      "quic",
		Keys:      slices.Concat([]string{"safe-sni"}, fakeTTLKeys, quicRuleKeys),
		apply:     (*DesyncPatch).ApplyTo,
		setKeys:   (*DesyncPatch).setKeys,
		skip:      func(o *DesyncOptions) *bool { return &o.QUICSkip },
		skipKey:   "quic-skip",
		setsKind:  (*DesyncPatch).setsQUIC,
		setsSkip:  func(p *DesyncPatch) bool { return p.QUICSkip != nil },
		path:      desyncRulesPath,
		entryKeys: desyncKeys,
		cidrs:     true,
		takes:     takesDesyncRule(quicKeyPrefix, true),
		parse:     parseDesyncRule((*DesyncPatch).unmarshalQUIC, true),
	}
	// UDPRuleKind leaves safe-sni out: no UDP fake carries a server name.
	UDPRuleKind = RuleKind[DesyncOptions, DesyncPatch]{
		Name:      "udp",
		Keys:      slices.Concat(fakeTTLKeys, udpRuleKeys),
		apply:     (*DesyncPatch).ApplyTo,
		setKeys:   (*DesyncPatch).setKeys,
		skip:      func(o *DesyncOptions) *bool { return &o.UDPSkip },
		skipKey:   "udp-skip",
		setsKind:  (*DesyncPatch).setsUDP,
		setsSkip:  func(p *DesyncPatch) bool { return p.UDPSkip != nil },
		path:      desyncRulesPath,
		entryKeys: desyncKeys,
		cidrs:     true,
		takes:     takesDesyncRule(udpKeyPrefix, false),
		parse:     parseDesyncRule((*DesyncPatch).unmarshalUDP, false),
	}
)

// resolveRuleSets resolves the raw rule arrays, keyed by their TOML path,
// on top of the finalized base config.
func resolveRuleSets(
	raw map[string][]rawRule,
	base *RuntimeConfig,
) (RuleSets, error) {
	var sets RuleSets
	var err error
	if sets.DNS, err = DNSRuleKind.resolve(raw[dnsRulesPath], &base.DNS); err != nil {
		return RuleSets{}, err
	}
	if sets.Conn, err = ConnRuleKind.resolve(raw[connRulesPath], &base.Conn); err != nil {
		return RuleSets{}, err
	}
	desync := raw[desyncRulesPath]
	if sets.TLS, err = TLSRuleKind.resolve(desync, &base.Desync); err != nil {
		return RuleSets{}, err
	}
	if sets.QUIC, err = QUICRuleKind.resolve(desync, &base.Desync); err != nil {
		return RuleSets{}, err
	}
	if sets.UDP, err = UDPRuleKind.resolve(desync, &base.Desync); err != nil {
		return RuleSets{}, err
	}
	for _, item := range desync {
		if !slices.ContainsFunc(desyncKeys, func(key string) bool {
			_, ok := item.table[key]
			return ok
		}) {
			return RuleSets{}, fmt.Errorf("%s: sets no desync option", item.label)
		}
	}
	return sets, nil
}

// takesDesyncRule returns the takes of the kind of [[desync.rules]] entries
// whose keys start with prefix: an entry is one of the kind when it sets one
// of those keys or a common key, a fake-ttl key or, when hasSafeSNI, safe-sni.
func takesDesyncRule(prefix string, hasSafeSNI bool) func(m map[string]any) bool {
	return func(m map[string]any) bool {
		_, setsSafeSNI := m["safe-sni"]
		return setsKeyWithPrefix(m, prefix) ||
			setsKeyWithPrefix(m, fakeTTLKeyPrefix) ||
			(hasSafeSNI && setsSafeSNI)
	}
}

// parseDesyncRule returns the parse of a kind of [[desync.rules]] entries:
// it takes the keys of the kind with unmarshalKind, then the fake-ttl keys,
// and safe-sni when hasSafeSNI. The keys of the other kinds are left to
// their own rules. A rule that sets fake-ttl-min or fake-ttl-max must leave
// min <= max over base; the base's own range is checked by Validate.
func parseDesyncRule(
	unmarshalKind func(p *DesyncPatch, m map[string]any) error,
	hasSafeSNI bool,
) func(p *DesyncPatch, m map[string]any, base *DesyncOptions) error {
	return func(p *DesyncPatch, m map[string]any, base *DesyncOptions) error {
		if err := unmarshalKind(p, m); err != nil {
			return err
		}
		if err := p.unmarshalFakeTTL(m); err != nil {
			return err
		}
		if p.FakeTTLMin != nil || p.FakeTTLMax != nil {
			merged := *base
			p.ApplyTo(&merged)
			if err := checkFakeTTLRange(&merged); err != nil {
				return err
			}
		}
		if !hasSafeSNI {
			return nil
		}
		return p.unmarshalSafeSNI(m)
	}
}

// setsKeyWithPrefix reports whether the entry m sets a key that starts with
// prefix.
func setsKeyWithPrefix(m map[string]any, prefix string) bool {
	for key := range m {
		if strings.HasPrefix(key, prefix) {
			return true
		}
	}
	return false
}

// kindRuleLabel names entry i of the rule array at path in errors and
// warnings, such as "desync.rules[0]".
func kindRuleLabel(path string, i int) string {
	return fmt.Sprintf("%s[%d]", path, i)
}

// resolve resolves the raw entries of the kind's rule array over base, and
// returns those that the kind takes. Every entry is checked, whether the
// kind takes it or not.
func (k *RuleKind[S, P]) resolve(raw []rawRule, base *S) ([]Rule[P], error) {
	rules := make([]Rule[P], 0, len(raw))
	for _, item := range raw {
		r, err := k.resolveRule(item.table, base)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", item.label, err)
		}
		r.Origin = item.label
		if k.takes == nil || k.takes(item.table) {
			rules = append(rules, r)
		}
	}
	return rules, nil
}

// resolveRule resolves the entry item of the kind's rule array over base.
func (k *RuleKind[S, P]) resolveRule(item map[string]any, base *S) (Rule[P], error) {
	var r Rule[P]
	if err := k.checkKeys(item); err != nil {
		return r, err
	}

	var err error
	if p := findFrom(item, "name", parseStringFn(nil), &err); isOk(p, err) {
		r.Name = *p
	}
	if err != nil {
		return r, err
	}

	v, ok := item["match"]
	if !ok {
		return r, fmt.Errorf("rule must have match attribute")
	}
	if r.Match, err = parseRuleMatch(v); err != nil {
		return r, fmt.Errorf("match: %w", err)
	}

	if err := k.parse(&r.Patch, item, base); err != nil {
		return r, err
	}
	return r, nil
}

// checkKeys returns an error for a key that this kind of rule does not
// take, in item or in its match table.
func (k *RuleKind[S, P]) checkKeys(item map[string]any) error {
	for _, key := range slices.Sorted(maps.Keys(item)) {
		switch {
		case key == "name":
		case key == "match":
			allowed := []string{"domains", "cidrs"}
			if !k.cidrs {
				if m, ok := item[key].(map[string]any); ok {
					if _, has := m["cidrs"]; has {
						return fmt.Errorf(
							"'match.cidrs' is not allowed: %s match domains only", k.path,
						)
					}
				}
				allowed = allowed[:1]
			}
			if err := checkTableKeys(key, item[key], allowed); err != nil {
				return err
			}
		case !slices.Contains(k.entryKeys, key):
			return fmt.Errorf("unknown key '%s'", key)
		}
	}
	return nil
}

// checkTableKeys returns an error for a key of the table v, named name, that
// is not in allowed. A v that is not a table is left to its parser to report.
func checkTableKeys(name string, v any, allowed []string) error {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	for _, key := range slices.Sorted(maps.Keys(m)) {
		if !slices.Contains(allowed, key) {
			return fmt.Errorf("unknown key '%s.%s'", name, key)
		}
	}
	return nil
}

// parseRuleMatch parses a rule's match table, with its CIDRs in canonical
// form.
func parseRuleMatch(v any) (RuleMatch, error) {
	var attrs MatchAttrs
	if err := attrs.UnmarshalTOML(v); err != nil {
		return RuleMatch{}, err
	}
	return newRuleMatch(attrs)
}

// newRuleMatch returns the RuleMatch of attrs, with its CIDRs in canonical
// form.
func newRuleMatch(attrs MatchAttrs) (RuleMatch, error) {
	match := RuleMatch{Domains: attrs.Domains, CIDRs: nil}
	for _, cidr := range attrs.CIDRs {
		prefix, err := CanonicalCIDR(cidr)
		if err != nil {
			return RuleMatch{}, fmt.Errorf("invalid cidr %q: %w", cidr, err)
		}
		match.CIDRs = append(match.CIDRs, prefix)
	}
	return match, nil
}
