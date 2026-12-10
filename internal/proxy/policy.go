package proxy

import (
	"encoding/json"
	"net/netip"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/ipv6/nat64"
	"github.com/xvzc/spoofdpi/internal/rule"
)

// Policy answers which settings apply to a destination, for each kind of
// rule: the base settings with every rule that matches applied over them,
// from the least specific to the most specific (see rule.Set.Match and
// config.RuleKind.Merge). A kind without a matching rule gets the base
// settings. Build it with NewPolicy.
//
// The settings that a method returns are shared and must not be modified.
type Policy struct {
	// base holds the settings that apply when no rule matches, taken when
	// the policy was built.
	base struct {
		dns    config.DNSOptions
		conn   config.ConnOptions
		desync config.DesyncOptions
	}
	// synthesizes tells that the NAT64 translator synthesizes the IPv6
	// addresses of IPv4 destinations, on an IPv6-only network.
	synthesizes bool
	dns         policyKind[config.DNSOptions, config.DNSPatch]
	conn        policyKind[config.ConnOptions, config.ConnPatch]
	tls         policyKind[config.DesyncOptions, config.DesyncPatch]
	quic        policyKind[config.DesyncOptions, config.DesyncPatch]
	udp         policyKind[config.DesyncOptions, config.DesyncPatch]
}

// policyKind is one kind of rule of a Policy, whose rules patch the
// settings S with a P.
type policyKind[S, P any] struct {
	// name names the kind in the trace log, such as "tls".
	name string
	set  *rule.Set[P]
	base *S
	kind *config.RuleKind[S, P]
}

// NewPolicy returns the Policy of base and rules, which must hold their final
// values: the policy does not follow later changes, such as
// Config.SetSafeSNI. The translator, which may be nil, makes address matches
// see a NAT64 address as the IPv4 address behind it, and DNSFor ask for the
// A records it synthesizes from. The TLS, QUIC and UDP selections each take
// the [[desync.rules]] entries that rules holds for their kind. It fails on a
// rule that matches nothing.
func NewPolicy(
	base *config.RuntimeConfig,
	rules config.RuleSets,
	translator *nat64.Translator,
) (*Policy, error) {
	p := &Policy{synthesizes: translator.Active()}
	p.base.dns = base.DNS
	p.base.conn = base.Conn
	p.base.desync = base.Desync

	var err error
	if p.dns, err = newPolicyKind(
		"dns.rules", rules.DNS, translator, &p.base.dns, &config.DNSRuleKind,
	); err != nil {
		return nil, err
	}
	if p.conn, err = newPolicyKind(
		"conn.rules", rules.Conn, translator, &p.base.conn, &config.ConnRuleKind,
	); err != nil {
		return nil, err
	}
	if p.tls, err = newPolicyKind(
		"desync.rules", rules.TLS, translator, &p.base.desync, &config.TLSRuleKind,
	); err != nil {
		return nil, err
	}
	if p.quic, err = newPolicyKind(
		"desync.rules", rules.QUIC, translator, &p.base.desync, &config.QUICRuleKind,
	); err != nil {
		return nil, err
	}
	if p.udp, err = newPolicyKind(
		"desync.rules", rules.UDP, translator, &p.base.desync, &config.UDPRuleKind,
	); err != nil {
		return nil, err
	}
	return p, nil
}

// newPolicyKind returns the policyKind of kind for rules, the rule array at
// path, over base.
func newPolicyKind[S, P any](
	path string,
	rules []config.Rule[P],
	translator *nat64.Translator,
	base *S,
	kind *config.RuleKind[S, P],
) (policyKind[S, P], error) {
	set, err := rule.NewSet(path, rules, translator)
	if err != nil {
		return policyKind[S, P]{}, err
	}
	return policyKind[S, P]{name: kind.Name, set: set, base: base, kind: kind}, nil
}

// DNSFor returns the DNS options to look name, a domain name, up with, those
// of the dns rules it matches over the base's, and the IP families to look
// it up for. The families are the ip-families of the connection rules that
// name alone matches, else the base's. When the translator synthesizes, an
// ip-families with ipv6 asks for ipv4 too: the translator synthesizes NAT64
// addresses from A records for a name without AAAA records, as a client
// does on an IPv6-only network (RFC 8305, section 7; RFC 6147, section 5.1).
func (p *Policy) DNSFor(
	logger zerolog.Logger,
	name string,
) (*config.DNSOptions, config.IPFamily) {
	// Only a domain name is looked up, and rules match it by name alone.
	if _, isIP := ipLiteral(name); isIP {
		name = ""
	}
	dns, _ := p.dns.settingsFor(logger, "", name, nil)

	conn, _ := p.conn.settingsFor(zerolog.Nop(), "", name, nil)
	families := conn.IPFamilies
	if p.synthesizes && families.Has(config.IPFamilyIPv6) {
		families |= config.IPFamilyIPv4
	}
	return dns, families
}

// ConnFor returns the connection settings for a destination given by its
// name, its addresses, or both.
func (p *Policy) ConnFor(
	logger zerolog.Logger,
	name string,
	addrs []netip.Addr,
) *config.ConnOptions {
	settings, _ := p.conn.settingsFor(logger, "", name, addrs)
	return settings
}

// TLSFor returns the desync options of a TLS flow to a destination, of which
// the tls-* and common options apply. Domain rules are matched against sni,
// the server name of the handshake, when it is a domain name, else against
// name.
func (p *Policy) TLSFor(
	logger zerolog.Logger,
	sni, name string,
	addrs []netip.Addr,
) *config.DesyncOptions {
	settings, _ := p.tls.settingsFor(logger, sni, name, addrs)
	return settings
}

// QUICFor returns the desync options of a QUIC flow to a destination, of
// which the quic-* and common options apply, matching sni and name as TLSFor
// does.
func (p *Policy) QUICFor(
	logger zerolog.Logger,
	sni, name string,
	addrs []netip.Addr,
) *config.DesyncOptions {
	settings, _ := p.quic.settingsFor(logger, sni, name, addrs)
	return settings
}

// UDPFor returns the desync options of a UDP flow that is not QUIC to a
// destination given by its name, its addresses, or both, of which the udp-*
// and fake-ttl options apply.
func (p *Policy) UDPFor(
	logger zerolog.Logger,
	name string,
	addrs []netip.Addr,
) *config.DesyncOptions {
	settings, _ := p.udp.settingsFor(logger, "", name, addrs)
	return settings
}

// The ways a rule can match a destination, as logged.
const (
	byDomain = "domain"
	bySNI    = "sni"
	byAddr   = "addr"
)

// target is a destination as the rules match it.
type target struct {
	// sni and name are the destination as given.
	sni, name string
	// domain is what domain rules match, and by how: bySNI or byDomain.
	domain, by string
	addrs      []netip.Addr
}

// newTarget returns the target of a destination. Domain rules are matched
// against sni when it is a domain name, else against name; address rules
// against addrs. A name that is an IP literal without a zone is not a
// domain name; it is the address when addrs is empty.
func newTarget(sni, name string, addrs []netip.Addr) target {
	t := target{sni: sni, name: name, domain: name, by: byDomain, addrs: addrs}
	if ip, ok := ipLiteral(name); ok {
		if len(addrs) == 0 {
			t.addrs = []netip.Addr{ip.Unmap()}
		}
		t.domain = ""
	}
	if _, isIP := ipLiteral(sni); sni != "" && !isIP {
		t.domain, t.by = sni, bySNI
	}
	return t
}

// settingsFor returns the settings of k for a destination, which it logs at
// trace level, and whether a rule matches it; the base when none does.
func (k *policyKind[S, P]) settingsFor(
	logger zerolog.Logger,
	sni, name string,
	addrs []netip.Addr,
) (*S, bool) {
	t := newTarget(sni, name, addrs)
	matches := k.set.Match(t.domain, t.addrs)
	if len(matches) == 0 {
		return k.base, false
	}
	rules := matchedRules(matches)
	merged := k.kind.Merge(k.base, rules)
	if logger.GetLevel() == zerolog.TraceLevel {
		k.logMatch(logger, t, matches, &merged, k.kind.Sources(rules))
	}
	return &merged, true
}

// matchedRules returns the rules of matches.
func matchedRules[P any](matches []rule.Match[P]) []*config.Rule[P] {
	rules := make([]*config.Rule[P], len(matches))
	for i, m := range matches {
		rules[i] = m.Rule
	}
	return rules
}

// ipLiteral parses s as an IP address without a zone.
func ipLiteral(s string) (netip.Addr, bool) {
	ip, err := netip.ParseAddr(s)
	return ip, err == nil && ip.Zone() == ""
}

// matchSummary is the trace line of the rules that match a destination.
type matchSummary struct {
	Kind   string `json:"kind"`
	Target struct {
		Name  string   `json:"name"`
		SNI   string   `json:"sni"`
		Addrs []string `json:"addrs"`
	} `json:"target"`
	// Rules are the matched rules in the order they apply.
	Rules    []matchedRule            `json:"rules"`
	Settings map[string]settingSource `json:"settings"`
}

// matchedRule is a rule of a matchSummary.
type matchedRule struct {
	Rule    string `json:"rule"`
	Name    string `json:"name"`
	By      string `json:"by"`
	Pattern string `json:"pattern"`
}

// settingSource is an option of a matchSummary: its value, in the form of
// the settings' JSON, and the origin of the rule it comes from, or "base".
type settingSource struct {
	Value json.RawMessage `json:"value"`
	From  string          `json:"from"`
}

// logMatch logs the rules of k that match the destination t, and the
// options of the kind in the settings that they merge into, whose values
// come from the rules that from gives (see config.RuleKind.Sources).
func (k *policyKind[S, P]) logMatch(
	logger zerolog.Logger,
	t target,
	matches []rule.Match[P],
	merged *S,
	from map[string]int,
) {
	summary := matchSummary{Kind: k.name}
	summary.Target.Name, summary.Target.SNI = t.name, t.sni
	summary.Target.Addrs = make([]string, len(t.addrs))
	for i, a := range t.addrs {
		summary.Target.Addrs[i] = a.String()
	}
	summary.Rules = make([]matchedRule, len(matches))
	for i, m := range matches {
		by := byAddr
		if m.ByName {
			by = t.by
		}
		summary.Rules[i] = matchedRule{
			Rule: m.Rule.Origin, Name: m.Rule.Name, By: by, Pattern: m.Pattern,
		}
	}
	raw, err := json.Marshal(merged)
	if err != nil {
		logger.Trace().Err(err).Msg("match")
		return
	}
	var values map[string]json.RawMessage
	if err := json.Unmarshal(raw, &values); err != nil {
		logger.Trace().Err(err).Msg("match")
		return
	}
	summary.Settings = make(map[string]settingSource, len(k.kind.Keys))
	for _, key := range k.kind.Keys {
		source := settingSource{Value: values[key], From: "base"}
		if i, ok := from[key]; ok {
			source.From = matches[i].Rule.Origin
		}
		summary.Settings[key] = source
	}

	raw, err = json.Marshal(summary)
	if err != nil {
		logger.Trace().Err(err).Msg("match")
		return
	}
	logger.Trace().RawJSON("summary", raw).Msg("match")
}
