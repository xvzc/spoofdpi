package config

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
)

// KindRule is one entry of a rule array, such as [[desync.tls.rules]]: the
// settings S that apply, in place of the section's own, to the traffic it
// matches.
type KindRule[S any] struct {
	Name     string    `json:"name"`
	Priority uint16    `json:"priority"`
	Match    RuleMatch `json:"match"`
	// Settings is pre-filled from the base config and overlaid with the
	// rule's own keys, so a key the rule leaves unset is inherited.
	Settings S `json:"settings"`
	// set holds the dotted path, relative to the rule, such as "safe-sni"
	// or "fake-ttl.min", of every option that the rule's own TOML sets. A
	// deprecated name counts under its new name.
	set map[string]bool
}

// IsSet reports whether the rule's own TOML sets the option at the dotted
// path key, relative to the rule (such as "safe-sni"), or any option below
// it, as Config.IsSet does.
func (r *KindRule[S]) IsSet(key string) bool {
	return r != nil && hasKeyPath(r.set, key)
}

// RuleMatch is what a KindRule matches: domain patterns, and address prefixes
// in the canonical form of CanonicalCIDR.
type RuleMatch struct {
	Domains []string       `json:"domains,omitempty"`
	CIDRs   []netip.Prefix `json:"cidrs,omitempty"`
}

// ConnSettings are the settings of a [[connection.rules]] entry.
type ConnSettings struct {
	Conn ConnOptions `json:"connection"`
	// IPv6 is the rule's own ipv6, else the global one.
	IPv6 bool `json:"ipv6"`
	// IPv4Only is true when the rule itself sets ipv6 = false.
	IPv4Only bool `json:"ipv4-only"`
}

// TLSSettings are the settings of a [[desync.tls.rules]] entry.
type TLSSettings struct {
	TLS     HTTPSOptions   `json:"tls"`
	FakeTTL FakeTTLOptions `json:"fake-ttl"`
	SafeSNI string         `json:"safe-sni"`
}

// QUICSettings are the settings of a [[desync.quic.rules]] entry.
type QUICSettings struct {
	QUIC    QUICOptions    `json:"quic"`
	FakeTTL FakeTTLOptions `json:"fake-ttl"`
	SafeSNI string         `json:"safe-sni"`
}

// UDPSettings are the settings of a [[desync.udp.rules]] entry. UDP fakes
// carry no server name, so there is no safe-sni.
type UDPSettings struct {
	UDP     UDPOptions     `json:"udp"`
	FakeTTL FakeTTLOptions `json:"fake-ttl"`
}

// RuleSets holds the rules of each kind, in the order of the TOML. A
// [[dns.rules]] entry takes the DNSOptions as they are.
type RuleSets struct {
	DNS  []KindRule[DNSOptions]
	Conn []KindRule[ConnSettings]
	TLS  []KindRule[TLSSettings]
	QUIC []KindRule[QUICSettings]
	UDP  []KindRule[UDPSettings]
}

// The TOML paths of the rule arrays.
const (
	dnsRulesPath  = "dns.rules"
	connRulesPath = "connection.rules"
	tlsRulesPath  = "desync.tls.rules"
	quicRulesPath = "desync.quic.rules"
	udpRulesPath  = "desync.udp.rules"
)

// ruleArrayPaths lists the TOML paths of the rule arrays.
var ruleArrayPaths = []string{
	dnsRulesPath, connRulesPath, tlsRulesPath, quicRulesPath, udpRulesPath,
}

// The keys each kind of rule takes besides name, priority and match,
// deprecated names included.
var (
	dnsRuleKeys  = []string{"mode", "addr", "https-url", "timeout", "qtype", "cache"}
	connRuleKeys = []string{"tcp-timeout", "udp-idle-timeout", "ipv6"}
	tlsRuleKeys  = []string{
		"disorder", "fake-preflight", "fake-stutter", "fake-preflight-data",
		"fake-seq-offset", "fake-ack-offset", "fake-bad-md5sig", "syn-ack-timeout",
		"split-mode", "skip", "custom-split", "fake-ttl", "safe-sni",
		"fake-count", "fake-packet", "custom-segments", "chunk-size",
	}
	quicRuleKeys = []string{"skip", "mode", "fake-preflight", "fake-ttl", "safe-sni"}
	udpRuleKeys  = []string{
		"skip", "fake-preflight", "fake-preflight-data", "fake-ttl",
		"fake-count", "fake-packet",
	}
	fakeTTLKeys = []string{"default", "offset", "min", "max"}
)

// BaseConn returns the connection settings of the base config.
func (rc *RuntimeConfig) BaseConn() ConnSettings {
	return ConnSettings{Conn: rc.Conn, IPv6: rc.IPv6, IPv4Only: false}
}

// BaseTLS returns the TLS desync settings of the base config.
func (rc *RuntimeConfig) BaseTLS() TLSSettings {
	return TLSSettings{
		TLS:     rc.Desync.TLS,
		FakeTTL: rc.Desync.FakeTTL,
		SafeSNI: rc.Desync.SafeSNI,
	}
}

// BaseQUIC returns the QUIC desync settings of the base config.
func (rc *RuntimeConfig) BaseQUIC() QUICSettings {
	return QUICSettings{
		QUIC:    rc.Desync.QUIC,
		FakeTTL: rc.Desync.FakeTTL,
		SafeSNI: rc.Desync.SafeSNI,
	}
}

// BaseUDP returns the UDP desync settings of the base config.
func (rc *RuntimeConfig) BaseUDP() UDPSettings {
	return UDPSettings{UDP: rc.Desync.UDP, FakeTTL: rc.Desync.FakeTTL}
}

// ruleKind describes one kind of rule: where its array is, which keys it
// takes, and how its keys overlay the settings inherited from the base.
type ruleKind[S any] struct {
	path  string   // the TOML path of the array, such as "desync.tls.rules"
	keys  []string // the keys allowed besides name, priority and match
	cidrs bool     // whether match may have cidrs
	base  S
	apply func(s *S, m map[string]any) error
}

// resolveRuleSets resolves the raw rule arrays, keyed by their TOML path,
// on top of the finalized base config.
func resolveRuleSets(
	raw map[string][]map[string]any,
	base *RuntimeConfig,
) (RuleSets, error) {
	// skip is not inherited, as for [[rules]] (see resolveRules): a global
	// skip = true leaves unmatched traffic alone without turning the rules
	// into no-ops.
	tls, quic, udp := base.BaseTLS(), base.BaseQUIC(), base.BaseUDP()
	tls.TLS.Skip, quic.QUIC.Skip, udp.UDP.Skip = false, false, false

	var sets RuleSets
	var err error
	if sets.DNS, err = resolveKindRules(ruleKind[DNSOptions]{
		path: dnsRulesPath, keys: dnsRuleKeys, cidrs: false, base: base.DNS,
		apply: applyDNSRule,
	}, raw[dnsRulesPath]); err != nil {
		return RuleSets{}, err
	}
	if sets.Conn, err = resolveKindRules(ruleKind[ConnSettings]{
		path: connRulesPath, keys: connRuleKeys, cidrs: true, base: base.BaseConn(),
		apply: applyConnRule,
	}, raw[connRulesPath]); err != nil {
		return RuleSets{}, err
	}
	if sets.TLS, err = resolveKindRules(ruleKind[TLSSettings]{
		path: tlsRulesPath, keys: tlsRuleKeys, cidrs: true, base: tls,
		apply: func(s *TLSSettings, m map[string]any) error {
			return applyDesyncRule(s.TLS.UnmarshalTOML, &s.FakeTTL, &s.SafeSNI, m)
		},
	}, raw[tlsRulesPath]); err != nil {
		return RuleSets{}, err
	}
	if sets.QUIC, err = resolveKindRules(ruleKind[QUICSettings]{
		path: quicRulesPath, keys: quicRuleKeys, cidrs: true, base: quic,
		apply: func(s *QUICSettings, m map[string]any) error {
			return applyDesyncRule(s.QUIC.UnmarshalTOML, &s.FakeTTL, &s.SafeSNI, m)
		},
	}, raw[quicRulesPath]); err != nil {
		return RuleSets{}, err
	}
	if sets.UDP, err = resolveKindRules(ruleKind[UDPSettings]{
		path: udpRulesPath, keys: udpRuleKeys, cidrs: true, base: udp,
		apply: func(s *UDPSettings, m map[string]any) error {
			return applyDesyncRule(s.UDP.UnmarshalTOML, &s.FakeTTL, nil, m)
		},
	}, raw[udpRulesPath]); err != nil {
		return RuleSets{}, err
	}
	return sets, nil
}

// kindRuleLabel names entry i of the rule array at path in errors and
// warnings, such as "desync.tls.rules[0]".
func kindRuleLabel(path string, i int) string {
	return fmt.Sprintf("%s[%d]", path, i)
}

// resolveKindRules resolves the raw entries of one kind's rule array. Each
// rule's settings start from k.base and are overlaid with the rule's own
// keys; the warnings this adds are prefixed with the rule's label.
func resolveKindRules[S any](
	k ruleKind[S],
	raw []map[string]any,
) ([]KindRule[S], error) {
	rules := make([]KindRule[S], 0, len(raw))
	for i, item := range raw {
		label := kindRuleLabel(k.path, i)
		r, err := k.resolve(label, item)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", label, err)
		}
		rules = append(rules, r)
	}
	return rules, nil
}

func (k ruleKind[S]) resolve(label string, item map[string]any) (KindRule[S], error) {
	r := KindRule[S]{
		Name:     "",
		Priority: 0,
		Match:    RuleMatch{},
		Settings: k.base,
		set:      nil,
	}
	if err := k.checkKeys(item); err != nil {
		return r, err
	}

	var err error
	if p := findFrom(item, "name", parseStringFn(nil), &err); isOk(p, err) {
		r.Name = *p
	}
	if p := findFrom(
		item,
		"priority",
		parseIntFn[uint16](checkUint16),
		&err,
	); isOk(
		p,
		err,
	) {
		r.Priority = *p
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

	if err := scopeWarnings(
		label,
		func() error { return k.apply(&r.Settings, item) },
	); err != nil {
		return r, err
	}
	r.set = k.keyPaths(item)
	return r, nil
}

// checkKeys returns an error for a key that this kind of rule does not
// take, in item or in its match and fake-ttl tables.
func (k ruleKind[S]) checkKeys(item map[string]any) error {
	for _, key := range slices.Sorted(maps.Keys(item)) {
		switch {
		case key == "name" || key == "priority":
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
		case key == "ipv6" && k.path != connRulesPath:
			return fmt.Errorf("'ipv6' is not allowed here; set it in [[%s]]", connRulesPath)
		case !slices.Contains(k.keys, key):
			return fmt.Errorf("unknown key '%s'", key)
		case key == "fake-ttl":
			if err := checkTableKeys(key, item[key], fakeTTLKeys); err != nil {
				return err
			}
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

// keyPaths returns the rule-relative path of every option that item sets.
// A deprecated name gives its new path, or none when it sets no option (see
// legacyKeyPaths).
func (k ruleKind[S]) keyPaths(item map[string]any) map[string]bool {
	section := strings.TrimSuffix(k.path, "rules")
	paths := map[string]bool{}
	for key, v := range item {
		switch key {
		case "name", "priority", "match":
			continue
		}
		if newPath, renamed := legacyKeyPaths[section+key]; renamed {
			if newPath != "" {
				paths[strings.TrimPrefix(newPath, section)] = true
			}
			continue
		}
		if sub, isTable := v.(map[string]any); isTable {
			for subKey := range sub {
				paths[key+"."+subKey] = true
			}
			continue
		}
		paths[key] = true
	}
	return paths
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

// applyDNSRule overlays a [[dns.rules]] entry m on s. A dns rule takes no
// ipv6, so the 'qtype' warning points to [[connection.rules]] instead.
func applyDNSRule(s *DNSOptions, m map[string]any) error {
	if _, ok := m["qtype"]; ok {
		warnQTypeDeprecated("[[" + connRulesPath + "]]")
		m = maps.Clone(m)
		delete(m, "qtype")
	}
	return s.UnmarshalTOML(m)
}

// applyConnRule overlays a [[connection.rules]] entry m on s.
func applyConnRule(s *ConnSettings, m map[string]any) (err error) {
	if err = s.Conn.UnmarshalTOML(m); err != nil {
		return err
	}
	if p := findFrom(m, "ipv6", parseBoolFn(), &err); isOk(p, err) {
		s.IPv6 = *p
		s.IPv4Only = !*p
	}
	return err
}

// applyDesyncRule overlays a desync rule entry m: its section's keys with
// unmarshal, then its fake-ttl table on fakeTTL and its safe-sni on safeSNI,
// which is nil for a kind without safe-sni.
func applyDesyncRule(
	unmarshal func(any) error,
	fakeTTL *FakeTTLOptions,
	safeSNI *string,
	m map[string]any,
) (err error) {
	if err = unmarshal(m); err != nil {
		return err
	}
	if v, ok := m["fake-ttl"]; ok {
		if err = fakeTTL.UnmarshalTOML(v); err != nil {
			return fmt.Errorf("fake-ttl: %w", err)
		}
	}
	if safeSNI == nil {
		return nil
	}
	if p := findFrom(m, "safe-sni", parseStringFn(CheckHostname), &err); isOk(p, err) {
		*safeSNI = *p
	}
	return err
}
