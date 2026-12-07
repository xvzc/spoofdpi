package config

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
)

// Rule is one entry of a rule array, such as [[desync.rules]]: the
// settings S that apply, in place of the section's own, to the traffic it
// matches.
type Rule[S any] struct {
	Name     string    `json:"name"`
	Priority uint16    `json:"priority"`
	Match    RuleMatch `json:"match"`
	// Settings is pre-filled from the base config and overlaid with the
	// rule's own keys, so a key the rule leaves unset is inherited.
	Settings S `json:"settings"`
	// set holds the key, such as "safe-sni" or "tls-split", of every option
	// that the rule's own TOML sets.
	set map[string]bool
}

// IsSet reports whether the rule's own TOML sets the option key, such as
// "safe-sni".
func (r *Rule[S]) IsSet(key string) bool {
	return r != nil && r.set[key]
}

// RuleMatch is what a Rule matches: domain patterns, and address prefixes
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

// TLSSettings are the settings of a [[desync.rules]] entry for TLS flows.
type TLSSettings struct {
	TLS     HTTPSOptions   `json:"tls"`
	FakeTTL FakeTTLOptions `json:"fake-ttl"`
	SafeSNI string         `json:"safe-sni"`
}

// QUICSettings are the settings of a [[desync.rules]] entry for QUIC flows.
type QUICSettings struct {
	QUIC    QUICOptions    `json:"quic"`
	FakeTTL FakeTTLOptions `json:"fake-ttl"`
	SafeSNI string         `json:"safe-sni"`
}

// UDPSettings are the settings of a [[desync.rules]] entry for UDP flows that
// are not QUIC. UDP fakes carry no server name, so there is no safe-sni.
type UDPSettings struct {
	UDP     UDPOptions     `json:"udp"`
	FakeTTL FakeTTLOptions `json:"fake-ttl"`
}

// RuleSets holds the rules of each kind, in the order of the TOML. A
// [[dns.rules]] entry takes the DNSOptions as they are. TLS, QUIC and UDP
// hold the [[desync.rules]] entries that apply to the flows of their kind
// (see desyncRuleKind), so one entry can be in several of them.
type RuleSets struct {
	DNS  []Rule[DNSOptions]
	Conn []Rule[ConnSettings]
	TLS  []Rule[TLSSettings]
	QUIC []Rule[QUICSettings]
	UDP  []Rule[UDPSettings]
}

// The TOML paths of the rule arrays.
const (
	dnsRulesPath    = "dns.rules"
	connRulesPath   = "connection.rules"
	desyncRulesPath = "desync.rules"
)

// ruleArrayPaths lists the TOML paths of the rule arrays.
var ruleArrayPaths = []string{dnsRulesPath, connRulesPath, desyncRulesPath}

// The keys each kind of rule takes besides name, priority and match.
var (
	dnsRuleKeys  = []string{"mode", "addr", "https-url", "timeout"}
	connRuleKeys = []string{"tcp-timeout", "udp-idle-timeout", "ipv6"}
	// desyncKeys are the options of the [desync] table, which a
	// [[desync.rules]] entry takes too.
	desyncKeys = []string{
		"safe-sni",
		"fake-ttl-default", "fake-ttl-offset", "fake-ttl-min", "fake-ttl-max",
		"tls-skip", "tls-split", "tls-split-disorder", "tls-fake-preflight",
		"tls-fake-preflight-data", "tls-fake-stutter", "tls-fake-seq-offset",
		"tls-fake-ack-offset", "tls-fake-bad-md5sig", "tls-syn-ack-timeout",
		"quic-skip", "quic-mode", "quic-fake-preflight",
		"udp-skip", "udp-fake-preflight", "udp-fake-preflight-data",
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
// takes, which of its entries apply, and how their keys overlay the
// settings inherited from the base.
type ruleKind[S any] struct {
	path  string   // the TOML path of the array, such as "desync.rules"
	keys  []string // the keys allowed besides name, priority and match
	cidrs bool     // whether match may have cidrs
	// takes reports whether the entry m is a rule of this kind; nil takes
	// every entry.
	takes func(m map[string]any) bool
	base  S
	apply func(s *S, m map[string]any) error
}

// resolveRuleSets resolves the raw rule arrays, keyed by their TOML path,
// on top of the finalized base config.
func resolveRuleSets(
	raw map[string][]map[string]any,
	base *RuntimeConfig,
) (RuleSets, error) {
	var sets RuleSets
	var err error
	if sets.DNS, err = resolveKindRules(ruleKind[DNSOptions]{
		path: dnsRulesPath, keys: dnsRuleKeys, cidrs: false, takes: nil, base: base.DNS,
		apply: func(s *DNSOptions, m map[string]any) error { return s.UnmarshalTOML(m) },
	}, raw[dnsRulesPath]); err != nil {
		return RuleSets{}, err
	}
	if sets.Conn, err = resolveKindRules(ruleKind[ConnSettings]{
		path: connRulesPath, keys: connRuleKeys, cidrs: true, takes: nil,
		base: base.BaseConn(), apply: applyConnRule,
	}, raw[connRulesPath]); err != nil {
		return RuleSets{}, err
	}
	desync := raw[desyncRulesPath]
	if sets.TLS, err = resolveKindRules(desyncRuleKind(
		base.BaseTLS(),
		func(s *TLSSettings) *bool { return &s.TLS.Skip },
		func(s *TLSSettings, m map[string]any) error {
			return applyDesyncRule(m, s.TLS.UnmarshalTOML, &s.FakeTTL, &s.SafeSNI)
		},
		tlsKeyPrefix, true,
	), desync); err != nil {
		return RuleSets{}, err
	}
	if sets.QUIC, err = resolveKindRules(desyncRuleKind(
		base.BaseQUIC(),
		func(s *QUICSettings) *bool { return &s.QUIC.Skip },
		func(s *QUICSettings, m map[string]any) error {
			return applyDesyncRule(m, s.QUIC.UnmarshalTOML, &s.FakeTTL, &s.SafeSNI)
		},
		quicKeyPrefix, true,
	), desync); err != nil {
		return RuleSets{}, err
	}
	if sets.UDP, err = resolveKindRules(desyncRuleKind(
		base.BaseUDP(),
		func(s *UDPSettings) *bool { return &s.UDP.Skip },
		func(s *UDPSettings, m map[string]any) error {
			return applyDesyncRule(m, s.UDP.UnmarshalTOML, &s.FakeTTL, nil)
		},
		udpKeyPrefix, false,
	), desync); err != nil {
		return RuleSets{}, err
	}
	for i, item := range desync {
		if !slices.ContainsFunc(desyncKeys, func(key string) bool {
			_, ok := item[key]
			return ok
		}) {
			return RuleSets{}, fmt.Errorf(
				"%s: sets no desync option", kindRuleLabel(desyncRulesPath, i),
			)
		}
	}
	return sets, nil
}

// desyncRuleKind returns the kind of the [[desync.rules]] entries that apply
// to one kind of flow, whose keys start with prefix. An entry applies when it
// sets one of those keys or a common key: a fake-ttl key, or safe-sni when
// hasSafeSNI. apply overlays the entry's keys on the settings, taking only
// those of this kind and the common keys.
//
// The skip of base, which skip points to, is not inherited by an entry that
// sets a key of this kind: a global skip = true leaves unmatched traffic
// alone without turning those rules into no-ops.
func desyncRuleKind[S any](
	base S,
	skip func(s *S) *bool,
	apply func(s *S, m map[string]any) error,
	prefix string,
	hasSafeSNI bool,
) ruleKind[S] {
	return ruleKind[S]{
		path:  desyncRulesPath,
		keys:  desyncKeys,
		cidrs: true,
		takes: func(m map[string]any) bool {
			_, setsSafeSNI := m["safe-sni"]
			return setsKeyWithPrefix(m, prefix) ||
				setsKeyWithPrefix(m, fakeTTLKeyPrefix) ||
				(hasSafeSNI && setsSafeSNI)
		},
		base: base,
		apply: func(s *S, m map[string]any) error {
			if setsKeyWithPrefix(m, prefix) {
				*skip(s) = false
			}
			return apply(s, m)
		},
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

// resolveKindRules resolves the raw entries of one kind's rule array, and
// returns those that k takes. Each rule's settings start from k.base and are
// overlaid with the rule's own keys. Every entry is checked, whether k takes
// it or not.
func resolveKindRules[S any](
	k ruleKind[S],
	raw []map[string]any,
) ([]Rule[S], error) {
	rules := make([]Rule[S], 0, len(raw))
	for i, item := range raw {
		label := kindRuleLabel(k.path, i)
		r, err := k.resolve(item)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", label, err)
		}
		if k.takes == nil || k.takes(item) {
			rules = append(rules, r)
		}
	}
	return rules, nil
}

func (k ruleKind[S]) resolve(item map[string]any) (Rule[S], error) {
	r := Rule[S]{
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

	if err := k.apply(&r.Settings, item); err != nil {
		return r, err
	}
	r.set = k.keyPaths(item)
	return r, nil
}

// checkKeys returns an error for a key that this kind of rule does not
// take, in item or in its match table.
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

// keyPaths returns the key of every option that item sets.
func (k ruleKind[S]) keyPaths(item map[string]any) map[string]bool {
	paths := map[string]bool{}
	for key := range item {
		switch key {
		case "name", "priority", "match":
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

// applyDesyncRule overlays a [[desync.rules]] entry m: the keys of its
// kind with unmarshal, then its fake-ttl keys on fakeTTL and its safe-sni on
// safeSNI, which is nil for a kind without safe-sni. A rule that sets
// fake-ttl-min or fake-ttl-max must leave min <= max; the base's own range is
// checked by Validate.
func applyDesyncRule(
	m map[string]any,
	unmarshal func(any) error,
	fakeTTL *FakeTTLOptions,
	safeSNI *string,
) (err error) {
	if err = unmarshal(m); err != nil {
		return err
	}
	if err = fakeTTL.UnmarshalTOML(m); err != nil {
		return err
	}
	_, setsMin := m["fake-ttl-min"]
	_, setsMax := m["fake-ttl-max"]
	if setsMin || setsMax {
		if err = checkFakeTTLRange(*fakeTTL); err != nil {
			return err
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
