package config

import (
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// Rule is one entry of a rule array, such as [[desync.rules]]: the options
// that it sets, in place of the section's own, for the traffic it matches.
// Every rule that matches a flow applies, from the least specific to the
// most specific (see RuleOptions.Merge).
type Rule[S any] struct {
	Name string `json:"name"`
	// Origin names the rule in errors and in the trace log, such as
	// "desync.rules[0]".
	Origin string    `json:"origin"`
	Match  RuleMatch `json:"match"`
	// Settings holds the values of the options that the rule sets. Only the
	// options in Keys are read; the other fields hold the base's values as
	// they were when the rule was resolved.
	Settings S `json:"settings"`
	// Keys holds the key, such as "safe-sni" or "tls-split", of every option
	// that the rule's own TOML sets. Only those apply when the rule matches.
	Keys map[string]bool `json:"-"`
}

// IsSet reports whether the rule's own TOML sets the option key, such as
// "safe-sni".
func (r *Rule[S]) IsSet(key string) bool {
	return r != nil && r.Keys[key]
}

// setsKeyWithPrefix reports whether the rule's own TOML sets an option whose
// key starts with prefix.
func (r *Rule[S]) setsKeyWithPrefix(prefix string) bool {
	for key := range r.Keys {
		if strings.HasPrefix(key, prefix) {
			return true
		}
	}
	return false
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

// RuleSets holds the rules of each kind, in the order of the TOML. A
// [[dns.rules]] entry takes the DNSOptions as they are. TLS, QUIC and UDP
// hold the [[desync.rules]] entries that apply to the flows of their kind
// (see desyncRuleKind), so one entry can be in several of them. Each of
// those rules overlays only the keys of its kind, and the common keys, on
// the base DesyncOptions.
type RuleSets struct {
	DNS  []Rule[DNSOptions]
	Conn []Rule[ConnSettings]
	TLS  []Rule[DesyncOptions]
	QUIC []Rule[DesyncOptions]
	UDP  []Rule[DesyncOptions]
}

// The TOML paths of the rule arrays.
const (
	dnsRulesPath    = "dns.rules"
	connRulesPath   = "connection.rules"
	desyncRulesPath = "desync.rules"
)

// ruleArrayPaths lists the TOML paths of the rule arrays.
var ruleArrayPaths = []string{dnsRulesPath, connRulesPath, desyncRulesPath}

// The keys each kind of rule takes besides name and match.
var (
	dnsRuleKeys  = ruleOptionKeys(DNSRuleOptions.Options)
	connRuleKeys = ruleOptionKeys(ConnRuleOptions.Options)
	// desyncKeys are the options of the [desync] table, which a
	// [[desync.rules]] entry takes too.
	desyncKeys = ruleOptionKeys(
		TLSRuleOptions.Options, QUICRuleOptions.Options, UDPRuleOptions.Options,
	)
)

// The prefixes of the desync keys of each kind of flow, and of the fake-ttl
// keys, which are common to every kind, as is safe-sni.
const (
	tlsKeyPrefix     = "tls-"
	quicKeyPrefix    = "quic-"
	udpKeyPrefix     = "udp-"
	fakeTTLKeyPrefix = "fake-ttl-"
)

// RuleOption is an option that a rule of settings S can set.
type RuleOption[S any] struct {
	Key string
	// Copy sets the option of dst to its value in src.
	Copy func(dst, src *S)
	// Value returns the option's value in s, in the form the trace log
	// shows.
	Value func(s *S) any
}

// ruleOption returns the option key of the field that field points to.
func ruleOption[S, T any](key string, field func(s *S) *T) RuleOption[S] {
	return shownRuleOption(key, field, func(v T) any { return v })
}

// shownRuleOption returns the option key of the field that field points to,
// whose value show turns into the form the trace log shows.
func shownRuleOption[S, T any](
	key string,
	field func(s *S) *T,
	show func(v T) any,
) RuleOption[S] {
	return RuleOption[S]{
		Key:   key,
		Copy:  func(dst, src *S) { *field(dst) = *field(src) },
		Value: func(s *S) any { return show(*field(s)) },
	}
}

// RuleOptions are the options that the rules of one kind of flow, or of the
// DNS lookups, apply: the kind's own and the common options that apply to
// it.
type RuleOptions[S any] struct {
	Options []RuleOption[S]
	// prefix starts the keys of the kind's own options, such as "tls-", and
	// skipKey is its skip option, which skip points to. They are empty for
	// a kind without a skip option.
	prefix  string
	skipKey string
	skip    func(s *S) *bool
}

// Merge returns base with the options that each of rules sets applied over
// it in order, so that of several rules that set an option, the last one
// wins. It also returns, for each of o.Options, the index in rules of the
// rule that its value comes from, or -1 for base.
//
// The skip option of the kind, such as tls-skip, is the exception: when a
// rule sets an option of the kind and none sets the skip, the skip is off
// rather than base's, so that a global skip = true leaves the unmatched
// traffic alone without turning those rules into no-ops. Its value then
// comes from the last rule that sets an option of the kind.
func (o *RuleOptions[S]) Merge(base *S, rules []*Rule[S]) (S, []int) {
	merged := *base
	from := make([]int, len(o.Options))
	for i := range from {
		from[i] = -1
	}
	setsSkip, setsKind := false, -1
	for i, r := range rules {
		for j, opt := range o.Options {
			if r.IsSet(opt.Key) {
				opt.Copy(&merged, &r.Settings)
				from[j] = i
			}
		}
		if o.prefix != "" && r.setsKeyWithPrefix(o.prefix) {
			setsKind = i
			setsSkip = setsSkip || r.IsSet(o.skipKey)
		}
	}
	if setsKind >= 0 && !setsSkip {
		*o.skip(&merged) = false
		from[slices.IndexFunc(o.Options, func(opt RuleOption[S]) bool {
			return opt.Key == o.skipKey
		})] = setsKind
	}
	return merged, from
}

// ruleOptionKeys returns the keys of the options of lists, each once.
func ruleOptionKeys[S any](lists ...[]RuleOption[S]) []string {
	var keys []string
	for _, list := range lists {
		for _, opt := range list {
			if !slices.Contains(keys, opt.Key) {
				keys = append(keys, opt.Key)
			}
		}
	}
	return keys
}

// The options of each kind of rule.
var (
	DNSRuleOptions = RuleOptions[DNSOptions]{
		Options: []RuleOption[DNSOptions]{
			ruleOption("mode", func(s *DNSOptions) *DNSModeType { return &s.Mode }),
			shownRuleOption("addr", func(s *DNSOptions) *net.TCPAddr { return &s.Addr },
				func(v net.TCPAddr) any { return v.String() }),
			ruleOption("https-url", func(s *DNSOptions) *string { return &s.HTTPSURL }),
			shownRuleOption("timeout", func(s *DNSOptions) *time.Duration {
				return &s.Timeout
			}, showDuration),
		},
	}
	ConnRuleOptions = RuleOptions[ConnSettings]{
		Options: []RuleOption[ConnSettings]{
			shownRuleOption("tcp-timeout", func(s *ConnSettings) *time.Duration {
				return &s.Conn.TCPTimeout
			}, showDuration),
			shownRuleOption("udp-idle-timeout", func(s *ConnSettings) *time.Duration {
				return &s.Conn.UDPIdleTimeout
			}, showDuration),
			// ipv6 sets IPv4Only too.
			{
				Key: "ipv6",
				Copy: func(dst, src *ConnSettings) {
					dst.IPv6, dst.IPv4Only = src.IPv6, src.IPv4Only
				},
				Value: func(s *ConnSettings) any { return s.IPv6 },
			},
		},
	}
	TLSRuleOptions = RuleOptions[DesyncOptions]{
		Options: slices.Concat(
			safeSNIRuleOptions,
			fakeTTLRuleOptions,
			[]RuleOption[DesyncOptions]{
				ruleOption("tls-skip", func(s *DesyncOptions) *bool { return &s.TLSSkip }),
				shownRuleOption("tls-split", func(s *DesyncOptions) *TLSSplit {
					return &s.TLSSplit
				}, func(v TLSSplit) any { return v.String() }),
				ruleOption("tls-split-disorder", func(s *DesyncOptions) *bool {
					return &s.TLSSplitDisorder
				}),
				ruleOption("tls-fake-preflight", func(s *DesyncOptions) *uint8 {
					return &s.TLSFakePreflight
				}),
				shownRuleOption("tls-fake-preflight-data", func(s *DesyncOptions) *[]byte {
					return &s.TLSFakePreflightData
				}, showDataLen),
				ruleOption("tls-fake-stutter", func(s *DesyncOptions) *uint8 {
					return &s.TLSFakeStutter
				}),
				ruleOption("tls-fake-seq-offset", func(s *DesyncOptions) *int64 {
					return &s.TLSFakeSeqOffset
				}),
				ruleOption("tls-fake-ack-offset", func(s *DesyncOptions) *int64 {
					return &s.TLSFakeAckOffset
				}),
				ruleOption("tls-fake-bad-md5sig", func(s *DesyncOptions) *bool {
					return &s.TLSFakeBadMD5Sig
				}),
				shownRuleOption("tls-syn-ack-timeout", func(s *DesyncOptions) *time.Duration {
					return &s.TLSSynAckTimeout
				}, showDuration),
			},
		),
		prefix:  tlsKeyPrefix,
		skipKey: "tls-skip",
		skip:    func(s *DesyncOptions) *bool { return &s.TLSSkip },
	}
	QUICRuleOptions = RuleOptions[DesyncOptions]{
		Options: slices.Concat(
			safeSNIRuleOptions,
			fakeTTLRuleOptions,
			[]RuleOption[DesyncOptions]{
				ruleOption("quic-skip", func(s *DesyncOptions) *bool { return &s.QUICSkip }),
				ruleOption(
					"quic-mode",
					func(s *DesyncOptions) *QUICMode { return &s.QUICMode },
				),
				ruleOption("quic-fake-preflight", func(s *DesyncOptions) *uint8 {
					return &s.QUICFakePreflight
				}),
			},
		),
		prefix:  quicKeyPrefix,
		skipKey: "quic-skip",
		skip:    func(s *DesyncOptions) *bool { return &s.QUICSkip },
	}
	// UDPRuleOptions leave safe-sni out: no UDP fake carries a server name.
	UDPRuleOptions = RuleOptions[DesyncOptions]{
		Options: slices.Concat(fakeTTLRuleOptions, []RuleOption[DesyncOptions]{
			ruleOption("udp-skip", func(s *DesyncOptions) *bool { return &s.UDPSkip }),
			ruleOption("udp-fake-preflight", func(s *DesyncOptions) *uint8 {
				return &s.UDPFakePreflight
			}),
			shownRuleOption("udp-fake-preflight-data", func(s *DesyncOptions) *[]byte {
				return &s.UDPFakePreflightData
			}, showDataLen),
		}),
		prefix:  udpKeyPrefix,
		skipKey: "udp-skip",
		skip:    func(s *DesyncOptions) *bool { return &s.UDPSkip },
	}

	safeSNIRuleOptions = []RuleOption[DesyncOptions]{
		ruleOption("safe-sni", func(s *DesyncOptions) *string { return &s.SafeSNI }),
	}
	fakeTTLRuleOptions = []RuleOption[DesyncOptions]{
		ruleOption("fake-ttl-default", func(s *DesyncOptions) *uint8 {
			return &s.FakeTTLDefault
		}),
		ruleOption(
			"fake-ttl-offset",
			func(s *DesyncOptions) *int8 { return &s.FakeTTLOffset },
		),
		ruleOption("fake-ttl-min", func(s *DesyncOptions) *uint8 { return &s.FakeTTLMin }),
		ruleOption("fake-ttl-max", func(s *DesyncOptions) *uint8 { return &s.FakeTTLMax }),
	}
)

// showDuration shows a duration as String does, such as "10s".
func showDuration(v time.Duration) any { return v.String() }

// showDataLen shows fake preflight data as their length in bytes, as the raw
// bytes are noise in trace logs.
func showDataLen(v []byte) any { return len(v) }

// BaseConn returns the connection settings of the base config.
func (rc *RuntimeConfig) BaseConn() ConnSettings {
	return ConnSettings{Conn: rc.Conn, IPv6: rc.IPv6, IPv4Only: false}
}

// ruleKind describes one kind of rule: where its array is, which keys it
// takes, which of its entries apply, and how their keys overlay the
// settings inherited from the base.
type ruleKind[S any] struct {
	path  string   // the TOML path of the array, such as "desync.rules"
	keys  []string // the keys allowed besides name and match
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
		base.Desync,
		func(s *DesyncOptions) *bool { return &s.TLSSkip },
		func(s *DesyncOptions, m map[string]any) error {
			return applyDesyncRule(s, m, s.unmarshalTLS, true)
		},
		tlsKeyPrefix, true,
	), desync); err != nil {
		return RuleSets{}, err
	}
	if sets.QUIC, err = resolveKindRules(desyncRuleKind(
		base.Desync,
		func(s *DesyncOptions) *bool { return &s.QUICSkip },
		func(s *DesyncOptions, m map[string]any) error {
			return applyDesyncRule(s, m, s.unmarshalQUIC, true)
		},
		quicKeyPrefix, true,
	), desync); err != nil {
		return RuleSets{}, err
	}
	if sets.UDP, err = resolveKindRules(desyncRuleKind(
		base.Desync,
		func(s *DesyncOptions) *bool { return &s.UDPSkip },
		func(s *DesyncOptions, m map[string]any) error {
			return applyDesyncRule(s, m, s.unmarshalUDP, false)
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
		r.Origin = label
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
		Origin:   "",
		Match:    RuleMatch{},
		Settings: k.base,
		Keys:     nil,
	}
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

	if err := k.apply(&r.Settings, item); err != nil {
		return r, err
	}
	r.Keys = k.keyPaths(item)
	return r, nil
}

// checkKeys returns an error for a key that this kind of rule does not
// take, in item or in its match table.
func (k ruleKind[S]) checkKeys(item map[string]any) error {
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
		case "name", "match":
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

// applyDesyncRule overlays a [[desync.rules]] entry m on s: the keys of its
// kind with unmarshalKind, then its fake-ttl keys, and its safe-sni when
// hasSafeSNI. The keys of the other kinds are left to their own rules. A rule
// that sets fake-ttl-min or fake-ttl-max must leave min <= max; the base's
// own range is checked by Validate.
func applyDesyncRule(
	s *DesyncOptions,
	m map[string]any,
	unmarshalKind func(m map[string]any) error,
	hasSafeSNI bool,
) error {
	if err := unmarshalKind(m); err != nil {
		return err
	}
	if err := s.unmarshalFakeTTL(m); err != nil {
		return err
	}
	_, setsMin := m["fake-ttl-min"]
	_, setsMax := m["fake-ttl-max"]
	if setsMin || setsMax {
		if err := checkFakeTTLRange(s); err != nil {
			return err
		}
	}
	if !hasSafeSNI {
		return nil
	}
	return s.unmarshalSafeSNI(m)
}
