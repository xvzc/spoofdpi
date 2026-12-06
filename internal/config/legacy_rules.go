package config

import (
	"fmt"
	"strings"
)

// The options of a [[rules]] entry that each kind of rule takes, as a map
// from the dotted path in the [[rules]] entry to the path in a rule of that
// kind: the options under "desync.tls" become the tls rule's own keys, and
// "desync.fake-ttl" becomes its "fake-ttl" table.
var (
	legacyDNSPaths  = map[string]string{"dns": ""}
	legacyConnPaths = map[string]string{"connection": "", "ipv6": "ipv6"}
	legacyTLSPaths  = map[string]string{
		"desync.tls": "", "desync.fake-ttl": "fake-ttl", "desync.safe-sni": "safe-sni",
	}
	legacyQUICPaths = map[string]string{
		"desync.quic": "", "desync.fake-ttl": "fake-ttl", "desync.safe-sni": "safe-sni",
	}
	legacyUDPPaths = map[string]string{"desync.udp": "", "desync.fake-ttl": "fake-ttl"}
)

// rulesDeprecatedMsg is the warning that appendLegacyRules adds for any
// [[rules]] entry.
const rulesDeprecatedMsg = "'[[rules]]' is deprecated; each rule is read as " +
	"[[dns.rules]], [[connection.rules]], [[desync.tls.rules]], " +
	"[[desync.quic.rules]] and [[desync.udp.rules]]; move the settings there"

// appendLegacyRules adds a rule to sets for each kind whose options a
// [[rules]] entry sets, after the rules of that kind already there. Each
// added rule keeps the entry's name and priority, and its settings, as
// resolveRules resolved them on top of base. A dns rule is added only for
// an entry with domains, and it matches those alone, as [[dns.rules]] take
// no cidrs. An entry that sets no option adds no rule.
//
// TODO(deprecated): '[[rules]]' is read until 2.0.0. Remove this file with
// rulesFromMap, resolveRules and warnUDPFakesWithoutQUIC's per-rule check
// (load.go), legacyRule (types.go) and the migration notes in
// docs/user-guide/rules.md.
func appendLegacyRules(sets *RuleSets, rules []legacyRule, base *RuntimeConfig) error {
	if len(rules) == 0 {
		return nil
	}
	AddWarnMsg(rulesDeprecatedMsg)

	for i := range rules {
		r := &rules[i]
		// A rule without match, which validateLegacyRules reports, matches nothing.
		var match RuleMatch
		var err error
		if r.Match != nil {
			match, err = newRuleMatch(*r.Match)
		}
		if err != nil {
			return fmt.Errorf("rule %d: match: %w", i, err)
		}
		if set := legacyKindPaths(r.set, legacyDNSPaths); set != nil {
			// The record types follow the ipv6 of the connection rule, so a
			// dns rule takes those of the base config.
			dns := r.Config.DNS
			dns.QType = base.DNS.QType
			if len(match.Domains) > 0 {
				domains := RuleMatch{Domains: match.Domains, CIDRs: nil}
				sets.DNS = append(sets.DNS, legacyKindRule(r, domains, dns, set))
			}
		}
		if set := legacyKindPaths(r.set, legacyConnPaths); set != nil {
			conn := r.Config.BaseConn()
			conn.IPv4Only = r.IPv4Only()
			sets.Conn = append(sets.Conn, legacyKindRule(r, match, conn, set))
		}
		if set := legacyKindPaths(r.set, legacyTLSPaths); set != nil {
			sets.TLS = append(sets.TLS, legacyKindRule(r, match, r.Config.BaseTLS(), set))
		}
		if set := legacyKindPaths(r.set, legacyQUICPaths); set != nil {
			sets.QUIC = append(sets.QUIC, legacyKindRule(r, match, r.Config.BaseQUIC(), set))
		}
		if set := legacyKindPaths(r.set, legacyUDPPaths); set != nil {
			sets.UDP = append(sets.UDP, legacyKindRule(r, match, r.Config.BaseUDP(), set))
		}
	}
	return nil
}

func legacyKindRule[S any](
	r *legacyRule,
	match RuleMatch,
	settings S,
	set map[string]bool,
) Rule[S] {
	return Rule[S]{
		Name:     r.Name,
		Priority: r.Priority,
		Match:    match,
		Settings: settings,
		set:      set,
	}
}

// legacyKindPaths returns the paths of a [[rules]] entry's set options that
// one kind of rule takes, rewritten by paths (see legacyTLSPaths), or nil
// when the entry sets none of them.
func legacyKindPaths(set map[string]bool, paths map[string]string) map[string]bool {
	var kindSet map[string]bool
	for path := range set {
		for from, to := range paths {
			rest, below := strings.CutPrefix(path, from+".")
			switch {
			case path == from:
				rest = to
			case !below:
				continue
			case to != "":
				rest = to + "." + rest
			}
			if kindSet == nil {
				kindSet = map[string]bool{}
			}
			kindSet[rest] = true
		}
	}
	return kindSet
}
