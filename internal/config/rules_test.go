package config

import (
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/samber/lo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ruleTestBase returns a base config whose values differ from the defaults
// wherever a rule could inherit them.
func ruleTestBase() RuntimeConfig {
	base := DefaultConfig().RuntimeConfig
	base.Conn.IPFamilies = IPFamilyIPv6
	base.DNS.Mode = DNSModeHTTPS
	base.Conn.UDPIdleTimeout = 30 * time.Second
	base.Desync.TLSFakePreflight = 5
	base.Desync.TLSSplit = TLSSplit{Mode: TLSSplitChunk, ChunkSizes: []int{20}}
	base.Desync.TLSSkip = true
	base.Desync.QUICFakePreflight = 4
	base.Desync.QUICSkip = true
	base.Desync.UDPFakePreflight = 3
	base.Desync.UDPSkip = true
	base.Desync.FakeTTLDefault = 9
	base.Desync.FakeTTLMin = 2
	base.Desync.SafeSNI = "base.example"
	return base
}

func TestResolveRuleSets(t *testing.T) {
	domains := map[string]any{"domains": []any{"a.example"}}
	base := ruleTestBase()

	tcs := []struct {
		name   string
		raw    map[string][]map[string]any
		assert func(t *testing.T, sets RuleSets)
	}{
		{
			name: "no rules",
			raw:  nil,
			assert: func(t *testing.T, sets RuleSets) {
				assert.Empty(t, sets.DNS)
				assert.Empty(t, sets.Conn)
				assert.Empty(t, sets.TLS)
				assert.Empty(t, sets.QUIC)
				assert.Empty(t, sets.UDP)
			},
		},
		{
			name: "dns rule overlays the base dns",
			raw: map[string][]map[string]any{dnsRulesPath: {{
				"name": "d", "match": domains, "mode": "udp",
			}}},
			assert: func(t *testing.T, sets RuleSets) {
				require.Len(t, sets.DNS, 1)
				r := sets.DNS[0]
				assert.Equal(t, "d", r.Name)
				assert.Equal(t, "dns.rules[0]", r.Origin)
				assert.Equal(t, []string{"a.example"}, r.Match.Domains)
				assert.Equal(t, DNSPatch{Mode: lo.ToPtr(DNSModeUDP)}, r.Patch)
				s := ruleSettings(&DNSRuleKind, &base.DNS, r)
				assert.Equal(t, DNSModeUDP, s.Mode)
				assert.Equal(t, base.DNS.Addr, s.Addr)
				assert.Equal(t, base.DNS.Timeout, s.Timeout)
			},
		},
		{
			name: "connection rule inherits ip-families",
			raw: map[string][]map[string]any{connRulesPath: {{
				"match": domains, "tcp-timeout": int64(100),
			}}},
			assert: func(t *testing.T, sets RuleSets) {
				require.Len(t, sets.Conn, 1)
				s := ruleSettings(&ConnRuleKind, &base.Conn, sets.Conn[0])
				assert.Equal(t, 100*time.Millisecond, s.TCPTimeout)
				assert.Equal(t, 30*time.Second, s.UDPIdleTimeout)
				assert.Equal(t, IPFamilyIPv6, s.IPFamilies)
			},
		},
		{
			name: "connection rule sets ip-families",
			raw: map[string][]map[string]any{connRulesPath: {{
				"match": domains, "ip-families": []any{"ipv4"},
			}}},
			assert: func(t *testing.T, sets RuleSets) {
				require.Len(t, sets.Conn, 1)
				want := base.Conn
				want.IPFamilies = IPFamilyIPv4
				assert.Equal(t, want, ruleSettings(&ConnRuleKind, &base.Conn, sets.Conn[0]))
				assert.Equal(t,
					ConnPatch{IPFamilies: lo.ToPtr(IPFamilyIPv4)}, sets.Conn[0].Patch)
			},
		},
		{
			name: "a rule takes its kind's keys and the common keys",
			raw: map[string][]map[string]any{desyncRulesPath: {{
				"match":              domains,
				"tls-fake-preflight": int64(2),
				"fake-ttl-min":       int64(3),
				"safe-sni":           "rule.example",
			}}},
			assert: func(t *testing.T, sets RuleSets) {
				require.Len(t, sets.TLS, 1)
				assert.Equal(t, DesyncPatch{
					TLSFakePreflight: lo.ToPtr(uint8(2)),
					FakeTTLMin:       lo.ToPtr(uint8(3)),
					SafeSNI:          lo.ToPtr("rule.example"),
				}, sets.TLS[0].Patch)
				r := ruleSettings(&TLSRuleKind, &base.Desync, sets.TLS[0])
				assert.Equal(t, uint8(2), r.TLSFakePreflight)
				assert.Equal(
					t,
					TLSSplit{Mode: TLSSplitChunk, ChunkSizes: []int{20}},
					r.TLSSplit,
				)
				assert.False(t, r.TLSSkip)
				assert.Equal(t, uint8(3), r.FakeTTLMin)
				assert.Equal(t, uint8(9), r.FakeTTLDefault)
				assert.Equal(t, "rule.example", r.SafeSNI)

				// The common keys make it a rule of the other kinds too,
				// which keep their own options, skip included.
				require.Len(t, sets.QUIC, 1)
				q := ruleSettings(&QUICRuleKind, &base.Desync, sets.QUIC[0])
				assert.Equal(t, base.Desync.QUICSkip, q.QUICSkip)
				assert.Equal(t, base.Desync.QUICMode, q.QUICMode)
				assert.Equal(t, base.Desync.QUICFakePreflight, q.QUICFakePreflight)
				assert.Equal(t, uint8(3), q.FakeTTLMin)
				assert.Equal(t, "rule.example", q.SafeSNI)
				require.Len(t, sets.UDP, 1)
				u := ruleSettings(&UDPRuleKind, &base.Desync, sets.UDP[0])
				assert.Equal(t, base.Desync.UDPSkip, u.UDPSkip)
				assert.Equal(t, base.Desync.UDPFakePreflight, u.UDPFakePreflight)
				assert.Equal(t, base.Desync.UDPFakePreflightData, u.UDPFakePreflightData)
				assert.Equal(t, uint8(3), u.FakeTTLMin)
			},
		},
		{
			name: "quic rule inherits fake-ttl and safe-sni",
			raw: map[string][]map[string]any{desyncRulesPath: {{
				"match": domains, "quic-mode": "drop",
			}}},
			assert: func(t *testing.T, sets RuleSets) {
				require.Len(t, sets.QUIC, 1)
				s := ruleSettings(&QUICRuleKind, &base.Desync, sets.QUIC[0])
				assert.Equal(t, QUICModeDrop, s.QUICMode)
				assert.Equal(t, uint8(4), s.QUICFakePreflight)
				assert.Equal(t, base.Desync.FakeTTLDefault, s.FakeTTLDefault)
				assert.Equal(t, base.Desync.FakeTTLOffset, s.FakeTTLOffset)
				assert.Equal(t, base.Desync.FakeTTLMin, s.FakeTTLMin)
				assert.Equal(t, base.Desync.FakeTTLMax, s.FakeTTLMax)
				assert.Equal(t, "base.example", s.SafeSNI)
				assert.Empty(t, sets.TLS, "a rule with quic keys alone is not a tls rule")
				assert.Empty(t, sets.UDP, "a rule with quic keys alone is not a udp rule")
			},
		},
		{
			name: "udp rule overlays udp and fake-ttl",
			raw: map[string][]map[string]any{desyncRulesPath: {{
				"match":              domains,
				"udp-fake-preflight": int64(6),
				"fake-ttl-offset":    int64(-1),
			}}},
			assert: func(t *testing.T, sets RuleSets) {
				require.Len(t, sets.UDP, 1)
				s := ruleSettings(&UDPRuleKind, &base.Desync, sets.UDP[0])
				assert.Equal(t, uint8(6), s.UDPFakePreflight)
				assert.Equal(t, int8(-1), s.FakeTTLOffset)
				assert.Equal(t, uint8(9), s.FakeTTLDefault)
			},
		},
		{
			name: "a rule with common keys alone applies to every kind and keeps skip",
			raw: map[string][]map[string]any{desyncRulesPath: {{
				"match": domains, "fake-ttl-offset": int64(-1),
			}}},
			assert: func(t *testing.T, sets RuleSets) {
				require.Len(t, sets.TLS, 1)
				require.Len(t, sets.QUIC, 1)
				require.Len(t, sets.UDP, 1)
				want := base.Desync
				want.FakeTTLOffset = -1
				assert.Equal(t, want, ruleSettings(&TLSRuleKind, &base.Desync, sets.TLS[0]))
				assert.Equal(t, want, ruleSettings(&QUICRuleKind, &base.Desync, sets.QUIC[0]))
				assert.Equal(t, want, ruleSettings(&UDPRuleKind, &base.Desync, sets.UDP[0]))
			},
		},
		{
			name: "safe-sni alone is not a udp rule",
			raw: map[string][]map[string]any{desyncRulesPath: {{
				"match": domains, "safe-sni": "rule.example",
			}}},
			assert: func(t *testing.T, sets RuleSets) {
				require.Len(t, sets.TLS, 1)
				require.Len(t, sets.QUIC, 1)
				assert.Empty(t, sets.UDP)
				assert.True(
					t,
					ruleSettings(&TLSRuleKind, &base.Desync, sets.TLS[0]).TLSSkip,
					"skip is kept",
				)
			},
		},
		{
			name: "skip is not inherited by a rule that sets keys of its kind",
			raw: map[string][]map[string]any{desyncRulesPath: {{
				"match":              domains,
				"tls-split-disorder": true,
				"quic-mode":          "fake",
				"udp-fake-preflight": int64(1),
			}}},
			assert: func(t *testing.T, sets RuleSets) {
				require.Len(t, sets.TLS, 1)
				require.Len(t, sets.QUIC, 1)
				require.Len(t, sets.UDP, 1)
				// Each kind's patch holds its own key alone.
				assert.Equal(t,
					DesyncPatch{TLSSplitDisorder: lo.ToPtr(true)}, sets.TLS[0].Patch)
				assert.Equal(t,
					DesyncPatch{QUICMode: lo.ToPtr(QUICModeFake)}, sets.QUIC[0].Patch)
				assert.Equal(t,
					DesyncPatch{UDPFakePreflight: lo.ToPtr(uint8(1))}, sets.UDP[0].Patch)
				assert.False(t, ruleSettings(&TLSRuleKind, &base.Desync, sets.TLS[0]).TLSSkip)
				assert.False(
					t,
					ruleSettings(&QUICRuleKind, &base.Desync, sets.QUIC[0]).QUICSkip,
				)
				assert.False(t, ruleSettings(&UDPRuleKind, &base.Desync, sets.UDP[0]).UDPSkip)
			},
		},
		{
			name: "a rule's own skip applies",
			raw: map[string][]map[string]any{
				desyncRulesPath: {{"match": domains, "quic-skip": true}},
			},
			assert: func(t *testing.T, sets RuleSets) {
				require.Len(t, sets.QUIC, 1)
				assert.True(t, ruleSettings(&QUICRuleKind, &base.Desync, sets.QUIC[0]).QUICSkip)
			},
		},
		{
			name: "desync rules keep their order in each kind",
			raw: map[string][]map[string]any{desyncRulesPath: {
				{"name": "a", "match": domains, "tls-skip": true},
				{"name": "b", "match": domains, "quic-skip": true},
				{"name": "c", "match": domains, "fake-ttl-max": int64(20)},
			}},
			assert: func(t *testing.T, sets RuleSets) {
				assert.Equal(t, []string{"a", "c"}, ruleNames(sets.TLS))
				assert.Equal(t, []string{"b", "c"}, ruleNames(sets.QUIC))
				assert.Equal(t, []string{"c"}, ruleNames(sets.UDP))
			},
		},
		{
			name: "cidrs are canonical",
			raw: map[string][]map[string]any{connRulesPath: {{
				"match": map[string]any{
					"cidrs": []any{"::ffff:10.0.0.0/104", "192.168.1.7/16", "2001:db8::1/32"},
				},
			}}},
			assert: func(t *testing.T, sets RuleSets) {
				require.Len(t, sets.Conn, 1)
				assert.Equal(t, []netip.Prefix{
					netip.MustParsePrefix("10.0.0.0/8"),
					netip.MustParsePrefix("192.168.0.0/16"),
					netip.MustParsePrefix("2001:db8::/32"),
				}, sets.Conn[0].Match.CIDRs)
				assert.Empty(t, sets.Conn[0].Match.Domains)
			},
		},
		{
			name: "rules keep their order",
			raw: map[string][]map[string]any{connRulesPath: {
				{"name": "a", "match": domains},
				{"name": "b", "match": domains},
			}},
			assert: func(t *testing.T, sets RuleSets) {
				require.Len(t, sets.Conn, 2)
				assert.Equal(t, "a", sets.Conn[0].Name)
				assert.Equal(t, "b", sets.Conn[1].Name)
			},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			base := ruleTestBase()
			sets, err := resolveRuleSets(fileRules(tc.raw), &base)
			require.NoError(t, err)
			tc.assert(t, sets)
		})
	}
}

// ruleNames returns the names of rules, in order.
func ruleNames[S any](rules []Rule[S]) []string {
	names := make([]string, len(rules))
	for i, r := range rules {
		names[i] = r.Name
	}
	return names
}

// Each key of a rule, set alone to its sample, sets the field of its tag, and
// no other, in the patch of each kind whose Keys hold it. A [[desync.rules]]
// entry with that key alone is no rule of the other kinds of flow.
func TestResolveRuleSets_eachKey(t *testing.T) {
	// kinds are the kinds of rule, each with the section of its options and
	// the patches of its rules in the sets.
	kinds := []struct {
		section string
		keys    []string
		patches func(sets RuleSets) []any
	}{
		{"dns", DNSRuleKind.Keys, func(sets RuleSets) []any { return patches(sets.DNS) }},
		{"conn", ConnRuleKind.Keys, func(sets RuleSets) []any {
			return patches(sets.Conn)
		}},
		{
			"desync",
			TLSRuleKind.Keys,
			func(sets RuleSets) []any { return patches(sets.TLS) },
		},
		{"desync", QUICRuleKind.Keys, func(sets RuleSets) []any {
			return patches(sets.QUIC)
		}},
		{
			"desync",
			UDPRuleKind.Keys,
			func(sets RuleSets) []any { return patches(sets.UDP) },
		},
	}

	for _, section := range optionSections {
		for _, tag := range section.tags() {
			t.Run(section.name+"."+tag, func(t *testing.T) {
				var item map[string]any
				_, err := toml.Decode(tag+" = "+section.sample(t, tag).toml, &item)
				require.NoError(t, err)
				item["match"] = map[string]any{"domains": []any{"a.example"}}
				base := ruleTestBase()
				sets, err := resolveRuleSets(
					fileRules(
						map[string][]map[string]any{section.name + ".rules": {item}},
					),
					&base,
				)
				require.NoError(t, err)

				name := section.fieldName(tag)
				taken := 0
				for _, kind := range kinds {
					got := kind.patches(sets)
					if kind.section != section.name || !slices.Contains(kind.keys, tag) {
						assert.Empty(t, got)
						continue
					}
					taken++
					require.Len(t, got, 1)
					assert.Equal(t, []string{name}, setFields(got[0]))
					assert.Equal(t, section.sample(t, tag).want,
						reflect.ValueOf(got[0]).FieldByName(name).Elem().Interface())
				}
				assert.Positive(t, taken)
			})
		}
	}
}

// patches returns the patch of each of rules.
func patches[P any](rules []Rule[P]) []any {
	out := make([]any, len(rules))
	for i, r := range rules {
		out[i] = r.Patch
	}
	return out
}

func TestResolveRuleSets_errors(t *testing.T) {
	domains := map[string]any{"domains": []any{"a.example"}}

	tcs := []struct {
		name    string
		path    string
		rule    map[string]any
		wantErr string
	}{
		{
			name:    "unknown key",
			path:    desyncRulesPath,
			rule:    map[string]any{"match": domains, "tls-disorderr": true},
			wantErr: "desync.rules[0]: unknown key 'tls-disorderr'",
		},
		{
			name:    "no desync option",
			path:    desyncRulesPath,
			rule:    map[string]any{"name": "r", "match": domains},
			wantErr: "desync.rules[0]: sets no desync option",
		},
		{
			name:    "desync key without its prefix",
			path:    desyncRulesPath,
			rule:    map[string]any{"match": domains, "split-disorder": true},
			wantErr: "desync.rules[0]: unknown key 'split-disorder'",
		},
		{
			name: "fake-ttl table",
			path: desyncRulesPath,
			rule: map[string]any{
				"match": domains, "fake-ttl": map[string]any{"min": int64(1)},
			},
			wantErr: "desync.rules[0]: unknown key 'fake-ttl'",
		},
		{
			name:    "kind table in a rule",
			path:    desyncRulesPath,
			rule:    map[string]any{"match": domains, "tls": map[string]any{}},
			wantErr: "desync.rules[0]: unknown key 'tls'",
		},
		{
			name:    "section table in a rule",
			path:    desyncRulesPath,
			rule:    map[string]any{"match": domains, "desync": map[string]any{}},
			wantErr: "unknown key 'desync'",
		},
		{
			name:    "desync key in a connection rule",
			path:    connRulesPath,
			rule:    map[string]any{"match": domains, "fake-ttl-min": int64(1)},
			wantErr: "conn.rules[0]: unknown key 'fake-ttl-min'",
		},
		{
			name: "unknown key in match",
			path: connRulesPath,
			rule: map[string]any{
				"match": map[string]any{"domains": []any{"a.example"}, "ports": []any{}},
			},
			wantErr: "unknown key 'match.ports'",
		},
		{
			name:    "ip-families in a dns rule",
			path:    dnsRulesPath,
			rule:    map[string]any{"match": domains, "ip-families": []any{"ipv4"}},
			wantErr: "dns.rules[0]: unknown key 'ip-families'",
		},
		{
			name:    "ip-families in a desync rule",
			path:    desyncRulesPath,
			rule:    map[string]any{"match": domains, "ip-families": []any{"ipv4"}},
			wantErr: "desync.rules[0]: unknown key 'ip-families'",
		},
		{
			name:    "the removed ipv6 in a connection rule",
			path:    connRulesPath,
			rule:    map[string]any{"match": domains, "ipv6": false},
			wantErr: "conn.rules[0]: unknown key 'ipv6'",
		},
		{
			name: "cidrs in a dns rule",
			path: dnsRulesPath,
			rule: map[string]any{
				"match": map[string]any{"domains": []any{"a.example"}, "cidrs": []any{}},
			},
			wantErr: "dns.rules[0]: 'match.cidrs' is not allowed: dns.rules match domains only",
		},
		{
			name:    "empty match",
			path:    connRulesPath,
			rule:    map[string]any{"match": map[string]any{"domains": []any{}}},
			wantErr: "conn.rules[0]: match: match must have at least one",
		},
		{
			name:    "no match",
			path:    desyncRulesPath,
			rule:    map[string]any{"udp-skip": true},
			wantErr: "desync.rules[0]: rule must have match attribute",
		},
		{
			name:    "no match in a rule without desync keys",
			path:    desyncRulesPath,
			rule:    map[string]any{"name": "r"},
			wantErr: "desync.rules[0]: rule must have match attribute",
		},
		{
			name:    "match is not a table",
			path:    desyncRulesPath,
			rule:    map[string]any{"match": "a.example"},
			wantErr: "'match' must be table type",
		},
		{
			name: "invalid cidr",
			path: connRulesPath,
			rule: map[string]any{
				"match": map[string]any{"cidrs": []any{"::ffff:0:0/95"}},
			},
			wantErr: "invalid cidr",
		},
		{
			name:    "priority is an unknown key",
			path:    connRulesPath,
			rule:    map[string]any{"match": domains, "priority": int64(1)},
			wantErr: "conn.rules[0]: unknown key 'priority'",
		},
		{
			name:    "priority is an unknown key of a desync rule",
			path:    desyncRulesPath,
			rule:    map[string]any{"match": domains, "tls-skip": true, "priority": int64(1)},
			wantErr: "desync.rules[0]: unknown key 'priority'",
		},
		{
			name:    "name is not a string",
			path:    connRulesPath,
			rule:    map[string]any{"match": domains, "name": int64(1)},
			wantErr: `field "name"`,
		},
		{
			name:    "invalid quic value",
			path:    desyncRulesPath,
			rule:    map[string]any{"match": domains, "quic-mode": "block"},
			wantErr: "desync.rules[0]: field \"quic-mode\"",
		},
		{
			name:    "invalid udp value",
			path:    desyncRulesPath,
			rule:    map[string]any{"match": domains, "udp-fake-preflight": int64(256)},
			wantErr: "desync.rules[0]: field \"udp-fake-preflight\"",
		},
		{
			name:    "invalid safe-sni",
			path:    desyncRulesPath,
			rule:    map[string]any{"match": domains, "safe-sni": "1.2.3.4"},
			wantErr: `field "safe-sni"`,
		},
		{
			name:    "fake-ttl out of range",
			path:    desyncRulesPath,
			rule:    map[string]any{"match": domains, "fake-ttl-min": int64(0)},
			wantErr: "desync.rules[0]: field \"fake-ttl-min\"",
		},
		{
			name: "fake-ttl min above max",
			path: desyncRulesPath,
			rule: map[string]any{
				"match": domains, "fake-ttl-min": int64(10), "fake-ttl-max": int64(5),
			},
			wantErr: "desync.rules[0]: fake TTL min (10) must not be greater than max (5)",
		},
		{
			name:    "fake-ttl max below the base min",
			path:    desyncRulesPath,
			rule:    map[string]any{"match": domains, "fake-ttl-max": int64(1)},
			wantErr: "desync.rules[0]: fake TTL min (2) must not be greater than max (1)",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			base := ruleTestBase()
			_, err := resolveRuleSets(
				fileRules(map[string][]map[string]any{tc.path: {tc.rule}}), &base,
			)
			assert.ErrorContains(t, err, tc.wantErr)
		})
	}
}

func TestResolveRuleSets_emptyDesyncRule(t *testing.T) {
	domains := map[string]any{"domains": []any{"a.example"}}

	t.Run("names the entry", func(t *testing.T) {
		base := ruleTestBase()
		_, err := resolveRuleSets(fileRules(map[string][]map[string]any{desyncRulesPath: {
			{"match": domains, "tls-skip": true},
			{"match": domains},
		}}), &base)
		assert.EqualError(t, err, "desync.rules[1]: sets no desync option")
	})

	t.Run("an unknown key is reported first", func(t *testing.T) {
		base := ruleTestBase()
		_, err := resolveRuleSets(fileRules(map[string][]map[string]any{desyncRulesPath: {
			{"match": domains},
			{"match": domains, "bogus": true},
		}}), &base)
		assert.EqualError(t, err, "desync.rules[1]: unknown key 'bogus'")
	})
}

func TestResolveRuleSets_split(t *testing.T) {
	rule := func(split string) map[string][]map[string]any {
		return map[string][]map[string]any{desyncRulesPath: {{
			"match":              map[string]any{"domains": []any{"a.example"}},
			"tls-split":          split,
			"tls-split-disorder": true,
		}}}
	}

	t.Run("rule's own split", func(t *testing.T) {
		base := ruleTestBase()
		sets, err := resolveRuleSets(fileRules(rule("mode=custom:pos=1,sni")), &base)
		require.NoError(t, err)
		require.Len(t, sets.TLS, 1)
		assert.Equal(t, TLSSplit{Mode: TLSSplitCustom, Positions: []SegmentPlan{
			{Anchor: SegmentAnchorStart, Min: 1, Max: 1},
			{Anchor: SegmentAnchorSNI},
		}}, ruleSettings(&TLSRuleKind, &base.Desync, sets.TLS[0]).TLSSplit)
		assert.True(
			t,
			ruleSettings(&TLSRuleKind, &base.Desync, sets.TLS[0]).TLSSplitDisorder,
		)
	})

	t.Run("invalid split", func(t *testing.T) {
		base := ruleTestBase()
		_, err := resolveRuleSets(fileRules(rule("mode=custom")), &base)
		assert.ErrorContains(t, err, `desync.rules[0]: field "tls-split"`)
	})
}

// The names that were deprecated before 2.0.0 are unknown keys.
func TestResolveRuleSets_removedNames(t *testing.T) {
	domains := map[string]any{"domains": []any{"a.example"}}

	tcs := []struct {
		path string
		key  string
	}{
		{desyncRulesPath, "tls-fake-count"},
		{desyncRulesPath, "tls-fake-packet"},
		{desyncRulesPath, "tls-custom-segments"},
		{desyncRulesPath, "tls-chunk-size"},
		{desyncRulesPath, "tls-split-mode"},
		{desyncRulesPath, "tls-custom-split"},
		{desyncRulesPath, "tls-disorder"},
		{desyncRulesPath, "udp-fake-count"},
		{desyncRulesPath, "udp-fake-packet"},
		{dnsRulesPath, "qtype"},
		{dnsRulesPath, "cache"},
	}
	for _, tc := range tcs {
		t.Run(tc.path+" "+tc.key, func(t *testing.T) {
			base := ruleTestBase()
			_, err := resolveRuleSets(
				fileRules(
					map[string][]map[string]any{tc.path: {{"match": domains, tc.key: int64(1)}}},
				),
				&base,
			)
			assert.ErrorContains(t, err, tc.path+"[0]: unknown key '"+tc.key+"'")
		})
	}
}

// resolvedDesyncRules resolves the [[desync.rules]] entries raw over base.
func resolvedDesyncRules(
	t *testing.T,
	base *RuntimeConfig,
	raw ...map[string]any,
) RuleSets {
	t.Helper()
	for _, item := range raw {
		item["match"] = map[string]any{"domains": []any{"a.example"}}
	}
	sets, err := resolveRuleSets(
		fileRules(map[string][]map[string]any{desyncRulesPath: raw}),
		base,
	)
	require.NoError(t, err)
	return sets
}

// pointers returns a pointer to each of rules.
func pointers[S any](rules []Rule[S]) []*Rule[S] {
	out := make([]*Rule[S], len(rules))
	for i := range rules {
		out[i] = &rules[i]
	}
	return out
}

func TestRuleKind_Merge(t *testing.T) {
	base := ruleTestBase()

	t.Run("no rules give the base", func(t *testing.T) {
		assert.Equal(t, base.Desync, TLSRuleKind.Merge(&base.Desync, nil))
		assert.Empty(t, TLSRuleKind.Sources(nil))
	})

	t.Run("each option comes from the last rule that sets it", func(t *testing.T) {
		sets := resolvedDesyncRules(t, &base,
			map[string]any{"tls-split": "mode=chunk:size=35", "tls-fake-preflight": int64(7)},
			map[string]any{"tls-split-disorder": true, "tls-fake-preflight": int64(1)},
		)
		rules := pointers(sets.TLS)

		want := base.Desync
		want.TLSSplit = TLSSplit{Mode: TLSSplitChunk, ChunkSizes: []int{35}}
		want.TLSSplitDisorder = true
		want.TLSFakePreflight = 1
		want.TLSSkip = false
		assert.Equal(t, want, TLSRuleKind.Merge(&base.Desync, rules))
		assert.Equal(t, map[string]int{
			"tls-split": 0, "tls-split-disorder": 1, "tls-fake-preflight": 1, "tls-skip": 1,
		}, TLSRuleKind.Sources(rules))
	})

	tcs := []struct {
		name  string
		kind  *RuleKind[DesyncOptions, DesyncPatch]
		rules []map[string]any
		// pick picks the rules to merge from the resolved ones.
		pick     func(sets RuleSets) []Rule[DesyncPatch]
		skip     func(o *DesyncOptions) bool
		wantSkip bool
		// wantFrom is the index of the rule that the skip comes from, -1
		// for the base.
		wantFrom int
	}{
		{
			name: "a rule with a key of the kind clears the skip",
			kind: &TLSRuleKind,
			rules: []map[string]any{
				{"tls-split-disorder": true},
				{"fake-ttl-min": int64(3)},
			},
			pick:     func(sets RuleSets) []Rule[DesyncPatch] { return sets.TLS },
			skip:     func(o *DesyncOptions) bool { return o.TLSSkip },
			wantSkip: false,
			wantFrom: 0,
		},
		{
			name:     "a rule with common keys only keeps the skip",
			kind:     &TLSRuleKind,
			rules:    []map[string]any{{"fake-ttl-min": int64(3), "safe-sni": "a.example"}},
			pick:     func(sets RuleSets) []Rule[DesyncPatch] { return sets.TLS },
			skip:     func(o *DesyncOptions) bool { return o.TLSSkip },
			wantSkip: true,
			wantFrom: -1,
		},
		{
			name:     "a rule with keys of another kind keeps the skip",
			kind:     &TLSRuleKind,
			rules:    []map[string]any{{"quic-fake-preflight": int64(3)}},
			pick:     func(sets RuleSets) []Rule[DesyncPatch] { return sets.QUIC },
			skip:     func(o *DesyncOptions) bool { return o.TLSSkip },
			wantSkip: true,
			wantFrom: -1,
		},
		{
			name: "a rule's own skip wins over a later rule of the kind",
			kind: &QUICRuleKind,
			rules: []map[string]any{
				{"quic-skip": true},
				{"quic-fake-preflight": int64(3)},
			},
			pick:     func(sets RuleSets) []Rule[DesyncPatch] { return sets.QUIC },
			skip:     func(o *DesyncOptions) bool { return o.QUICSkip },
			wantSkip: true,
			wantFrom: 0,
		},
		{
			name: "the most specific skip wins",
			kind: &UDPRuleKind,
			rules: []map[string]any{
				{"udp-skip": false},
				{"udp-skip": true},
			},
			pick:     func(sets RuleSets) []Rule[DesyncPatch] { return sets.UDP },
			skip:     func(o *DesyncOptions) bool { return o.UDPSkip },
			wantSkip: true,
			wantFrom: 1,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			rules := tc.pick(resolvedDesyncRules(t, &base, tc.rules...))
			require.Len(t, rules, len(tc.rules))
			merged := tc.kind.Merge(&base.Desync, pointers(rules))
			assert.Equal(t, tc.wantSkip, tc.skip(&merged))
			skipFrom, ok := tc.kind.Sources(pointers(rules))[tc.kind.skipKey]
			if !ok {
				skipFrom = -1
			}
			assert.Equal(t, tc.wantFrom, skipFrom)
		})
	}

	t.Run("connection rules merge ip-families", func(t *testing.T) {
		match := map[string]any{"domains": []any{"a.example"}}
		sets, err := resolveRuleSets(fileRules(map[string][]map[string]any{connRulesPath: {
			{"match": match, "ip-families": []any{"ipv4", "ipv6"}},
			{"match": match, "tcp-timeout": int64(7)},
			{"match": match, "ip-families": []any{"ipv4"}},
		}}), &base)
		require.NoError(t, err)
		rules := pointers(sets.Conn)
		assert.Equal(t, ConnOptions{
			TCPTimeout:     7 * time.Millisecond,
			UDPIdleTimeout: base.Conn.UDPIdleTimeout,
			IPFamilies:     IPFamilyIPv4,
		}, ConnRuleKind.Merge(&base.Conn, rules))
		assert.Equal(t, map[string]int{"ip-families": 2, "tcp-timeout": 1},
			ConnRuleKind.Sources(rules))

		merged := ConnRuleKind.Merge(&base.Conn, rules[:2])
		assert.Equal(t, IPFamilyIPv4|IPFamilyIPv6, merged.IPFamilies)
		assert.Equal(t, map[string]int{"ip-families": 0, "tcp-timeout": 1},
			ConnRuleKind.Sources(rules[:2]))
	})
}

// The keys of each kind of rule are the options of the tags: those of the DNS
// and conn tables, and of the desync table by the kinds of flow.
func TestRuleKind_keys(t *testing.T) {
	dns, conn, desync := optionSections[0], optionSections[1], optionSections[2]
	assert.ElementsMatch(t, dns.tags(), DNSRuleKind.Keys)
	assert.ElementsMatch(t, conn.tags(), ConnRuleKind.Keys)
	assert.ElementsMatch(t, desync.tags(), desyncKeys)
	assert.ElementsMatch(t, desync.tags(), lo.Uniq(slices.Concat(
		TLSRuleKind.Keys, QUICRuleKind.Keys, UDPRuleKind.Keys,
	)))

	// The options of a kind of flow are its own, which start with its prefix,
	// and the common ones.
	common := []string{
		"safe-sni", "fake-ttl-default", "fake-ttl-offset",
		"fake-ttl-min", "fake-ttl-max",
	}
	tcs := []struct {
		kind   *RuleKind[DesyncOptions, DesyncPatch]
		common []string
	}{
		{&TLSRuleKind, common},
		{&QUICRuleKind, common},
		// No UDP fake carries a server name, so safe-sni does not apply.
		{&UDPRuleKind, common[1:]},
	}
	for _, tc := range tcs {
		t.Run(tc.kind.Name, func(t *testing.T) {
			want := slices.Clone(tc.common)
			for _, key := range desync.tags() {
				if strings.HasPrefix(key, tc.kind.Name+"-") {
					want = append(want, key)
				}
			}
			assert.ElementsMatch(t, want, tc.kind.Keys)
		})
	}
}

// The apply of each kind sets the field of each of its options, and no other,
// from a patch that sets that option alone.
func TestRuleKind_apply(t *testing.T) {
	dns, conn, desync := optionSections[0], optionSections[1], optionSections[2]
	defaults, _ := runWithTOML(t, "")
	testRuleKindApply(t, dns, &DNSRuleKind, defaults.DNS,
		func(p *RuntimePatch) *DNSPatch { return &p.DNS })
	testRuleKindApply(t, conn, &ConnRuleKind, defaults.Conn,
		func(p *RuntimePatch) *ConnPatch { return &p.Conn })
	for _, kind := range []*RuleKind[DesyncOptions, DesyncPatch]{
		&TLSRuleKind, &QUICRuleKind, &UDPRuleKind,
	} {
		t.Run(kind.Name, func(t *testing.T) {
			testRuleKindApply(t, desync, kind, defaults.Desync,
				func(p *RuntimePatch) *DesyncPatch { return &p.Desync })
		})
	}
}

// testRuleKindApply checks that applying the patch of the sample of each
// option of kind over defaults changes the field of its tag alone.
func testRuleKindApply[S, P any](
	t *testing.T,
	section optionSection,
	kind *RuleKind[S, P],
	defaults S,
	patchOf func(p *RuntimePatch) *P,
) {
	t.Helper()

	for _, key := range kind.Keys {
		t.Run(section.name+"."+key, func(t *testing.T) {
			p := section.samplePatch(t, key)
			dst := defaults
			kind.apply(patchOf(&p), &dst)

			assert.Equal(t, []string{section.fieldName(key)}, changedFields(dst, defaults))
		})
	}
}

// The skip of each kind of flow is set by a patch that sets its skip option,
// and by no other option.
func TestRuleKind_setsSkip(t *testing.T) {
	for _, kind := range []*RuleKind[DesyncOptions, DesyncPatch]{
		&TLSRuleKind, &QUICRuleKind, &UDPRuleKind,
	} {
		for tag, p := range patchesOfOneField[DesyncPatch]() {
			t.Run(kind.Name+" "+tag, func(t *testing.T) {
				assert.Equal(t, tag == kind.skipKey, kind.setsSkip(&p))
				assert.Equal(t, strings.HasPrefix(tag, kind.Name+"-"), kind.setsKind(&p))
			})
		}
	}
}

func BenchmarkRuleKind_Merge(b *testing.B) {
	base := ruleTestBase()
	keys := TLSRuleKind.Keys

	for _, n := range []int{1, 3, 8} {
		// Each rule sets 3 keys of the kind, starting where the previous
		// rule's stopped.
		rules := make([]*Rule[DesyncPatch], n)
		for i := range rules {
			var ruleKeys []string
			for k := range 3 {
				ruleKeys = append(ruleKeys, keys[(3*i+k)%len(keys)])
			}
			rules[i] = &Rule[DesyncPatch]{
				Name:  "rule",
				Patch: patchWithKeys[DesyncPatch](base.Desync, ruleKeys...),
			}
		}

		b.Run(fmt.Sprintf("%d rules", n), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				TLSRuleKind.Merge(&base.Desync, rules)
			}
		})
	}
}
