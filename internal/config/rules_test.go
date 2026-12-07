package config

import (
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ruleTestBase returns a base config whose values differ from the defaults
// wherever a rule could inherit them.
func ruleTestBase() RuntimeConfig {
	base := DefaultConfig().RuntimeConfig
	base.IPv6 = true
	base.DNS.Mode = DNSModeHTTPS
	base.Conn.UDPIdleTimeout = 30 * time.Second
	base.Desync.TLS.FakePreflight = 5
	base.Desync.TLS.Split = TLSSplit{Mode: TLSSplitChunk, ChunkSizes: []int{20}}
	base.Desync.TLS.Skip = true
	base.Desync.QUIC.FakePreflight = 4
	base.Desync.QUIC.Skip = true
	base.Desync.UDP.FakePreflight = 3
	base.Desync.UDP.Skip = true
	base.Desync.FakeTTL.Default = 9
	base.Desync.FakeTTL.Min = 2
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
				"name": "d", "priority": int64(7), "match": domains, "mode": "udp",
			}}},
			assert: func(t *testing.T, sets RuleSets) {
				require.Len(t, sets.DNS, 1)
				r := sets.DNS[0]
				assert.Equal(t, "d", r.Name)
				assert.Equal(t, uint16(7), r.Priority)
				assert.Equal(t, []string{"a.example"}, r.Match.Domains)
				assert.Equal(t, DNSModeUDP, r.Settings.Mode)
				assert.Equal(t, base.DNS.Addr, r.Settings.Addr)
				assert.Equal(t, base.DNS.Timeout, r.Settings.Timeout)
				assert.Equal(t, map[string]bool{"mode": true}, r.set)
			},
		},
		{
			name: "connection rule inherits ipv6",
			raw: map[string][]map[string]any{connRulesPath: {{
				"match": domains, "tcp-timeout": int64(100),
			}}},
			assert: func(t *testing.T, sets RuleSets) {
				require.Len(t, sets.Conn, 1)
				s := sets.Conn[0].Settings
				assert.Equal(t, 100*time.Millisecond, s.Conn.TCPTimeout)
				assert.Equal(t, 30*time.Second, s.Conn.UDPIdleTimeout)
				assert.True(t, s.IPv6)
				assert.False(t, s.IPv4Only)
			},
		},
		{
			name: "connection rule sets ipv6 = false",
			raw: map[string][]map[string]any{connRulesPath: {{
				"match": domains, "ipv6": false,
			}}},
			assert: func(t *testing.T, sets RuleSets) {
				require.Len(t, sets.Conn, 1)
				assert.Equal(
					t,
					ConnSettings{Conn: base.Conn, IPv6: false, IPv4Only: true},
					sets.Conn[0].Settings,
				)
				assert.Equal(t, map[string]bool{"ipv6": true}, sets.Conn[0].set)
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
				r := sets.TLS[0]
				assert.Equal(t, uint8(2), r.Settings.TLS.FakePreflight)
				assert.Equal(
					t,
					TLSSplit{Mode: TLSSplitChunk, ChunkSizes: []int{20}},
					r.Settings.TLS.Split,
				)
				assert.False(t, r.Settings.TLS.Skip)
				assert.Equal(t, uint8(3), r.Settings.FakeTTL.Min)
				assert.Equal(t, uint8(9), r.Settings.FakeTTL.Default)
				assert.Equal(t, "rule.example", r.Settings.SafeSNI)
				assert.Equal(t, map[string]bool{
					"tls-fake-preflight": true, "fake-ttl-min": true, "safe-sni": true,
				}, r.set)

				// The common keys make it a rule of the other kinds too,
				// which keep their own options, skip included.
				require.Len(t, sets.QUIC, 1)
				q := sets.QUIC[0].Settings
				assert.Equal(t, base.Desync.QUIC, q.QUIC)
				assert.Equal(t, uint8(3), q.FakeTTL.Min)
				assert.Equal(t, "rule.example", q.SafeSNI)
				require.Len(t, sets.UDP, 1)
				u := sets.UDP[0].Settings
				assert.Equal(t, base.Desync.UDP, u.UDP)
				assert.Equal(t, uint8(3), u.FakeTTL.Min)
			},
		},
		{
			name: "quic rule inherits fake-ttl and safe-sni",
			raw: map[string][]map[string]any{desyncRulesPath: {{
				"match": domains, "quic-mode": "drop",
			}}},
			assert: func(t *testing.T, sets RuleSets) {
				require.Len(t, sets.QUIC, 1)
				s := sets.QUIC[0].Settings
				assert.Equal(t, QUICModeDrop, s.QUIC.Mode)
				assert.Equal(t, uint8(4), s.QUIC.FakePreflight)
				assert.Equal(t, base.Desync.FakeTTL, s.FakeTTL)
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
				s := sets.UDP[0].Settings
				assert.Equal(t, uint8(6), s.UDP.FakePreflight)
				assert.Equal(t, int8(-1), s.FakeTTL.Offset)
				assert.Equal(t, uint8(9), s.FakeTTL.Default)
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
				wantTTL := base.Desync.FakeTTL
				wantTTL.Offset = -1
				assert.Equal(t, TLSSettings{
					TLS: base.Desync.TLS, FakeTTL: wantTTL, SafeSNI: "base.example",
				}, sets.TLS[0].Settings)
				assert.Equal(t, QUICSettings{
					QUIC: base.Desync.QUIC, FakeTTL: wantTTL, SafeSNI: "base.example",
				}, sets.QUIC[0].Settings)
				assert.Equal(t, UDPSettings{
					UDP: base.Desync.UDP, FakeTTL: wantTTL,
				}, sets.UDP[0].Settings)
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
				assert.True(t, sets.TLS[0].Settings.TLS.Skip, "skip is kept")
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
				assert.False(t, sets.TLS[0].Settings.TLS.Skip)
				assert.False(t, sets.QUIC[0].Settings.QUIC.Skip)
				assert.False(t, sets.UDP[0].Settings.UDP.Skip)
			},
		},
		{
			name: "a rule's own skip applies",
			raw: map[string][]map[string]any{
				desyncRulesPath: {{"match": domains, "quic-skip": true}},
			},
			assert: func(t *testing.T, sets RuleSets) {
				require.Len(t, sets.QUIC, 1)
				assert.True(t, sets.QUIC[0].Settings.QUIC.Skip)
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
			sets, err := resolveRuleSets(tc.raw, &base)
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

// TestResolveRuleSets_desyncKeys checks that every key of a [[desync.rules]]
// entry sets its option in the rules of the kinds it applies to.
func TestResolveRuleSets_desyncKeys(t *testing.T) {
	domains := map[string]any{"domains": []any{"a.example"}}

	tcs := []struct {
		key    string
		value  any
		assert func(t *testing.T, sets RuleSets)
	}{
		{"safe-sni", "rule.example", func(t *testing.T, sets RuleSets) {
			assert.Equal(t, "rule.example", sets.TLS[0].Settings.SafeSNI)
			assert.Equal(t, "rule.example", sets.QUIC[0].Settings.SafeSNI)
		}},
		{"fake-ttl-default", int64(30), func(t *testing.T, sets RuleSets) {
			assert.Equal(t, uint8(30), sets.TLS[0].Settings.FakeTTL.Default)
			assert.Equal(t, uint8(30), sets.QUIC[0].Settings.FakeTTL.Default)
			assert.Equal(t, uint8(30), sets.UDP[0].Settings.FakeTTL.Default)
		}},
		{"fake-ttl-offset", int64(-2), func(t *testing.T, sets RuleSets) {
			assert.Equal(t, int8(-2), sets.TLS[0].Settings.FakeTTL.Offset)
			assert.Equal(t, int8(-2), sets.QUIC[0].Settings.FakeTTL.Offset)
			assert.Equal(t, int8(-2), sets.UDP[0].Settings.FakeTTL.Offset)
		}},
		{"fake-ttl-min", int64(4), func(t *testing.T, sets RuleSets) {
			assert.Equal(t, uint8(4), sets.TLS[0].Settings.FakeTTL.Min)
			assert.Equal(t, uint8(4), sets.QUIC[0].Settings.FakeTTL.Min)
			assert.Equal(t, uint8(4), sets.UDP[0].Settings.FakeTTL.Min)
		}},
		{"fake-ttl-max", int64(40), func(t *testing.T, sets RuleSets) {
			assert.Equal(t, uint8(40), sets.TLS[0].Settings.FakeTTL.Max)
			assert.Equal(t, uint8(40), sets.QUIC[0].Settings.FakeTTL.Max)
			assert.Equal(t, uint8(40), sets.UDP[0].Settings.FakeTTL.Max)
		}},
		{"tls-skip", true, func(t *testing.T, sets RuleSets) {
			assert.True(t, sets.TLS[0].Settings.TLS.Skip)
		}},
		{"tls-split", "mode=random", func(t *testing.T, sets RuleSets) {
			assert.Equal(t, TLSSplit{Mode: TLSSplitRandom}, sets.TLS[0].Settings.TLS.Split)
		}},
		{"tls-split-disorder", true, func(t *testing.T, sets RuleSets) {
			assert.True(t, sets.TLS[0].Settings.TLS.SplitDisorder)
		}},
		{"tls-fake-preflight", int64(7), func(t *testing.T, sets RuleSets) {
			assert.Equal(t, uint8(7), sets.TLS[0].Settings.TLS.FakePreflight)
		}},
		{"tls-fake-preflight-data", []any{int64(0x16)}, func(t *testing.T, sets RuleSets) {
			assert.Equal(t, []byte{0x16}, sets.TLS[0].Settings.TLS.FakePreflightData)
		}},
		{"tls-fake-stutter", int64(2), func(t *testing.T, sets RuleSets) {
			assert.Equal(t, uint8(2), sets.TLS[0].Settings.TLS.FakeStutter)
		}},
		{"tls-fake-seq-offset", int64(-5), func(t *testing.T, sets RuleSets) {
			assert.Equal(t, int64(-5), sets.TLS[0].Settings.TLS.FakeSeqOffset)
		}},
		{"tls-fake-ack-offset", int64(6), func(t *testing.T, sets RuleSets) {
			assert.Equal(t, int64(6), sets.TLS[0].Settings.TLS.FakeAckOffset)
		}},
		{"tls-fake-bad-md5sig", true, func(t *testing.T, sets RuleSets) {
			assert.True(t, sets.TLS[0].Settings.TLS.FakeBadMD5Sig)
		}},
		{"tls-syn-ack-timeout", int64(30), func(t *testing.T, sets RuleSets) {
			assert.Equal(t, 30*time.Millisecond, sets.TLS[0].Settings.TLS.SynAckTimeout)
		}},
		{"quic-skip", true, func(t *testing.T, sets RuleSets) {
			assert.True(t, sets.QUIC[0].Settings.QUIC.Skip)
		}},
		{"quic-mode", "drop", func(t *testing.T, sets RuleSets) {
			assert.Equal(t, QUICModeDrop, sets.QUIC[0].Settings.QUIC.Mode)
		}},
		{"quic-fake-preflight", int64(8), func(t *testing.T, sets RuleSets) {
			assert.Equal(t, uint8(8), sets.QUIC[0].Settings.QUIC.FakePreflight)
		}},
		{"udp-skip", true, func(t *testing.T, sets RuleSets) {
			assert.True(t, sets.UDP[0].Settings.UDP.Skip)
		}},
		{"udp-fake-preflight", int64(9), func(t *testing.T, sets RuleSets) {
			assert.Equal(t, uint8(9), sets.UDP[0].Settings.UDP.FakePreflight)
		}},
		{"udp-fake-preflight-data", []any{int64(0x01)}, func(t *testing.T, sets RuleSets) {
			assert.Equal(t, []byte{0x01}, sets.UDP[0].Settings.UDP.FakePreflightData)
		}},
	}

	t.Run("every desync key is covered", func(t *testing.T) {
		var keys []string
		for _, tc := range tcs {
			keys = append(keys, tc.key)
		}
		assert.ElementsMatch(t, desyncKeys, keys)
	})

	for _, tc := range tcs {
		t.Run(tc.key, func(t *testing.T) {
			base := ruleTestBase()
			sets, err := resolveRuleSets(map[string][]map[string]any{desyncRulesPath: {{
				"match": domains, tc.key: tc.value,
			}}}, &base)
			require.NoError(t, err)
			assert.True(t, len(sets.TLS)+len(sets.QUIC)+len(sets.UDP) > 0)
			tc.assert(t, sets)
		})
	}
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
			rule:    map[string]any{"name": "r", "match": domains, "priority": int64(1)},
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
			wantErr: "connection.rules[0]: unknown key 'fake-ttl-min'",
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
			name:    "ipv6 in a dns rule",
			path:    dnsRulesPath,
			rule:    map[string]any{"match": domains, "ipv6": false},
			wantErr: "dns.rules[0]: 'ipv6' is not allowed here; set it in [[connection.rules]]",
		},
		{
			name:    "ipv6 in a desync rule",
			path:    desyncRulesPath,
			rule:    map[string]any{"match": domains, "ipv6": false},
			wantErr: "desync.rules[0]: 'ipv6' is not allowed here",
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
			wantErr: "connection.rules[0]: match: match must have at least one",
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
			name:    "invalid priority",
			path:    connRulesPath,
			rule:    map[string]any{"match": domains, "priority": int64(-1)},
			wantErr: `field "priority"`,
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
				map[string][]map[string]any{tc.path: {tc.rule}}, &base,
			)
			assert.ErrorContains(t, err, tc.wantErr)
		})
	}
}

func TestResolveRuleSets_emptyDesyncRule(t *testing.T) {
	domains := map[string]any{"domains": []any{"a.example"}}

	t.Run("names the entry", func(t *testing.T) {
		base := ruleTestBase()
		_, err := resolveRuleSets(map[string][]map[string]any{desyncRulesPath: {
			{"match": domains, "tls-skip": true},
			{"match": domains},
		}}, &base)
		assert.EqualError(t, err, "desync.rules[1]: sets no desync option")
	})

	t.Run("an unknown key is reported first", func(t *testing.T) {
		base := ruleTestBase()
		_, err := resolveRuleSets(map[string][]map[string]any{desyncRulesPath: {
			{"match": domains},
			{"match": domains, "bogus": true},
		}}, &base)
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
		sets, err := resolveRuleSets(rule("mode=custom:pos=1,sni"), &base)
		require.NoError(t, err)
		require.Len(t, sets.TLS, 1)
		assert.Equal(t, TLSSplit{Mode: TLSSplitCustom, Positions: []SegmentPlan{
			{Anchor: SegmentAnchorStart, Min: 1, Max: 1},
			{Anchor: SegmentAnchorSNI},
		}}, sets.TLS[0].Settings.TLS.Split)
		assert.True(t, sets.TLS[0].Settings.TLS.SplitDisorder)
	})

	t.Run("invalid split", func(t *testing.T) {
		base := ruleTestBase()
		_, err := resolveRuleSets(rule("mode=custom"), &base)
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
				map[string][]map[string]any{tc.path: {{"match": domains, tc.key: int64(1)}}},
				&base,
			)
			assert.ErrorContains(t, err, tc.path+"[0]: unknown key '"+tc.key+"'")
		})
	}
}

func TestRule_IsSet(t *testing.T) {
	t.Run("nil receiver", func(t *testing.T) {
		var r *Rule[TLSSettings]
		assert.False(t, r.IsSet("safe-sni"))
	})

	base := ruleTestBase()
	sets, err := resolveRuleSets(map[string][]map[string]any{desyncRulesPath: {{
		"match":        map[string]any{"domains": []any{"a.example"}},
		"safe-sni":     "a.example",
		"fake-ttl-min": int64(2),
	}}}, &base)
	require.NoError(t, err)
	rule := sets.TLS[0]

	tcs := []struct {
		name   string
		key    string
		expect bool
	}{
		{"own key", "safe-sni", true},
		{"own fake-ttl key", "fake-ttl-min", true},
		{"prefix of an own key", "fake-ttl", false},
		{"key that only shares a prefix", "fake", false},
		{"deeper than an own key", "safe-sni.x", false},
		{"match is not an option", "match", false},
		{"inherited from the base", "tls-split-disorder", false},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expect, rule.IsSet(tc.key))
		})
	}
}

func TestRuntimeConfig_baseSettings(t *testing.T) {
	base := ruleTestBase()

	assert.Equal(
		t,
		ConnSettings{Conn: base.Conn, IPv6: true, IPv4Only: false},
		base.BaseConn(),
	)
	assert.Equal(t, TLSSettings{
		TLS: base.Desync.TLS, FakeTTL: base.Desync.FakeTTL, SafeSNI: "base.example",
	}, base.BaseTLS())
	assert.Equal(t, QUICSettings{
		QUIC: base.Desync.QUIC, FakeTTL: base.Desync.FakeTTL, SafeSNI: "base.example",
	}, base.BaseQUIC())
	assert.Equal(
		t,
		UDPSettings{UDP: base.Desync.UDP, FakeTTL: base.Desync.FakeTTL},
		base.BaseUDP(),
	)
}
