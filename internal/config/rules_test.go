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
			name: "tls rule overlays tls, fake-ttl and safe-sni",
			raw: map[string][]map[string]any{tlsRulesPath: {{
				"match":          domains,
				"fake-preflight": int64(2),
				"fake-ttl":       map[string]any{"min": int64(3)},
				"safe-sni":       "rule.example",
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
				assert.Equal(t, uint8(3), r.Settings.FakeTTL.Min)
				assert.Equal(t, uint8(9), r.Settings.FakeTTL.Default)
				assert.Equal(t, "rule.example", r.Settings.SafeSNI)
				assert.Equal(t, map[string]bool{
					"fake-preflight": true, "fake-ttl.min": true, "safe-sni": true,
				}, r.set)
			},
		},
		{
			name: "quic rule inherits fake-ttl and safe-sni",
			raw: map[string][]map[string]any{quicRulesPath: {{
				"match": domains, "mode": "drop",
			}}},
			assert: func(t *testing.T, sets RuleSets) {
				require.Len(t, sets.QUIC, 1)
				s := sets.QUIC[0].Settings
				assert.Equal(t, QUICModeDrop, s.QUIC.Mode)
				assert.Equal(t, uint8(4), s.QUIC.FakePreflight)
				assert.Equal(t, base.Desync.FakeTTL, s.FakeTTL)
				assert.Equal(t, "base.example", s.SafeSNI)
			},
		},
		{
			name: "udp rule overlays udp and fake-ttl",
			raw: map[string][]map[string]any{udpRulesPath: {{
				"match":          domains,
				"fake-preflight": int64(6),
				"fake-ttl":       map[string]any{"offset": int64(-1)},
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
			name: "skip is not inherited",
			raw: map[string][]map[string]any{
				tlsRulesPath:  {{"match": domains}},
				quicRulesPath: {{"match": domains}},
				udpRulesPath:  {{"match": domains}},
			},
			assert: func(t *testing.T, sets RuleSets) {
				require.Len(t, sets.TLS, 1)
				require.Len(t, sets.QUIC, 1)
				require.Len(t, sets.UDP, 1)
				assert.False(t, sets.TLS[0].Settings.TLS.Skip)
				assert.False(t, sets.QUIC[0].Settings.QUIC.Skip)
				assert.False(t, sets.UDP[0].Settings.UDP.Skip)
				assert.Empty(t, sets.TLS[0].set)
			},
		},
		{
			name: "a rule's own skip applies",
			raw: map[string][]map[string]any{
				quicRulesPath: {{"match": domains, "skip": true}},
			},
			assert: func(t *testing.T, sets RuleSets) {
				require.Len(t, sets.QUIC, 1)
				assert.True(t, sets.QUIC[0].Settings.QUIC.Skip)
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
			path:    tlsRulesPath,
			rule:    map[string]any{"match": domains, "disorderr": true},
			wantErr: "desync.tls.rules[0]: unknown key 'disorderr'",
		},
		{
			name:    "section table in a rule",
			path:    tlsRulesPath,
			rule:    map[string]any{"match": domains, "desync": map[string]any{}},
			wantErr: "unknown key 'desync'",
		},
		{
			name:    "key of another kind",
			path:    connRulesPath,
			rule:    map[string]any{"match": domains, "fake-ttl": map[string]any{}},
			wantErr: "connection.rules[0]: unknown key 'fake-ttl'",
		},
		{
			name:    "safe-sni in a udp rule",
			path:    udpRulesPath,
			rule:    map[string]any{"match": domains, "safe-sni": "a.example"},
			wantErr: "unknown key 'safe-sni'",
		},
		{
			name: "unknown key in fake-ttl",
			path: quicRulesPath,
			rule: map[string]any{
				"match": domains, "fake-ttl": map[string]any{"minimum": int64(1)},
			},
			wantErr: "desync.quic.rules[0]: unknown key 'fake-ttl.minimum'",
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
			name:    "ipv6 in a tls rule",
			path:    tlsRulesPath,
			rule:    map[string]any{"match": domains, "ipv6": false},
			wantErr: "'ipv6' is not allowed here",
		},
		{
			name:    "ipv6 in a quic rule",
			path:    quicRulesPath,
			rule:    map[string]any{"match": domains, "ipv6": false},
			wantErr: "'ipv6' is not allowed here",
		},
		{
			name:    "ipv6 in a udp rule",
			path:    udpRulesPath,
			rule:    map[string]any{"match": domains, "ipv6": false},
			wantErr: "'ipv6' is not allowed here",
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
			path:    udpRulesPath,
			rule:    map[string]any{"skip": true},
			wantErr: "desync.udp.rules[0]: rule must have match attribute",
		},
		{
			name:    "match is not a table",
			path:    udpRulesPath,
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
			name:    "invalid value",
			path:    quicRulesPath,
			rule:    map[string]any{"match": domains, "mode": "block"},
			wantErr: "desync.quic.rules[0]: field \"mode\"",
		},
		{
			name:    "invalid safe-sni",
			path:    tlsRulesPath,
			rule:    map[string]any{"match": domains, "safe-sni": "1.2.3.4"},
			wantErr: `field "safe-sni"`,
		},
		{
			name: "fake-ttl out of range",
			path: udpRulesPath,
			rule: map[string]any{
				"match": domains, "fake-ttl": map[string]any{"min": int64(0)},
			},
			wantErr: "desync.udp.rules[0]: fake-ttl:",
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

func TestResolveRuleSets_split(t *testing.T) {
	rule := func(split string) map[string][]map[string]any {
		return map[string][]map[string]any{tlsRulesPath: {{
			"match":          map[string]any{"domains": []any{"a.example"}},
			"split":          split,
			"split-disorder": true,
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
		assert.ErrorContains(t, err, `desync.tls.rules[0]: field "split"`)
	})
}

// The names that were deprecated before 2.0.0 are unknown keys.
func TestResolveRuleSets_removedNames(t *testing.T) {
	domains := map[string]any{"domains": []any{"a.example"}}

	tcs := []struct {
		path string
		key  string
	}{
		{tlsRulesPath, "fake-count"},
		{tlsRulesPath, "fake-packet"},
		{tlsRulesPath, "custom-segments"},
		{tlsRulesPath, "chunk-size"},
		{tlsRulesPath, "split-mode"},
		{tlsRulesPath, "custom-split"},
		{tlsRulesPath, "disorder"},
		{udpRulesPath, "fake-count"},
		{udpRulesPath, "fake-packet"},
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
	sets, err := resolveRuleSets(map[string][]map[string]any{tlsRulesPath: {{
		"match":    map[string]any{"domains": []any{"a.example"}},
		"safe-sni": "a.example",
		"fake-ttl": map[string]any{"min": int64(2)},
	}}}, &base)
	require.NoError(t, err)
	rule := sets.TLS[0]

	tcs := []struct {
		name   string
		key    string
		expect bool
	}{
		{"own key", "safe-sni", true},
		{"own key in a table", "fake-ttl.min", true},
		{"table above an own key", "fake-ttl", true},
		{"key that only shares a prefix", "fake", false},
		{"deeper than an own key", "safe-sni.x", false},
		{"match is not an option", "match", false},
		{"inherited from the base", "split-disorder", false},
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
