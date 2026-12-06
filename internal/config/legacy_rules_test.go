package config

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ruleKinds returns the kinds of rule in sets that have a rule, in order.
func ruleKinds(sets RuleSets) []string {
	var kinds []string
	for kind, n := range map[string]int{
		"dns": len(sets.DNS), "conn": len(sets.Conn), "tls": len(sets.TLS),
		"quic": len(sets.QUIC), "udp": len(sets.UDP),
	} {
		if n > 0 {
			kinds = append(kinds, kind)
		}
	}
	slices.Sort(kinds)
	return kinds
}

func TestAppendLegacyRules(t *testing.T) {
	const match = "match = { domains = [\"a.example\"], cidrs = [\"192.0.2.0/24\"] }\n"
	wantMatch := RuleMatch{
		Domains: []string{"a.example"},
		CIDRs:   []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
	}

	tcs := []struct {
		name   string
		toml   string
		kinds  []string
		assert func(t *testing.T, sets RuleSets)
	}{
		{
			name:  "a rule that sets nothing adds no rule",
			toml:  "[[rules]]\n" + match,
			kinds: nil,
		},
		{
			name:  "options that set nothing add no rule",
			toml:  "[[rules]]\n" + match + "block = true\ndns.qtype = \"ipv4\"\n",
			kinds: nil,
		},
		{
			name: "every kind",
			toml: `
[[rules]]
name = "all"
priority = 7
` + match + `
dns.mode = "https"
connection.tcp-timeout = 100
desync.tls.disorder = true
desync.quic.mode = "drop"
desync.udp.fake-preflight = 2
`,
			kinds: []string{"conn", "dns", "quic", "tls", "udp"},
			assert: func(t *testing.T, sets RuleSets) {
				dns, conn := sets.DNS[0], sets.Conn[0]
				tls, quic, udp := sets.TLS[0], sets.QUIC[0], sets.UDP[0]
				for _, r := range []struct {
					name     string
					priority uint16
				}{
					{dns.Name, dns.Priority},
					{conn.Name, conn.Priority},
					{tls.Name, tls.Priority},
					{quic.Name, quic.Priority},
					{udp.Name, udp.Priority},
				} {
					assert.Equal(t, "all", r.name)
					assert.Equal(t, uint16(7), r.priority)
				}
				assert.Equal(t, DNSModeHTTPS, dns.Settings.Mode)
				assert.Equal(t, 100*time.Millisecond, conn.Settings.Conn.TCPTimeout)
				assert.True(t, tls.Settings.TLS.Disorder)
				assert.Equal(t, QUICModeDrop, quic.Settings.QUIC.Mode)
				assert.Equal(t, uint8(2), udp.Settings.UDP.FakePreflight)
				for _, got := range []RuleMatch{conn.Match, tls.Match, quic.Match, udp.Match} {
					assert.Equal(t, wantMatch, got)
				}
				assert.Equal(t, RuleMatch{Domains: wantMatch.Domains}, dns.Match,
					"dns rules match domains only")
				assert.Equal(t, map[string]bool{"mode": true}, dns.set)
				assert.Equal(t, map[string]bool{"tcp-timeout": true}, conn.set)
				assert.Equal(t, map[string]bool{"disorder": true}, tls.set)
				assert.Equal(t, map[string]bool{"mode": true}, quic.set)
				assert.Equal(t, map[string]bool{"fake-preflight": true}, udp.set)
			},
		},
		{
			name:  "only the kinds the rule sets",
			toml:  "[[rules]]\n" + match + "desync.tls.disorder = true\n",
			kinds: []string{"tls"},
		},
		{
			name:  "a cidr rule with dns options adds no dns rule",
			toml:  "[[rules]]\nmatch = { cidrs = [\"192.0.2.0/24\"] }\ndns.mode = \"https\"\n",
			kinds: nil,
		},
		{
			name:  "ipv6 = false gives a connection rule kept to IPv4",
			toml:  "[[rules]]\n" + match + "ipv6 = false\n",
			kinds: []string{"conn"},
			assert: func(t *testing.T, sets RuleSets) {
				r := sets.Conn[0]
				assert.Equal(t, wantMatch, r.Match)
				assert.False(t, r.Settings.IPv6)
				assert.True(t, r.Settings.IPv4Only)
				assert.Equal(t, map[string]bool{"ipv6": true}, r.set)
			},
		},
		{
			name:  "ipv6 = true gives a connection rule with IPv6",
			toml:  "[[rules]]\nmatch = { cidrs = [\"192.0.2.0/24\"] }\nipv6 = true\n",
			kinds: []string{"conn"},
			assert: func(t *testing.T, sets RuleSets) {
				assert.True(t, sets.Conn[0].Settings.IPv6)
				assert.False(t, sets.Conn[0].Settings.IPv4Only)
			},
		},
		{
			name:  "fake-ttl goes to every desync kind",
			toml:  "[[rules]]\n" + match + "desync.fake-ttl.min = 3\n",
			kinds: []string{"quic", "tls", "udp"},
			assert: func(t *testing.T, sets RuleSets) {
				want := map[string]bool{"fake-ttl.min": true}
				assert.Equal(t, want, sets.TLS[0].set)
				assert.Equal(t, want, sets.QUIC[0].set)
				assert.Equal(t, want, sets.UDP[0].set)
				assert.Equal(t, uint8(3), sets.UDP[0].Settings.FakeTTL.Min)
			},
		},
		{
			name:  "safe-sni goes to tls and quic",
			toml:  "[[rules]]\n" + match + "desync.safe-sni = \"rule.example\"\n",
			kinds: []string{"quic", "tls"},
			assert: func(t *testing.T, sets RuleSets) {
				assert.True(t, sets.TLS[0].IsSet("safe-sni"))
				assert.True(t, sets.QUIC[0].IsSet("safe-sni"))
				assert.Equal(t, "rule.example", sets.QUIC[0].Settings.SafeSNI)
			},
		},
		{
			name:  "https goes to tls under the new names",
			toml:  "[[rules]]\n" + match + "https = { fake-count = 3 }\n",
			kinds: []string{"tls"},
			assert: func(t *testing.T, sets RuleSets) {
				assert.Equal(t, map[string]bool{"fake-preflight": true}, sets.TLS[0].set)
				assert.Equal(t, uint8(3), sets.TLS[0].Settings.TLS.FakePreflight)
			},
		},
		{
			name:  "udp goes to udp",
			toml:  "[[rules]]\n" + match + "udp = { skip = true }\n",
			kinds: []string{"udp"},
			assert: func(t *testing.T, sets RuleSets) {
				assert.True(t, sets.UDP[0].Settings.UDP.Skip)
			},
		},
		{
			name:  "connection.default-fake-ttl goes to every desync kind",
			toml:  "[[rules]]\n" + match + "connection.default-fake-ttl = 20\n",
			kinds: []string{"quic", "tls", "udp"},
			assert: func(t *testing.T, sets RuleSets) {
				assert.Equal(t, map[string]bool{"fake-ttl.default": true}, sets.TLS[0].set)
				assert.Equal(t, uint8(19), sets.TLS[0].Settings.FakeTTL.Default)
			},
		},
		{
			name: "skip is not inherited",
			toml: "[desync.tls]\nskip = true\nfake-preflight = 2\n\n[[rules]]\n" + match +
				"desync.tls.disorder = true\n",
			kinds: []string{"tls"},
			assert: func(t *testing.T, sets RuleSets) {
				assert.False(t, sets.TLS[0].Settings.TLS.Skip)
				assert.Equal(t, uint8(2), sets.TLS[0].Settings.TLS.FakePreflight)
			},
		},
		{
			name: "cidrs are canonical",
			toml: "[[rules]]\nmatch = { cidrs = [\"::ffff:10.0.0.1/104\"] }\n" +
				"connection.tcp-timeout = 100\n",
			kinds: []string{"conn"},
			assert: func(t *testing.T, sets RuleSets) {
				assert.Equal(t,
					[]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
					sets.Conn[0].Match.CIDRs)
			},
		},
		{
			name: "after the new rules of the same kind",
			toml: `
[[rules]]
name = "legacy"
` + match + `
desync.tls.disorder = true

[[desync.tls.rules]]
name = "new"
priority = 1
` + match + `
fake-preflight = 1
`,
			kinds: []string{"tls"},
			assert: func(t *testing.T, sets RuleSets) {
				require.Len(t, sets.TLS, 2)
				assert.Equal(t, "new", sets.TLS[0].Name)
				assert.Equal(t, "legacy", sets.TLS[1].Name)
			},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			cfg, _ := runWithTOML(t, tc.toml)
			require.Equal(t, tc.kinds, ruleKinds(cfg.RuleSets))
			if tc.assert != nil {
				tc.assert(t, cfg.RuleSets)
			}
		})
	}
}

func TestAppendLegacyRules_Deprecation(t *testing.T) {
	const match = "match = { domains = [\"a.example\"] }\n"
	tcs := []struct {
		name string
		toml string
		want int
	}{
		{
			name: "once for several rules",
			toml: "[[rules]]\n" + match + "[[rules]]\n" + match,
			want: 1,
		},
		{name: "once for a rule that sets nothing", toml: "[[rules]]\n" + match, want: 1},
		{name: "not for the new rules", toml: "[[desync.tls.rules]]\n" + match, want: 0},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			_, warns := runWithTOML(t, tc.toml)
			assert.Len(t, warns, tc.want)
			assert.Empty(t, withoutRulesDeprecated(warns))
		})
	}
}
