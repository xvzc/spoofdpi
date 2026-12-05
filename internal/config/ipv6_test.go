package config

import (
	"testing"

	"github.com/samber/lo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIPv6Option(t *testing.T) {
	const warnExperimental = "'ipv6' is an experimental feature"

	t.Run("default config has ipv6 on", func(t *testing.T) {
		cfg := DefaultConfig()
		assert.True(t, cfg.App.IPv6)
		assert.True(t, cfg.IPv6)
	})

	t.Run("on by default", func(t *testing.T) {
		cfg, warns := runWithTOML(t, "")
		assert.True(t, cfg.App.IPv6)
		assert.True(t, cfg.IPv6)
		assert.Equal(t, DNSQueryAll, cfg.DNS.QType)
		assert.NotContains(t, warns, warnExperimental)
	})

	t.Run("on by default in every mode", func(t *testing.T) {
		for _, mode := range []string{"http", "socks5", "tun"} {
			// tun mode needs a FIB on FreeBSD.
			cfg, _ := runWithTOML(t, "", "--app-mode", mode, "--freebsd-fib", "2")
			assert.True(t, cfg.App.IPv6, mode)
			assert.True(t, cfg.IPv6Enabled(), mode)
		}
	})

	t.Run("app section off", func(t *testing.T) {
		cfg, warns := runWithTOML(t, "[app]\nipv6 = false\n")
		assert.False(t, cfg.App.IPv6)
		assert.False(t, cfg.IPv6)
		assert.Equal(t, DNSQueryIPv4, cfg.DNS.QType)
		assert.False(t, cfg.IPv6Enabled())
		assert.NotContains(t, warns, warnExperimental)
	})

	t.Run("flag off", func(t *testing.T) {
		cfg, warns := runWithTOML(t, "", "--ipv6=false")
		assert.False(t, cfg.App.IPv6)
		assert.False(t, cfg.IPv6)
		assert.Equal(t, DNSQueryIPv4, cfg.DNS.QType)
		assert.False(t, cfg.IPv6Enabled())
		assert.NotContains(t, warns, warnExperimental)
	})

	t.Run("flag on wins over the app section off", func(t *testing.T) {
		cfg, warns := runWithTOML(t, "[app]\nipv6 = false\n", "--ipv6")
		assert.True(t, cfg.App.IPv6)
		assert.NotContains(t, warns, warnExperimental)
	})

	t.Run("flag", func(t *testing.T) {
		cfg, warns := runWithTOML(t, "", "--ipv6")
		assert.True(t, cfg.App.IPv6)
		assert.True(t, cfg.IPv6)
		assert.NotContains(t, warns, warnExperimental)
	})

	t.Run("app section", func(t *testing.T) {
		cfg, warns := runWithTOML(t, "[app]\nipv6 = true\n")
		assert.True(t, cfg.App.IPv6)
		assert.True(t, cfg.IPv6)
		assert.NotContains(t, warns, warnExperimental)
	})

	t.Run("flag wins over the app section", func(t *testing.T) {
		cfg, warns := runWithTOML(t, "[app]\nipv6 = true\n", "--ipv6=false")
		assert.False(t, cfg.App.IPv6)
		assert.False(t, cfg.IPv6)
		assert.NotContains(t, warns, warnExperimental)
	})

	t.Run("non-bool value", func(t *testing.T) {
		_, _, err := runCmd(t, "[app]\nipv6 = \"yes\"\n")
		assert.ErrorContains(t, err, `field "ipv6"`)
	})
}

func TestIPv6Option_Rules(t *testing.T) {
	const rules = `
[[rules]]
name = "unset"
match = { domains = ["a.example"] }

[[rules]]
name = "on"
match = { domains = ["b.example"] }
ipv6 = true

[[rules]]
name = "off"
match = { domains = ["c.example"] }
ipv6 = false
`

	tcs := []struct {
		name   string
		global string
		want   []bool // per rule: unset, on, off
	}{
		{"global off", "[app]\nipv6 = false\n", []bool{false, true, false}},
		{"global on", "", []bool{true, true, false}},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			cfg, _ := runWithTOML(t, tc.global+rules)
			require.Len(t, cfg.Rules, len(tc.want))
			for i, want := range tc.want {
				assert.Equal(t, want, cfg.Rules[i].Config.IPv6, cfg.Rules[i].Name)
			}
		})
	}

	t.Run("only a rule's own ipv6 is kept", func(t *testing.T) {
		cfg, _ := runWithTOML(t, rules, "--ipv6")
		require.Len(t, cfg.Rules, 3)
		assert.Nil(t, cfg.Rules[0].IPv6)
		assert.Equal(t, lo.ToPtr(true), cfg.Rules[1].IPv6)
		assert.Equal(t, lo.ToPtr(false), cfg.Rules[2].IPv6)
	})

	t.Run("rule inherits the flag", func(t *testing.T) {
		cfg, _ := runWithTOML(t, rules, "--ipv6")
		require.Len(t, cfg.Rules, 3)
		assert.True(t, cfg.Rules[0].Config.IPv6)
		assert.False(t, cfg.Rules[2].Config.IPv6)
	})

	t.Run("non-bool value", func(t *testing.T) {
		_, _, err := runCmd(t, `
[[rules]]
match = { domains = ["a.example"] }
ipv6 = 1
`)
		assert.ErrorContains(t, err, "rule 0: ipv6")
	})
}

func TestConfig_DisableIPv6(t *testing.T) {
	const rules = `
[[rules]]
name = "unset"
match = { domains = ["a.example"] }

[[rules]]
name = "on"
match = { domains = ["b.example"] }
ipv6 = true

[[rules]]
name = "off"
match = { domains = ["c.example"] }
ipv6 = false
`
	for _, mode := range []string{"http", "tun"} {
		t.Run(mode, func(t *testing.T) {
			// tun mode needs a FIB on FreeBSD.
			cfg, _ := runWithTOML(
				t,
				rules,
				"--ipv6",
				"--app-mode",
				mode,
				"--freebsd-fib",
				"2",
			)
			require.True(t, cfg.IPv6Enabled())
			require.Equal(t, DNSQueryAll, cfg.DNS.QType)

			cfg.DisableIPv6()

			assert.False(t, cfg.IPv6Enabled())
			assert.False(t, cfg.App.IPv6)
			assert.False(t, cfg.IPv6)
			assert.Equal(t, DNSQueryIPv4, cfg.DNS.QType)
			require.Len(t, cfg.Rules, 3)
			for _, r := range cfg.Rules {
				assert.False(t, r.Config.IPv6, r.Name)
				assert.Equal(t, DNSQueryIPv4, r.Config.DNS.QType, r.Name)
			}

			// The rules' own ipv6 is kept: "off" still keeps to IPv4.
			assert.Nil(t, cfg.Rules[0].IPv6)
			assert.Equal(t, lo.ToPtr(true), cfg.Rules[1].IPv6)
			assert.Equal(t, lo.ToPtr(false), cfg.Rules[2].IPv6)
			assert.False(t, cfg.Rules[1].IPv4Only())
			assert.True(t, cfg.Rules[2].IPv4Only())
		})
	}
}

func TestConfig_IPv6Enabled(t *testing.T) {
	ruleWith := func(ipv6 bool) Rule {
		return Rule{Config: RuntimeConfig{IPv6: ipv6}}
	}

	tcs := []struct {
		name   string
		config Config
		expect bool
	}{
		{
			name:   "off",
			config: Config{App: AppOptions{Mode: AppModeHTTP}},
			expect: false,
		},
		{
			name:   "global on",
			config: Config{App: AppOptions{Mode: AppModeHTTP, IPv6: true}},
			expect: true,
		},
		{
			name: "a rule on",
			config: Config{
				App:   AppOptions{Mode: AppModeSOCKS5},
				Rules: []Rule{ruleWith(false), ruleWith(true)},
			},
			expect: true,
		},
		{
			name: "rules off",
			config: Config{
				App:   AppOptions{Mode: AppModeSOCKS5},
				Rules: []Rule{ruleWith(false)},
			},
			expect: false,
		},
		{
			name:   "tun with global on",
			config: Config{App: AppOptions{Mode: AppModeTUN, IPv6: true}},
			expect: true,
		},
		{
			name: "tun ignores the rules",
			config: Config{
				App:   AppOptions{Mode: AppModeTUN},
				Rules: []Rule{ruleWith(true)},
			},
			expect: false,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expect, tc.config.IPv6Enabled())
		})
	}
}

func TestRule_IPv4Only(t *testing.T) {
	tcs := []struct {
		name   string
		rule   *Rule
		expect bool
	}{
		{"nil receiver", nil, false},
		{"inherits", &Rule{Config: RuntimeConfig{IPv6: false}}, false},
		{"sets on", &Rule{IPv6: lo.ToPtr(true)}, false},
		{"sets off", &Rule{IPv6: lo.ToPtr(false)}, true},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expect, tc.rule.IPv4Only())
		})
	}
}

func TestDNSQueryType_followsIPv6(t *testing.T) {
	const rules = `
[[rules]]
name = "unset"
match = { domains = ["a.example"] }

[[rules]]
name = "on"
match = { domains = ["b.example"] }
ipv6 = true

[[rules]]
name = "off"
match = { domains = ["c.example"] }
ipv6 = false
`

	tcs := []struct {
		name      string
		args      []string
		wantBase  DNSQueryType
		wantRules []DNSQueryType // unset, on, off
	}{
		{
			name:      "ipv6 off",
			args:      []string{"--ipv6=false"},
			wantBase:  DNSQueryIPv4,
			wantRules: []DNSQueryType{DNSQueryIPv4, DNSQueryAll, DNSQueryIPv4},
		},
		{
			name:      "ipv6 on",
			args:      []string{"--ipv6"},
			wantBase:  DNSQueryAll,
			wantRules: []DNSQueryType{DNSQueryAll, DNSQueryAll, DNSQueryIPv4},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			cfg, _ := runWithTOML(t, rules, tc.args...)
			assert.Equal(t, tc.wantBase, cfg.DNS.QType)
			require.Len(t, cfg.Rules, len(tc.wantRules))
			for i, want := range tc.wantRules {
				assert.Equal(t, want, cfg.Rules[i].Config.DNS.QType, cfg.Rules[i].Name)
			}
		})
	}
}
