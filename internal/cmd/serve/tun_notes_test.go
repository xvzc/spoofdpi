package serve

import (
	"bytes"
	"net"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/xvzc/spoofdpi/internal/config"
)

func TestLogTUNNotes(t *testing.T) {
	const (
		bypassWarn = "IPv6 traffic bypasses spoofdpi in TUN mode"
		enableHint = "remove `ipv6 = false` or --ipv6=false, or disable IPv6 on the system"
		noRouteOff = "IPv6 was disabled because no usable IPv6 route was found; " +
			"IPv6 traffic bypasses spoofdpi in TUN mode; " +
			"disable IPv6 on the system to keep it from leaking"
		ignoredInfo = "the rules' ipv6 and the dns settings are ignored in TUN mode"
	)

	tunConfig := func(edit func(cfg *config.Config)) *config.Config {
		cfg := config.DefaultConfig()
		cfg.App.Mode = config.AppModeTUN
		if edit != nil {
			edit(cfg)
		}
		return cfg
	}

	tcs := []struct {
		name          string
		cfg           *config.Config
		hasIPv6Egress bool
		ipv6Off       ipv6OffCause
		want          []string
		notWant       []string
	}{
		{
			name:          "ipv6 disabled for no route, with IPv6 egress",
			cfg:           tunConfig((*config.Config).DisableIPv6),
			hasIPv6Egress: true,
			ipv6Off:       ipv6OffNoRoute,
			want:          []string{noRouteOff},
			notWant:       []string{enableHint},
		},
		{
			name:    "ipv6 disabled for no route, without IPv6 egress",
			cfg:     tunConfig((*config.Config).DisableIPv6),
			ipv6Off: ipv6OffNoRoute,
			notWant: []string{noRouteOff, bypassWarn},
		},
		{
			name:          "ipv6 off with IPv6 egress",
			cfg:           tunConfig((*config.Config).DisableIPv6),
			hasIPv6Egress: true,
			want:          []string{bypassWarn, enableHint},
			notWant:       []string{ignoredInfo, noRouteOff},
		},
		{
			name:          "ipv6 off without IPv6 egress",
			cfg:           tunConfig((*config.Config).DisableIPv6),
			hasIPv6Egress: false,
			notWant:       []string{bypassWarn, ignoredInfo},
		},
		{
			name:          "ipv6 on with IPv6 egress",
			cfg:           tunConfig(nil),
			hasIPv6Egress: true,
			notWant:       []string{bypassWarn, ignoredInfo},
		},
		{
			name: "a connection rule setting ipv6",
			cfg: loadConfig(t,
				"[[connection.rules]]\nmatch = { domains = [\"a.test\"] }\nipv6 = true\n"),
			hasIPv6Egress: true,
			want:          []string{ignoredInfo},
			notWant:       []string{bypassWarn},
		},
		{
			name: "a connection rule leaving ipv6 unset",
			cfg: func() *config.Config {
				cfg := loadConfig(
					t,
					"[[connection.rules]]\nmatch = { domains = [\"a.test\"] }\ntcp-timeout = 5000\n",
				)
				cfg.DisableIPv6()
				return cfg
			}(),
			hasIPv6Egress: true,
			want:          []string{bypassWarn},
			notWant:       []string{ignoredInfo},
		},
		{
			name: "global dns settings",
			cfg: tunConfig(func(cfg *config.Config) {
				cfg.DNS.Mode = config.DNSModeHTTPS
			}),
			want: []string{ignoredInfo},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			logTUNNotes(zerolog.New(&buf), tc.cfg, tc.hasIPv6Egress, tc.ipv6Off)
			for _, s := range tc.want {
				assert.Contains(t, buf.String(), s)
			}
			for _, s := range tc.notWant {
				assert.NotContains(t, buf.String(), s)
			}
		})
	}
}

func TestTUNIgnoresSettings(t *testing.T) {
	tcs := []struct {
		name   string
		toml   string
		expect bool
	}{
		{"defaults", "", false},
		{
			"dns rule",
			"[[dns.rules]]\nmatch = { domains = [\"a.test\"] }\nmode = \"system\"\n",
			true,
		},
		{
			"connection rule with ipv6",
			"[[connection.rules]]\nmatch = { domains = [\"a.test\"] }\nipv6 = false\n",
			true,
		},
		{
			"connection rule without ipv6",
			"[[connection.rules]]\nmatch = { domains = [\"a.test\"] }\ntcp-timeout = 5000\n",
			false,
		},
		{
			"legacy rule with ipv6",
			"[[rules]]\nmatch = { domains = [\"a.test\"] }\nipv6 = false\n",
			true,
		},
		{
			"legacy rule with dns",
			"[[rules]]\nmatch = { domains = [\"a.test\"] }\ndns = { mode = \"system\" }\n",
			true,
		},
		{
			"legacy rule with desync only",
			"[[rules]]\nmatch = { domains = [\"a.test\"] }\ndesync = { tls = { skip = true } }\n",
			false,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			cfg := loadConfig(t, tc.toml)
			assert.Equal(t, tc.expect, tunIgnoresSettings(cfg))
		})
	}

	t.Run("global dns settings", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.DNS.Timeout = time.Second
		assert.True(t, tunIgnoresSettings(cfg))
	})
	t.Run("query type alone", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.DNS.QType = config.DNSQueryAll
		assert.False(t, tunIgnoresSettings(cfg))
	})
	t.Run("addr", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.DNS.Addr = net.TCPAddr{IP: net.ParseIP("1.1.1.1"), Port: 53}
		assert.True(t, tunIgnoresSettings(cfg))
	})
}
