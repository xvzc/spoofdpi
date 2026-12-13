package serve

import (
	"bytes"
	"net"
	"runtime"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/xvzc/spoofdpi/internal/config"
)

func TestLogTUNNotes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("TUN mode is rejected on Windows, so its notes are never logged there")
	}
	const (
		noIPv4     = "warn: the host has no IPv4 egress; TUN mode does not capture IPv4"
		noIPv6     = "warn: the host has no IPv6 egress; TUN mode does not capture IPv6"
		ipv4Bypass = "warn: IPv4 traffic bypasses spoofdpi in TUN mode; " +
			"add ipv4 to ip-families (--conn-ip-families ipv4,ipv6)"
		ipv6Bypass = "warn: IPv6 traffic bypasses spoofdpi in TUN mode; " +
			"add ipv6 to ip-families (--conn-ip-families ipv4,ipv6), or disable IPv6 on the system"
		ignoredInfo = "info: the rules' ip-families and the dns settings are ignored in TUN mode"
	)
	tunConfig := func(families config.IPFamily) *config.Config {
		return familyConfig(tunMode, families)
	}
	v6 := egress6(directEgress)
	dual := startupNet{V4: directEgress, V6: v6}
	ipv4OnlyNet := startupNet{V4: directEgress}
	ipv6OnlyNet := startupNet{Kind: netIPv6Only, V6: v6}

	tcs := []struct {
		name    string
		cfg     *config.Config
		startup startupNet
		// hasIPv6Egress tells that the host has an IPv6 route with a
		// source address that TUN mode can use.
		hasIPv6Egress bool
		want          []string
	}{
		{
			name:          "both captured",
			cfg:           tunConfig(both),
			startup:       dual,
			hasIPv6Egress: true,
		},
		{
			name:          "ipv4 left out with an ipv4 egress",
			cfg:           tunConfig(config.IPFamilyIPv6),
			startup:       dual,
			hasIPv6Egress: true,
			want:          []string{ipv4Bypass},
		},
		{
			name:          "ipv6 left out with an ipv6 egress",
			cfg:           tunConfig(config.IPFamilyIPv4),
			startup:       dual,
			hasIPv6Egress: true,
			want:          []string{ipv6Bypass},
		},
		{
			name:    "ipv6 left out without a usable ipv6 source",
			cfg:     tunConfig(config.IPFamilyIPv4),
			startup: dual,
		},
		{
			name:    "ipv4-only host",
			cfg:     tunConfig(both),
			startup: ipv4OnlyNet,
			want:    []string{noIPv6},
		},
		{
			name:    "ipv6 without a usable ipv6 source",
			cfg:     tunConfig(both),
			startup: dual,
			want:    []string{noIPv6},
		},
		{
			name:          "ipv6-only network",
			cfg:           tunConfig(both),
			startup:       ipv6OnlyNet,
			hasIPv6Egress: true,
			want:          []string{noIPv4},
		},
		{
			name:          "ipv6 alone on an ipv6-only network",
			cfg:           tunConfig(config.IPFamilyIPv6),
			startup:       ipv6OnlyNet,
			hasIPv6Egress: true,
		},
		{
			name:          "ipv4 alone on an ipv6-only network",
			cfg:           tunConfig(config.IPFamilyIPv4),
			startup:       ipv6OnlyNet,
			hasIPv6Egress: true,
			want:          []string{noIPv4, ipv6Bypass},
		},
		{
			name:    "ipv6 alone on an ipv4-only host",
			cfg:     tunConfig(config.IPFamilyIPv6),
			startup: ipv4OnlyNet,
			want:    []string{ipv4Bypass, noIPv6},
		},
		{
			name: "a connection rule setting ip-families",
			cfg: loadConfig(t, "[[conn.rules]]\nmatch = { domains = [\"a.test\"] }\n"+
				"ip-families = [\"ipv4\", \"ipv6\"]\n", "--app-mode", "tun", "--freebsd-fib", "2"),
			startup:       dual,
			hasIPv6Egress: true,
			want:          []string{ignoredInfo},
		},
		{
			name: "global dns settings",
			cfg: func() *config.Config {
				cfg := tunConfig(both)
				cfg.DNS.Mode = config.DNSModeHTTPS
				return cfg
			}(),
			startup:       dual,
			hasIPv6Egress: true,
			want:          []string{ignoredInfo},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer

			logTUNNotes(zerolog.New(&buf), tc.startup, tc.hasIPv6Egress, tc.cfg)

			assert.Equal(t, tc.want, logLines(t, &buf))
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
			"connection rule with ip-families",
			"[[conn.rules]]\nmatch = { domains = [\"a.test\"] }\nip-families = [\"ipv4\"]\n",
			true,
		},
		{
			"connection rule without ip-families",
			"[[conn.rules]]\nmatch = { domains = [\"a.test\"] }\ntcp-timeout = 5000\n",
			false,
		},
		{
			"desync rule",
			"[[desync.rules]]\nmatch = { domains = [\"a.test\"] }\ntls-skip = true\n",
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
	t.Run("global ip-families alone", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.Conn.IPFamilies = config.IPFamilyIPv4
		assert.False(t, tunIgnoresSettings(cfg))
	})
	t.Run("addr", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.DNS.Addr = net.TCPAddr{IP: net.ParseIP("1.1.1.1"), Port: 53}
		assert.True(t, tunIgnoresSettings(cfg))
	})
}
