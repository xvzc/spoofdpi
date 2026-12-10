package serve

import (
	"net"
	"net/netip"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/netconfig"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/sysnet/route"
)

func TestNetworkConfigFatal(t *testing.T) {
	assert.True(t, networkConfigFatal(config.AppModeTUN),
		"the TUN server has no traffic without its routes")
	assert.False(t, networkConfigFatal(config.AppModeHTTP),
		"the HTTP proxy works without the system proxy")
	assert.False(t, networkConfigFatal(config.AppModeSOCKS5),
		"the SOCKS5 proxy works without the system proxy")
}

// TUN mode captures a family of the global ip-families that the host has an
// egress for, and with IPv6 the NAT64 prefixes, as the traffic to them is
// IPv6 traffic.
func TestTUNOptions(t *testing.T) {
	egress4 := &route.Egress{Iface: net.Interface{Index: 4, Name: "en0"}}
	egress6 := &route.Egress{
		Family: netutil.FamilyV6,
		Iface:  net.Interface{Index: 4, Name: "en0"},
	}
	wkp := mustNAT64Prefixes(t, "64:ff9b::/96")
	nat64Prefixes := []netip.Prefix{netip.MustParsePrefix("64:ff9b::/96")}
	dual := startupNet{V4: egress4, V6: egress6}
	ipv4OnlyNet := startupNet{V4: egress4}
	ipv6OnlyNet := startupNet{Kind: netIPv6Only, V6: egress6}
	tunConfig := func(families config.IPFamily, autoConfigure bool) *config.Config {
		cfg := familyConfig(tunMode, families)
		cfg.App.AutoConfigureNetwork = autoConfigure
		cfg.App.FreebsdFIB = 3
		return cfg
	}

	tcs := []struct {
		name           string
		startup        startupNet
		cfg            *config.Config
		want           netconfig.TUNOptions
		wantNAT64Calls int
	}{
		{
			name:    "both families, dual-stack",
			startup: dual,
			cfg:     tunConfig(both, true),
			want: netconfig.TUNOptions{
				Egress4: egress4, Egress6: egress6, NAT64Prefixes: nat64Prefixes, FreeBSDFIB: 3,
			},
			wantNAT64Calls: 1,
		},
		{
			name:    "both families, ipv6-only network",
			startup: ipv6OnlyNet,
			cfg:     tunConfig(both, true),
			want: netconfig.TUNOptions{
				Egress6: egress6, NAT64Prefixes: nat64Prefixes, FreeBSDFIB: 3,
			},
			wantNAT64Calls: 1,
		},
		{
			name:    "both families, ipv6-only network, without auto-configure-network",
			startup: ipv6OnlyNet,
			cfg:     tunConfig(both, false),
			want:    netconfig.TUNOptions{Egress6: egress6, FreeBSDFIB: 3},
		},
		{
			name:    "ipv4 alone, dual-stack",
			startup: dual,
			cfg:     tunConfig(config.IPFamilyIPv4, true),
			want:    netconfig.TUNOptions{Egress4: egress4, FreeBSDFIB: 3},
		},
		{
			name:    "ipv4 alone, ipv6-only network: nothing to capture",
			startup: ipv6OnlyNet,
			cfg:     tunConfig(config.IPFamilyIPv4, true),
			want:    netconfig.TUNOptions{FreeBSDFIB: 3},
		},
		{
			name:    "ipv6 alone, dual-stack",
			startup: dual,
			cfg:     tunConfig(config.IPFamilyIPv6, true),
			want: netconfig.TUNOptions{
				Egress6:       egress6,
				IPv4Excluded:  true,
				NAT64Prefixes: nat64Prefixes,
				FreeBSDFIB:    3,
			},
			wantNAT64Calls: 1,
		},
		{
			name:    "ipv6 alone, ipv6-only network captures the nat64 prefixes",
			startup: ipv6OnlyNet,
			cfg:     tunConfig(config.IPFamilyIPv6, true),
			want: netconfig.TUNOptions{
				Egress6: egress6, NAT64Prefixes: nat64Prefixes, FreeBSDFIB: 3,
			},
			wantNAT64Calls: 1,
		},
		{
			name:    "ipv6 alone, ipv4-only host: nothing to capture",
			startup: ipv4OnlyNet,
			cfg:     tunConfig(config.IPFamilyIPv6, true),
			want:    netconfig.TUNOptions{IPv4Excluded: true, FreeBSDFIB: 3},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			got := tunOptions(
				zerolog.Nop(),
				tc.startup,
				countingDiscover(zerolog.Nop(), &calls, wkp),
				tc.cfg,
			)
			assert.Equal(t, tc.want, got)
			assert.Equal(
				t,
				tc.wantNAT64Calls,
				calls,
				"the prefixes are looked up when captured",
			)
		})
	}
}
