package serve

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/samber/lo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/netconfig/sysproxy"
	"github.com/xvzc/spoofdpi/internal/netconfig/tunroute"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/proxy/intercept"
	"github.com/xvzc/spoofdpi/internal/sysnet/egress"
)

func TestNetworkConfigFatal(t *testing.T) {
	assert.True(t, networkConfigFatal(config.AppModeTUN),
		"the TUN server has no traffic without its routes")
	assert.False(t, networkConfigFatal(config.AppModeHTTP),
		"the HTTP proxy works without the system proxy")
	assert.False(t, networkConfigFatal(config.AppModeSOCKS5),
		"the SOCKS5 proxy works without the system proxy")
	assert.False(t, networkConfigFatal(config.AppModeIntercept),
		"the intercept proxy has no network config")
}

// TUN mode captures a family of the global ip-families that the host has an
// egress for, and with IPv6 the NAT64 prefixes, as the traffic to them is
// IPv6 traffic.
func TestTUNOptions(t *testing.T) {
	egress4 := &egress.Egress{Iface: net.Interface{Index: 4, Name: "en0"}}
	egress6 := &egress.Egress{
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
		want           tunroute.Options
		wantNAT64Calls int
	}{
		{
			name:    "both families, dual-stack",
			startup: dual,
			cfg:     tunConfig(both, true),
			want: tunroute.Options{
				Egress4: egress4, Egress6: egress6, NAT64Prefixes: nat64Prefixes, FreeBSDFIB: 3,
			},
			wantNAT64Calls: 1,
		},
		{
			name:    "both families, ipv6-only network",
			startup: ipv6OnlyNet,
			cfg:     tunConfig(both, true),
			want: tunroute.Options{
				Egress6: egress6, NAT64Prefixes: nat64Prefixes, FreeBSDFIB: 3,
			},
			wantNAT64Calls: 1,
		},
		{
			name:    "both families, ipv6-only network, without auto-configure-network",
			startup: ipv6OnlyNet,
			cfg:     tunConfig(both, false),
			want:    tunroute.Options{Egress6: egress6, FreeBSDFIB: 3},
		},
		{
			name:    "ipv4 alone, dual-stack",
			startup: dual,
			cfg:     tunConfig(config.IPFamilyIPv4, true),
			want:    tunroute.Options{Egress4: egress4, FreeBSDFIB: 3},
		},
		{
			name:    "ipv4 alone, ipv6-only network: nothing to capture",
			startup: ipv6OnlyNet,
			cfg:     tunConfig(config.IPFamilyIPv4, true),
			want:    tunroute.Options{FreeBSDFIB: 3},
		},
		{
			name:    "ipv6 alone, dual-stack",
			startup: dual,
			cfg:     tunConfig(config.IPFamilyIPv6, true),
			want: tunroute.Options{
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
			want: tunroute.Options{
				Egress6: egress6, NAT64Prefixes: nat64Prefixes, FreeBSDFIB: 3,
			},
			wantNAT64Calls: 1,
		},
		{
			name:    "ipv6 alone, ipv4-only host: nothing to capture",
			startup: ipv4OnlyNet,
			cfg:     tunConfig(config.IPFamilyIPv6, true),
			want:    tunroute.Options{IPv4Excluded: true, FreeBSDFIB: 3},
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

func TestCreateProxy_NoPcap(t *testing.T) {
	// Setup configuration that dAppModeHTTP PCAP (root privileges)
	cfg := &config.Config{}

	// App Config
	cfg.App = config.AppOptions{
		Mode:       config.AppModeHTTP,
		ListenAddr: net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0},
	}

	// Conn Config
	cfg.Conn = config.ConnOptions{
		TCPTimeout:     time.Duration(0),
		UDPIdleTimeout: time.Duration(0),
		IPFamilies:     config.IPFamilyIPv4,
	}

	// Desync Config (Ensure TLSFakePreflight is 0 to disable PCAP)
	cfg.Desync = config.DesyncOptions{
		FakeTTLDefault: uint8(64),
		TLSSplit: config.TLSSplit{
			Mode:       config.TLSSplitChunk,
			ChunkSizes: []int{10},
		},
		TLSSplitDisorder:     false,
		TLSFakePreflight:     uint8(0),
		TLSFakePreflightData: []byte{},
		TLSSkip:              false,
	}

	// Rules
	cfg.Rules = config.RuleSets{}

	// DNS Config
	cfg.DNS = config.DNSOptions{
		Mode:     config.DNSModeUDP,
		Addr:     net.TCPAddr{IP: net.ParseIP("8.8.8.8"), Port: 53},
		HTTPSURL: "https://dns.google/dns-query",
	}

	logger := zerolog.Nop()
	p, netConfig, err := createProxy(context.Background(), logger, cfg)
	require.NoError(t, err)
	assert.NotNil(t, p)
	assert.False(t, networkConfigFatal(cfg.App.Mode))
	assert.IsType(t, &sysproxy.Proxy{}, netConfig)
}

func TestCreateProxy_WithRules(t *testing.T) {
	cfg := &config.Config{}

	// App Config
	cfg.App = config.AppOptions{
		Mode:       config.AppModeHTTP,
		ListenAddr: net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0},
	}

	// Conn Config
	cfg.Conn = config.ConnOptions{
		TCPTimeout:     time.Duration(0),
		UDPIdleTimeout: time.Duration(0),
		IPFamilies:     config.IPFamilyIPv4,
	}

	// Desync Config
	cfg.Desync = config.DesyncOptions{
		FakeTTLDefault:   uint8(64),
		TLSFakePreflight: uint8(0),
	}

	// One rule of each kind
	cfg.Rules = config.RuleSets{
		DNS: []config.Rule[config.DNSPatch]{
			{
				Name:  "test-dns-rule",
				Match: config.RuleMatch{Domains: []string{"example.com"}},
				Patch: config.DNSPatch{Mode: lo.ToPtr(config.DNSModeSystem)},
			},
		},
		TLS: []config.Rule[config.DesyncPatch]{
			{
				Name:  "test-tls-rule",
				Match: config.RuleMatch{Domains: []string{"example.com"}},
				Patch: config.DesyncPatch{TLSSkip: lo.ToPtr(true)},
			},
		},
	}

	// DNS Config
	cfg.DNS = config.DNSOptions{
		Mode:     config.DNSModeUDP,
		Addr:     net.TCPAddr{IP: net.ParseIP("8.8.8.8"), Port: 53},
		HTTPSURL: "https://dns.google/dns-query",
	}

	logger := zerolog.Nop()
	p, netConfig, err := createProxy(context.Background(), logger, cfg)
	require.NoError(t, err)
	assert.NotNil(t, p)
	assert.False(t, networkConfigFatal(cfg.App.Mode))
	assert.IsType(t, &sysproxy.Proxy{}, netConfig)
}

// TestCreateProxy_Intercept checks that intercept mode opens the senders,
// learns from the interceptor's SYN/ACKs instead of a capture handle, and
// sets up no UDP stack, even with UDP fake packets configured.
func TestCreateProxy_Intercept(t *testing.T) {
	finder := fakeRouteFinder{
		egress4: directEgress,
		err6:    errNoRoute6,
	}
	opener := &senderOpener{}
	savedFinder, savedOpeners := osRouteFinder, osStackOpeners
	t.Cleanup(func() { osRouteFinder, osStackOpeners = savedFinder, savedOpeners })
	osRouteFinder = finder.finder()
	osStackOpeners = stackOpeners{
		sender: opener.open,
		capture: func(iface *net.Interface) (liveCapture, error) {
			t.Errorf("intercept mode opened a capture handle on %s", iface.Name)
			return nil, errors.New("no capture in intercept mode")
		},
	}

	tcs := []struct {
		name   string
		config func(cfg *config.Config)
	}{
		{name: "without fake packets", config: func(*config.Config) {}},
		{name: "with tcp and udp fake packets", config: func(cfg *config.Config) {
			cfg.Desync.TLSFakePreflight = 1
			cfg.Desync.UDPFakePreflight = 1
			cfg.Desync.SafeSNI = "www.example.com"
		}},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			opener.opened = nil
			cfg := config.DefaultConfig()
			cfg.App.Mode = config.AppModeIntercept
			cfg.Conn.IPFamilies = config.IPFamilyIPv4
			tc.config(cfg)

			p, netConfig, err := createProxy(context.Background(), zerolog.Nop(), cfg)

			require.NoError(t, err)
			assert.IsType(t, &intercept.Proxy{}, p)
			assert.Equal(t, noNetworkConfig{}, netConfig)
			assert.Equal(t, []netutil.Family{netutil.FamilyV4}, opener.opened)
			assert.Equal(t, runtime.GOOS == "linux", opener.pinned[netutil.FamilyV4],
				"the senders are marked on Linux")
		})
	}
}
