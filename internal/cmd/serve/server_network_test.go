//go:build network

package serve

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/samber/lo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/netconfig"
)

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
	assert.IsType(t, &netconfig.SystemProxy{}, netConfig)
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
	assert.IsType(t, &netconfig.SystemProxy{}, netConfig)
}
