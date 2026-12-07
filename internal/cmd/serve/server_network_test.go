//go:build network

package serve

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/rs/zerolog"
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
	}

	cfg.Desync.FakeTTL = config.FakeTTLOptions{
		Default: uint8(64),
	}

	// HTTPS Config (Ensure FakePreflight is 0 to disable PCAP)
	cfg.Desync.TLS = config.HTTPSOptions{
		Split: config.TLSSplit{
			Mode:       config.TLSSplitChunk,
			ChunkSizes: []int{10},
		},
		SplitDisorder:     false,
		FakePreflight:     uint8(0),
		FakePreflightData: []byte{},
		Skip:              false,
	}

	// Rules
	cfg.Rules = config.RuleSets{}

	// DNS Config
	cfg.DNS = config.DNSOptions{
		Mode:     config.DNSModeUDP,
		Addr:     net.TCPAddr{IP: net.ParseIP("8.8.8.8"), Port: 53},
		HTTPSURL: "https://dns.google/dns-query",
		QType:    config.DNSQueryIPv4,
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
	}

	cfg.Desync.FakeTTL = config.FakeTTLOptions{
		Default: uint8(64),
	}

	// HTTPS Config
	cfg.Desync.TLS = config.HTTPSOptions{
		FakePreflight: uint8(0),
	}

	// One rule of each kind
	cfg.Rules = config.RuleSets{
		DNS: []config.Rule[config.DNSOptions]{
			{
				Name:     "test-dns-rule",
				Match:    config.RuleMatch{Domains: []string{"example.com"}},
				Settings: config.DNSOptions{Mode: config.DNSModeSystem},
			},
		},
		TLS: []config.Rule[config.TLSSettings]{
			{
				Name:     "test-tls-rule",
				Match:    config.RuleMatch{Domains: []string{"example.com"}},
				Settings: config.TLSSettings{TLS: config.HTTPSOptions{Skip: true}},
			},
		},
	}

	// DNS Config
	cfg.DNS = config.DNSOptions{
		Mode:     config.DNSModeUDP,
		Addr:     net.TCPAddr{IP: net.ParseIP("8.8.8.8"), Port: 53},
		HTTPSURL: "https://dns.google/dns-query",
		QType:    config.DNSQueryIPv4,
	}

	logger := zerolog.Nop()
	p, netConfig, err := createProxy(context.Background(), logger, cfg)
	require.NoError(t, err)
	assert.NotNil(t, p)
	assert.False(t, networkConfigFatal(cfg.App.Mode))
	assert.IsType(t, &netconfig.SystemProxy{}, netConfig)
}
