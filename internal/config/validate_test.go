package config

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCheckDomainPattern(t *testing.T) {
	tcs := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{"valid domain", "example.com", false},
		{"valid subdomain", "sub.example.com", false},
		{"valid wildcard start", "*.example.com", false},
		{"valid globstar start", "**.example.com", false},
		{"valid wildcard segment", "example.*.com", false},
		{"valid single segment", "localhost", false},
		{"invalid empty", "", true},
		{"invalid characters", "ex&ample.com", true},
		{"invalid start with hyphen", "-example.com", true},
		{"valid hyphen in middle", "ex-ample.com", false},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			err := checkDomainPattern(tc.input)
			if tc.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestCheckHostname(t *testing.T) {
	tcs := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{"valid domain", "www.google.com", false},
		{"valid single label", "localhost", false},
		{"valid hyphen and digits", "a-1.b2-c.example", false},
		{"valid 63 char label", strings.Repeat("a", 63) + ".com", false},
		{"valid 253 chars", strings.Repeat(strings.Repeat("a", 61)+".", 4) + "com", false},
		{"empty", "", true},
		{"too long", strings.Repeat(strings.Repeat("a", 62)+".", 4) + "com", true},
		{"label of 64 chars", strings.Repeat("a", 64) + ".com", true},
		{"leading hyphen", "-a.com", true},
		{"trailing hyphen", "a-.com", true},
		{"empty label", "a..com", true},
		{"trailing dot", "a.com.", true},
		{"underscore", "a_b.com", true},
		{"space", "a b.com", true},
		{"non-ascii", "bücher.example", true},
		{"wildcard", "*.example.com", true},
		{"ipv4 literal", "192.0.2.1", true},
		{"ipv6 literal", "2001:db8::1", true},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckHostname(tc.input)
			if tc.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestCheckHostPort(t *testing.T) {
	tcs := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{"valid ipv4 port", "127.0.0.1:8080", false},
		{"valid ipv6 port", "[::1]:8080", false},
		{"invalid port range", "127.0.0.1:70000", true},
		{"invalid ip", "999.999.999.999:8080", true},
		{"missing port", "127.0.0.1", true},
		{"missing ip", ":8080", true},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			err := checkHostPort(tc.input)
			if tc.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestCheckCIDR(t *testing.T) {
	tcs := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{"valid ipv4 cidr", "192.168.1.0/24", false},
		{"valid ipv6 cidr", "2001:db8::/32", false},
		{"invalid cidr", "192.168.1.0", true},
		{"invalid ip", "300.300.300.300/24", true},
		{"ipv4-mapped cidr", "::ffff:10.0.0.0/104", false},
		{"ipv4-mapped /96", "::ffff:0:0/96", false},
		{"ipv4-mapped shorter than /96", "::ffff:0:0/64", true},
		{"ipv6 cidr covering ipv4-mapped", "::/64", false},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			err := checkCIDR(tc.input)
			if tc.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestCheckHTTPSEndpoint(t *testing.T) {
	tcs := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{"valid https", "https://dns.google/dns-query", false},
		{"valid http", "http://dns.google/dns-query", false},
		{"invalid ftp", "ftp://dns.google/dns-query", true},
		{"invalid no scheme", "dns.google/dns-query", true},
		{"empty", "", false},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			err := checkHTTPSEndpoint(tc.input)
			if tc.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestCheckHexBytesStr(t *testing.T) {
	tcs := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{"valid single", "0x16", false},
		{"valid multiple", "0x16, 0x03, 0x01", false},
		{"valid with spaces", " 0x16 , 0x03 ", false},
		{"invalid format", "16, 03", true},
		{"invalid hex", "0xGG", true},
		{"empty", "", false},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			err := checkHexBytesStr(tc.input)
			if tc.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestCheckMatchAttrs(t *testing.T) {
	tcs := []struct {
		name    string
		input   MatchAttrs
		wantErr bool
	}{
		{
			name: "valid match both",
			input: MatchAttrs{
				Domains: []string{"www.google.com"},
				CIDRs:   []string{"192.168.0.0/24"},
			},
			wantErr: false,
		},
		{
			name: "valid match domain",
			input: MatchAttrs{
				Domains: []string{"www.youtube.com"},
			},
			wantErr: false,
		},
		{
			name: "valid match cidr",
			input: MatchAttrs{
				CIDRs: []string{"10.0.0.0/8"},
			},
			wantErr: false,
		},
		{
			name:    "empty match",
			input:   MatchAttrs{},
			wantErr: true,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			err := checkMatchAttrs(tc.input)
			if tc.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestCheckRule(t *testing.T) {
	tcs := []struct {
		name    string
		rule    Rule
		wantErr bool
	}{
		{
			name: "valid domain rule",
			rule: Rule{
				Match: &MatchAttrs{
					Domains: []string{"example.com"},
				},
				Config: RuntimeConfig{
					DNS: DNSOptions{Mode: DNSModeUDP},
				},
			},
			wantErr: false,
		},
		{
			name: "valid cidr rule",
			rule: Rule{
				Match: &MatchAttrs{
					CIDRs: []string{"192.168.1.0/24"},
				},
				Config: RuntimeConfig{
					Desync: DesyncOptions{TLS: HTTPSOptions{Disorder: true}},
				},
			},
			wantErr: false,
		},
		{
			name: "missing match",
			rule: Rule{
				Match: nil,
			},
			wantErr: true,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			err := checkRule(tc.rule)
			if tc.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestCheckLogLevel(t *testing.T) {
	tcs := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{"valid info", "info", false},
		{"valid debug", "debug", false},
		{"valid warn", "warn", false},
		{"valid error", "error", false},
		{"valid trace", "trace", false},
		{"valid disabled", "disabled", false},
		{"invalid unknown", "unknown", true},
		{"invalid empty", "", true},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			err := checkLogLevel(tc.input)
			if tc.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestCheckFreeBSDFIBSet(t *testing.T) {
	tcs := []struct {
		name    string
		goos    string
		mode    AppModeType
		fib     int
		wantErr bool
	}{
		{"tun mode on FreeBSD without a FIB", "freebsd", AppModeTUN, 0, true},
		{"tun mode on FreeBSD with a FIB", "freebsd", AppModeTUN, 2, false},
		{"http mode on FreeBSD needs no FIB", "freebsd", AppModeHTTP, 0, false},
		{"socks5 mode on FreeBSD needs no FIB", "freebsd", AppModeSOCKS5, 0, false},
		{"tun mode on Linux needs no FIB", "linux", AppModeTUN, 0, false},
		{"tun mode on macOS needs no FIB", "darwin", AppModeTUN, 0, false},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			err := checkFreeBSDFIBSet(tc.goos, AppOptions{Mode: tc.mode, FreebsdFIB: tc.fib})
			if !tc.wantErr {
				assert.NoError(t, err)
				return
			}
			assert.ErrorContains(t, err, "'freebsd-fib' is required in tun mode on FreeBSD")
			assert.ErrorContains(t, err, "sysctl net.fibs=2")
			assert.ErrorContains(t, err, "/boot/loader.conf")
		})
	}
}

func TestConfig_Validate_rejectsRuleWithoutMatch(t *testing.T) {
	c := DefaultConfig()
	c.Rules = []Rule{
		{
			Name:  "no-match",
			Match: nil, // missing match attribute
		},
	}
	err := c.Validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "rules[0]")
	assert.Contains(t, err.Error(), "match attribute")
}

func TestConfig_Validate_acceptsValidRule(t *testing.T) {
	c := DefaultConfig()
	c.Rules = []Rule{
		{
			Name: "ok",
			Match: &MatchAttrs{
				Domains: []string{"example.com"},
			},
		},
	}
	assert.NoError(t, c.Validate())
}

func TestConfig_Validate_kindRuleFakeTTLRange(t *testing.T) {
	inverted := FakeTTLOptions{Default: 8, Offset: 0, Min: 10, Max: 5}
	tcs := []struct {
		name    string
		set     func(c *Config)
		wantErr string
	}{
		{
			name: "tls rule",
			set: func(c *Config) {
				c.RuleSets.TLS = []KindRule[TLSSettings]{
					{Settings: TLSSettings{FakeTTL: inverted}},
				}
			},
			wantErr: "desync.tls.rules[0]: fake TTL min (10) must not be greater than max (5)",
		},
		{
			name: "quic rule",
			set: func(c *Config) {
				c.RuleSets.QUIC = []KindRule[QUICSettings]{
					{Settings: c.BaseQUIC()},
					{Settings: QUICSettings{FakeTTL: inverted}},
				}
			},
			wantErr: "desync.quic.rules[1]: fake TTL min",
		},
		{
			name: "udp rule",
			set: func(c *Config) {
				c.RuleSets.UDP = []KindRule[UDPSettings]{
					{Settings: UDPSettings{FakeTTL: inverted}},
				}
			},
			wantErr: "desync.udp.rules[0]: fake TTL min",
		},
		{
			name: "valid rules",
			set: func(c *Config) {
				c.RuleSets.TLS = []KindRule[TLSSettings]{{Settings: c.BaseTLS()}}
				c.RuleSets.QUIC = []KindRule[QUICSettings]{{Settings: c.BaseQUIC()}}
				c.RuleSets.UDP = []KindRule[UDPSettings]{{Settings: c.BaseUDP()}}
			},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			c := DefaultConfig()
			tc.set(c)
			err := c.Validate()
			if tc.wantErr == "" {
				assert.NoError(t, err)
				return
			}
			assert.ErrorContains(t, err, tc.wantErr)
		})
	}
}

func TestCanonicalCIDR(t *testing.T) {
	tcs := []struct {
		cidr    string
		want    string
		wantErr bool
	}{
		{"10.0.0.0/8", "10.0.0.0/8", false},
		{"10.0.0.1/8", "10.0.0.0/8", false},
		{"::ffff:10.0.0.0/104", "10.0.0.0/8", false},
		{"::ffff:10.1.2.3/104", "10.0.0.0/8", false},
		{"::ffff:0:0/96", "0.0.0.0/0", false},
		{"2001:db8::1/32", "2001:db8::/32", false},
		{"::/64", "::/64", false},
		{"::ffff:0:0/64", "", true},
		{"not-a-cidr", "", true},
	}
	for _, tc := range tcs {
		t.Run(tc.cidr, func(t *testing.T) {
			got, err := CanonicalCIDR(tc.cidr)
			if tc.wantErr {
				assert.Error(t, err)
				return
			}
			assert.NoError(t, err)
			assert.Equal(t, tc.want, got.String())
		})
	}
}
