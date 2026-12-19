package config

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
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
		{"invalid end with hyphen", "example-.com", true},
		{"valid underscore in middle", "foo_bar.example.com", false},
		{"valid underscore at start", "_dmarc.example.com", false},
		{"valid underscore label", "_.example.com", false},
		{"valid underscore at end", "foo_.example.com", false},
		{"invalid underscore with wildcard", "_*.example.com", true},
		{"invalid trailing dot", "example.com.", true},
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

func TestCheckInterceptSupported(t *testing.T) {
	tcs := []struct {
		name    string
		goos    string
		mode    AppModeType
		wantErr bool
	}{
		{"intercept mode on Linux", "linux", AppModeIntercept, false},
		{"intercept mode on macOS", "darwin", AppModeIntercept, true},
		{"intercept mode on FreeBSD", "freebsd", AppModeIntercept, true},
		{"intercept mode on Windows", "windows", AppModeIntercept, true},
		{"tun mode on macOS", "darwin", AppModeTUN, false},
		{"http mode on Windows", "windows", AppModeHTTP, false},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			err := checkInterceptSupported(tc.goos, AppOptions{Mode: tc.mode})
			if !tc.wantErr {
				assert.NoError(t, err)
				return
			}
			assert.EqualError(t, err, "intercept mode is supported on Linux only")
		})
	}
}

func TestCheckTUNSupported(t *testing.T) {
	tcs := []struct {
		name    string
		goos    string
		mode    AppModeType
		wantErr bool
	}{
		{"tun mode on Windows", "windows", AppModeTUN, true},
		{"http mode on Windows", "windows", AppModeHTTP, false},
		{"socks5 mode on Windows", "windows", AppModeSOCKS5, false},
		{"tun mode on Linux", "linux", AppModeTUN, false},
		{"tun mode on macOS", "darwin", AppModeTUN, false},
		{"tun mode on FreeBSD", "freebsd", AppModeTUN, false},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			err := checkTUNSupported(tc.goos, AppOptions{Mode: tc.mode})
			if !tc.wantErr {
				assert.NoError(t, err)
				return
			}
			assert.EqualError(t, err,
				"tun mode is not supported on Windows yet: "+
					"use http or socks5 mode (--app-mode, or 'mode' in [app])")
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
