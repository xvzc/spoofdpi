package probe

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
)

// runCommand runs the probe command with args after the command name.
func runCommand(t *testing.T, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	var outBuf, errBuf bytes.Buffer
	cmd := newCommand(&errBuf)
	cmd.Writer = &outBuf
	err = cmd.Run(context.Background(), append([]string{"spoofdpi probe"}, args...))
	return outBuf.String(), errBuf.String(), err
}

func TestCommand_HelpIsNotACommand(t *testing.T) {
	_, _, err := runCommand(t, "help")
	assert.EqualError(t, err, `unexpected arguments: ["help"]`)
}

func TestCommand_Help(t *testing.T) {
	out, _, err := runCommand(t, "--help")
	require.NoError(t, err)
	assert.Contains(
		t,
		out,
		"NAME:\n  probe - Measure hop counts and DPI behavior of sites\n",
	)
	assert.Contains(t, out, "USAGE:\n  probe [options]\n")
	for _, flag := range []string{
		"--url", "--max-ttl", "--timeout", "--config", "--clean",
		"--dns-addr", "--dns-mode", "--dns-https-url", "--dns-timeout",
	} {
		assert.Contains(t, out, "  "+flag+" ")
	}
	assert.NotContains(t, out, "--dns-qtype")
	assert.NotContains(t, out, "--tries")
	assert.NotContains(t, out, `(default: "udp") (default: "udp")`)
}

func TestCommand_UsageErrors(t *testing.T) {
	t.Setenv("SPOOFDPI_CONFIG", "")
	tcs := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{
			name:    "no url",
			args:    []string{"--clean"},
			wantErr: "at least one --url is required",
		},
		{
			name:    "stray argument",
			args:    []string{"--clean", "--url", "a.test", "b.test"},
			wantErr: `unexpected arguments: ["b.test"]`,
		},
		{
			name:    "scheme",
			args:    []string{"--url", "https://a.test"},
			wantErr: `invalid value "https://a.test" for flag -url: "https://a.test": give the host only, without a scheme`,
		},
		{
			name:    "port",
			args:    []string{"--url", "a.test:443"},
			wantErr: `invalid value "a.test:443" for flag -url: "a.test:443": give the host only, without a port (443 is used)`,
		},
		{
			name:    "max-ttl 0",
			args:    []string{"--clean", "--url", "a.test", "--max-ttl", "0"},
			wantErr: "--max-ttl must be from 1 to 255",
		},
		{
			name:    "max-ttl 256",
			args:    []string{"--clean", "--url", "a.test", "--max-ttl", "256"},
			wantErr: "--max-ttl must be from 1 to 255",
		},
		{
			name:    "tries is not a probe flag",
			args:    []string{"--clean", "--url", "a.test", "--tries", "2"},
			wantErr: "flag provided but not defined: -tries",
		},
		{
			name:    "timeout 0",
			args:    []string{"--clean", "--url", "a.test", "--timeout", "0s"},
			wantErr: "--timeout must be positive",
		},
		{
			name:    "max-ttl twice",
			args:    []string{"--url", "a.test", "--max-ttl", "8", "--max-ttl", "9"},
			wantErr: "max-ttl",
		},
		{
			name:    "qtype is not a probe flag",
			args:    []string{"--url", "a.test", "--dns-qtype", "ipv6"},
			wantErr: "flag provided but not defined: -dns-qtype",
		},
		{
			name:    "server flag",
			args:    []string{"--url", "a.test", "--desync-tls-fake-stutter", "1"},
			wantErr: "flag provided but not defined: -desync-tls-fake-stutter",
		},
		{
			name:    "bad dns mode",
			args:    []string{"--url", "a.test", "--dns-mode", "carrier-pigeon"},
			wantErr: "dns-mode",
		},
		{
			name:    "missing config",
			args:    []string{"--url", "a.test", "--config", "/nonexistent/spoofdpi.toml"},
			wantErr: "no such file: /nonexistent/spoofdpi.toml",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			stdout, _, err := runCommand(t, tc.args...)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
			assert.Empty(t, stdout)
		})
	}
}

func TestCommand_ConfigFromEnv(t *testing.T) {
	t.Setenv("SPOOFDPI_CONFIG", "/nonexistent/spoofdpi.toml")
	_, _, err := runCommand(t, "--url", "a.test")
	assert.EqualError(t, err, "no such file: /nonexistent/spoofdpi.toml")

	// --clean ignores it; the run then stops at the invalid --max-ttl.
	_, _, err = runCommand(t, "--clean", "--url", "a.test", "--max-ttl", "0")
	assert.EqualError(t, err, "--max-ttl must be from 1 to 255")
}

func TestCommand_CommaInURL(t *testing.T) {
	_, _, err := runCommand(t, "--clean", "--url", "a.test,b.test", "--max-ttl", "0")
	assert.EqualError(t, err, "--max-ttl must be from 1 to 255", "the URL is not split")
}

func TestParseTarget(t *testing.T) {
	for _, in := range []string{"a.test", "example.com", "x", "1.2.3.4", "192.0.2.1"} {
		t.Run(in, func(t *testing.T) {
			got, err := ParseTarget(in)
			require.NoError(t, err)
			assert.Equal(t, Target{Input: in, Host: in}, got)
		})
	}
}

func TestParseTarget_Normalized(t *testing.T) {
	for _, tc := range []struct{ in, host string }{
		{"WWW.Example.COM", "www.example.com"},
		{"a.test.", "a.test."},
		{"Bücher.example", "xn--bcher-kva.example"},
		{"例え.テスト", "xn--r8jz45g.xn--zckzah"},
	} {
		t.Run(tc.in, func(t *testing.T) {
			got, err := ParseTarget(tc.in)
			require.NoError(t, err)
			assert.Equal(t, Target{Input: tc.in, Host: tc.host}, got,
				"the input is kept for the report")
		})
	}
}

func TestParseTarget_Rejected(t *testing.T) {
	tcs := []struct {
		in        string
		wantError string
	}{
		{in: "", wantError: `host is missing`},
		{
			in:        "https://a.test",
			wantError: `"https://a.test": give the host only, without a scheme`,
		},
		{
			in:        "quic://a.test:443",
			wantError: `"quic://a.test:443": give the host only, without a scheme`,
		},
		{in: "a.test/", wantError: `"a.test/": give the host only, without a path`},
		{in: "a.test?q=1", wantError: `"a.test?q=1": give the host only, without a path`},
		{in: "a.test#x", wantError: `"a.test#x": give the host only, without a path`},
		{in: "u@a.test", wantError: `"u@a.test": give the host only, without user info`},
		{
			in:        "2001:db8::1",
			wantError: `"2001:db8::1": only host names and IPv4 addresses are probed`,
		},
		{
			in:        "[2001:db8::1]",
			wantError: `"[2001:db8::1]": only host names and IPv4 addresses are probed`,
		},
		{
			in:        "[2001:db8::1]:443",
			wantError: `"[2001:db8::1]:443": only host names and IPv4 addresses are probed`,
		},
		{
			in:        "::ffff:192.0.2.1",
			wantError: `"::ffff:192.0.2.1": only host names and IPv4 addresses are probed`,
		},
		{
			in:        "a.test:443",
			wantError: `"a.test:443": give the host only, without a port (443 is used)`,
		},
		{
			in:        "192.0.2.1:80",
			wantError: `"192.0.2.1:80": give the host only, without a port (443 is used)`,
		},
		{
			in:        ":443",
			wantError: `":443": give the host only, without a port (443 is used)`,
		},
		{in: "a test", wantError: `"a test": not a host name`},
		{in: "1.2.3", wantError: `"1.2.3": not an IPv4 address`},
		{in: "256.1.1.1", wantError: `"256.1.1.1": not an IPv4 address`},
		{in: "01.2.3.4", wantError: `"01.2.3.4": not an IPv4 address`},
		{in: "1.2.3.4.", wantError: `"1.2.3.4.": not an IPv4 address`},
		{in: "123", wantError: `"123": not an IPv4 address`},
		{
			in:        "a\u200d.test",
			wantError: `"a\u200d.test": not a valid host name: idna: `,
		},
		{in: "a.test\n", wantError: `"a.test\n": not a host name`},
		{in: "a\x00b", wantError: `"a\x00b": not a host name`},
	}
	for _, tc := range tcs {
		t.Run(tc.in, func(t *testing.T) {
			_, err := ParseTarget(tc.in)
			require.Error(t, err)
			assert.True(t, strings.HasPrefix(err.Error(), tc.wantError), err.Error())
		})
	}
}

func TestCheckTargets(t *testing.T) {
	assert.NoError(t, checkTargets([]string{"a.test", "b.test"}))
	assert.EqualError(t, checkTargets([]string{"a.test", "https://b.test"}),
		`"https://b.test": give the host only, without a scheme`)
}

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "spoofdpi.toml")
	require.NoError(t, os.WriteFile(path, []byte(body), 0o644))
	return path
}

const dnsTOML = `
[dns]
mode = "https"
https-url = "https://192.0.2.53/dns-query"
addr = "192.0.2.53:53"
qtype = "ipv6"
cache = true
timeout = 1000

[[rules]]
name = "rule dns is not applied"
match = { domains = ["a.test"] }
dns = { mode = "system" }
`

func TestDNSOptions_FromConfig(t *testing.T) {
	path := writeConfig(t, dnsTOML)
	got, used, err := dnsOptions(false, path, nil)
	require.NoError(t, err)
	assert.Equal(t, path, used)
	assert.Equal(t, config.DNSOptions{
		Mode:     config.DNSModeHTTPS,
		Addr:     net.TCPAddr{IP: net.ParseIP("192.0.2.53"), Port: 53},
		HTTPSURL: "https://192.0.2.53/dns-query",
		QType:    config.DNSQueryIPv4,
		Timeout:  time.Second,
	}, normalizeIP(got))
}

func TestDNSOptions_FlagsOverrideConfig(t *testing.T) {
	path := writeConfig(t, dnsTOML)
	got, _, err := dnsOptions(false, path, []func(*config.DNSOptions){
		func(o *config.DNSOptions) { o.Mode = config.DNSModeUDP },
		func(o *config.DNSOptions) { o.QType = config.DNSQueryAll },
	})
	require.NoError(t, err)
	assert.Equal(t, config.DNSModeUDP, got.Mode, "the flag wins")
	assert.Equal(t, "https://192.0.2.53/dns-query", got.HTTPSURL, "the config is kept")
	assert.Equal(t, config.DNSQueryIPv4, got.QType, "IPv4 is forced")
}

func TestDNSOptions_Clean(t *testing.T) {
	got, used, err := dnsOptions(
		true,
		"/nonexistent/spoofdpi.toml",
		[]func(*config.DNSOptions){
			func(o *config.DNSOptions) { o.Timeout = 3 * time.Second },
		},
	)
	require.NoError(t, err, "--clean does not read --config")
	assert.Empty(t, used)
	want := config.DefaultConfig().DNS
	want.Timeout = 3 * time.Second
	assert.Equal(t, want, got)
}

func TestDNSOptions_MissingConfig(t *testing.T) {
	_, _, err := dnsOptions(false, "/nonexistent/spoofdpi.toml", nil)
	assert.ErrorContains(t, err, "/nonexistent/spoofdpi.toml")
}

func TestDNSOptions_InvalidConfig(t *testing.T) {
	path := writeConfig(t, "[dns]\nmode = \"carrier-pigeon\"\n")
	_, _, err := dnsOptions(false, path, nil)
	assert.ErrorContains(t, err, path)
}

func TestDescribeDNS(t *testing.T) {
	opts := config.DefaultConfig().DNS
	assert.Equal(
		t,
		"udp (8.8.8.8:53), no config file (--clean)",
		describeDNS(opts, "", true),
	)
	assert.Equal(t, "udp (8.8.8.8:53), no config file", describeDNS(opts, "", false))

	opts.Mode = config.DNSModeHTTPS
	opts.HTTPSURL = "https://192.0.2.53/dns-query"
	assert.Equal(t,
		"https (https://192.0.2.53/dns-query), config /etc/spoofdpi.toml",
		describeDNS(opts, "/etc/spoofdpi.toml", false))

	opts.Mode = config.DNSModeSystem
	assert.Equal(t, "system, no config file", describeDNS(opts, "", false))
}

// normalizeIP makes the address of opts comparable with net.ParseIP's.
func normalizeIP(opts config.DNSOptions) config.DNSOptions {
	opts.Addr.IP = opts.Addr.IP.To16()
	return opts
}
