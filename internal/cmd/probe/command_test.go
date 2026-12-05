package probe

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/cmd/livetest"
	"github.com/xvzc/spoofdpi/internal/config"
)

// runCommand runs the probe command with args after the command name.
func runCommand(t *testing.T, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	var outBuf, errBuf bytes.Buffer
	cmd := newCommand(&errBuf, nil, Run)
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
		"--host", "--max-ttl", "--timeout", "--try-recommended", "--safe-sni",
		"--dns-addr", "--dns-mode", "--dns-https-url", "--dns-timeout",
	} {
		assert.Contains(t, out, "  "+flag+" ")
	}
	assert.NotContains(t, out, "--url")
	assert.NotContains(t, out, "--config")
	assert.NotContains(t, out, "--clean")
	assert.NotContains(t, out, "--dns-qtype")
	assert.NotContains(t, out, "--tries")
	assert.NotContains(t, out, `(default: "udp") (default: "udp")`)
}

func TestCommand_UsageErrors(t *testing.T) {
	tcs := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{
			name:    "no host",
			args:    []string{},
			wantErr: "at least one --host is required",
		},
		{
			name:    "stray argument",
			args:    []string{"--host", "a.test", "b.test"},
			wantErr: `unexpected arguments: ["b.test"]`,
		},
		{
			name:    "scheme",
			args:    []string{"--host", "https://a.test"},
			wantErr: `invalid value "https://a.test" for flag -host: "https://a.test": give host[:port], without a scheme`,
		},
		{
			name:    "bad port",
			args:    []string{"--host", "a.test:0"},
			wantErr: `invalid value "a.test:0" for flag -host: "a.test:0": the port must be from 1 to 65535`,
		},
		{
			name:    "same host twice",
			args:    []string{"--host", "a.test", "--host", "a.test:443"},
			wantErr: `--host: "a.test:443" is given twice`,
		},
		{
			name:    "bad quic host",
			args:    []string{"--host", "a.test", "--quic-host", "a.test:0"},
			wantErr: `invalid value "a.test:0" for flag -quic-host: "a.test:0": the port must be from 1 to 65535`,
		},
		{
			name: "quic hosts in one value",
			args: []string{
				"--host",
				"a.test",
				"--host",
				"b.test",
				"--quic-host",
				"a.test,b.test",
			},
			wantErr: `invalid value "a.test,b.test" for flag -quic-host: "a.test,b.test": give one host per flag`,
		},
		{
			name:    "quic host not a host",
			args:    []string{"--host", "a.test", "--quic-host", "a.test:8443"},
			wantErr: `--quic-host: "a.test:8443" is not a --host`,
		},
		{
			name: "quic host twice",
			args: []string{
				"--host",
				"a.test",
				"--quic-host",
				"A.test",
				"--quic-host",
				"a.test:443",
			},
			wantErr: `--quic-host: "a.test:443" is given twice`,
		},
		{
			name:    "url is not a probe flag",
			args:    []string{"--url", "a.test"},
			wantErr: "flag provided but not defined: -url",
		},
		{
			name:    "max-ttl 0",
			args:    []string{"--host", "a.test", "--max-ttl", "0"},
			wantErr: "--max-ttl must be from 1 to 255",
		},
		{
			name:    "max-ttl 256",
			args:    []string{"--host", "a.test", "--max-ttl", "256"},
			wantErr: "--max-ttl must be from 1 to 255",
		},
		{
			name:    "tries is not a probe flag",
			args:    []string{"--host", "a.test", "--tries", "2"},
			wantErr: "flag provided but not defined: -tries",
		},
		{
			name:    "timeout 0",
			args:    []string{"--host", "a.test", "--timeout", "0s"},
			wantErr: "--timeout must be positive",
		},
		{
			name:    "max-ttl twice",
			args:    []string{"--host", "a.test", "--max-ttl", "8", "--max-ttl", "9"},
			wantErr: "max-ttl",
		},
		{
			name:    "qtype is not a probe flag",
			args:    []string{"--host", "a.test", "--dns-qtype", "ipv6"},
			wantErr: "flag provided but not defined: -dns-qtype",
		},
		{
			name:    "server flag",
			args:    []string{"--host", "a.test", "--desync-tls-fake-stutter", "1"},
			wantErr: "flag provided but not defined: -desync-tls-fake-stutter",
		},
		{
			name:    "bad dns mode",
			args:    []string{"--host", "a.test", "--dns-mode", "carrier-pigeon"},
			wantErr: "dns-mode",
		},
		{
			name:    "config is not a probe flag",
			args:    []string{"--host", "a.test", "--config", "/nonexistent/spoofdpi.toml"},
			wantErr: "flag provided but not defined: -config",
		},
		{
			name:    "safe-sni empty",
			args:    []string{"--host", "a.test", "--safe-sni", ""},
			wantErr: "host name must not be empty",
		},
		{
			name:    "safe-sni an IP address",
			args:    []string{"--host", "a.test", "--safe-sni", "192.0.2.1"},
			wantErr: "'192.0.2.1' is an IP address, not a host name",
		},
		{
			name:    "safe-sni a bad label",
			args:    []string{"--host", "a.test", "--safe-sni", "a..test"},
			wantErr: "'a..test' is not a valid host name",
		},
		{
			name: "safe-sni twice",
			args: []string{
				"--host",
				"a.test",
				"--safe-sni",
				"a.test",
				"--safe-sni",
				"b.test",
			},
			wantErr: "safe-sni",
		},
		{
			name:    "clean is not a probe flag",
			args:    []string{"--host", "a.test", "--clean"},
			wantErr: "flag provided but not defined: -clean",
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

func TestCommand_IgnoresConfigEnv(t *testing.T) {
	t.Setenv("SPOOFDPI_CONFIG", "/nonexistent/spoofdpi.toml")
	_, _, err := runCommand(t, "--host", "a.test", "--max-ttl", "0")
	assert.EqualError(t, err, "--max-ttl must be from 1 to 255")
}

func TestCommand_CommaInHost(t *testing.T) {
	stdout, _, err := runCommand(t, "--host", "a.test,b.test")
	assert.EqualError(t, err, `invalid value "a.test,b.test" for flag -host: `+
		`"a.test,b.test": give one host per flag`, "the value is not split")
	assert.Empty(t, stdout)
}

func TestParseTarget(t *testing.T) {
	for _, tc := range []struct {
		in, input string
		port      int
	}{
		{"a.test", "a.test", 443},
		{"example.com", "example.com", 443},
		{"x", "x", 443},
		{"1.2.3.4", "1.2.3.4", 443},
		{"192.0.2.1", "192.0.2.1", 443},
		{"a.test:8443", "a.test", 8443},
		{"a.test:443", "a.test", 443},
		{"192.0.2.1:80", "192.0.2.1", 80},
	} {
		t.Run(tc.in, func(t *testing.T) {
			got, err := ParseTarget(tc.in)
			require.NoError(t, err)
			assert.Equal(t, Target{Input: tc.input, Host: tc.input, Port: tc.port}, got)
		})
	}
}

func TestTarget_String(t *testing.T) {
	assert.Equal(t, "a.test", target(t, "a.test").String())
	assert.Equal(t, "a.test", target(t, "a.test:443").String(), "443 is left out")
	assert.Equal(t, "A.test:8443", target(t, "A.test:8443").String(), "the host as given")
}

func TestParseTarget_Normalized(t *testing.T) {
	for _, tc := range []struct{ in, input, host string }{
		{"WWW.Example.COM", "WWW.Example.COM", "www.example.com"},
		{"a.test.", "a.test.", "a.test."},
		{"Bücher.example", "Bücher.example", "xn--bcher-kva.example"},
		{"例え.テスト", "例え.テスト", "xn--r8jz45g.xn--zckzah"},
		{"Bücher.example:8443", "Bücher.example", "xn--bcher-kva.example"},
	} {
		t.Run(tc.in, func(t *testing.T) {
			got, err := ParseTarget(tc.in)
			require.NoError(t, err)
			assert.Equal(t, tc.input, got.Input, "the input is kept for the report")
			assert.Equal(t, tc.host, got.Host)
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
			wantError: `"https://a.test": give host[:port], without a scheme`,
		},
		{
			in:        "quic://a.test:443",
			wantError: `"quic://a.test:443": give host[:port], without a scheme`,
		},
		{in: "a.test/", wantError: `"a.test/": give host[:port], without a path or query`},
		{
			in:        "a.test?q=1",
			wantError: `"a.test?q=1": give host[:port], without a path or query`,
		},
		{
			in:        "a.test#x",
			wantError: `"a.test#x": give host[:port], without a path or query`,
		},
		{in: "u@a.test", wantError: `"u@a.test": give host[:port], without user info`},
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
		{in: ":443", wantError: `":443": host is missing`},
		{in: "a.test:", wantError: `"a.test:": the port must be from 1 to 65535`},
		{in: "a.test:0", wantError: `"a.test:0": the port must be from 1 to 65535`},
		{in: "a.test:65536", wantError: `"a.test:65536": the port must be from 1 to 65535`},
		{in: "a.test:https", wantError: `"a.test:https": the port must be from 1 to 65535`},
		{in: "a.test:443:1", wantError: `"a.test:443:1": not host[:port]`},
		{in: "a.test]", wantError: `"a.test]": not a host`},
		{in: "a%b.test", wantError: `"a%b.test": not a host`},
		{in: "a test", wantError: `"a test": not a host`},
		{in: "1.2.3", wantError: `"1.2.3": not an IPv4 address`},
		{in: "256.1.1.1", wantError: `"256.1.1.1": not an IPv4 address`},
		{in: "01.2.3.4", wantError: `"01.2.3.4": not an IPv4 address`},
		{in: "1.2.3.4.", wantError: `"1.2.3.4.": not an IPv4 address`},
		{in: "1.2.3:443", wantError: `"1.2.3:443": not an IPv4 address`},
		{in: "123", wantError: `"123": not an IPv4 address`},
		{
			in:        "a\u200d.test",
			wantError: `"a\u200d.test": not a valid host name: idna: `,
		},
		{in: "a.test\n", wantError: `"a.test\n": not a host`},
		{in: "a\x00b", wantError: `"a\x00b": not a host`},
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
		`"https://b.test": give host[:port], without a scheme`)
}

func TestDNSOptions_DefaultsWithFlagOverrides(t *testing.T) {
	assert.Equal(t, config.DNSOptions{
		Mode:     config.DNSModeUDP,
		Addr:     config.DefaultConfig().DNS.Addr,
		HTTPSURL: config.DefaultConfig().DNS.HTTPSURL,
		QType:    config.DNSQueryIPv4,
		Timeout:  config.DefaultConfig().DNS.Timeout,
	}, dnsOptions(nil))

	got := dnsOptions([]func(*config.DNSOptions){
		func(o *config.DNSOptions) { o.Mode = config.DNSModeHTTPS },
		func(o *config.DNSOptions) { o.Timeout = 3 * time.Second },
		func(o *config.DNSOptions) { o.QType = config.DNSQueryAll },
	})
	assert.Equal(t, config.DNSModeHTTPS, got.Mode, "the flag wins")
	assert.Equal(t, 3*time.Second, got.Timeout, "the flag wins")
	assert.Equal(t, config.DNSQueryIPv4, got.QType, "IPv4 is forced")
}

// parsedOptions runs the probe command with args and returns the Options
// it passes to run. Its Livetest runs no case.
func parsedOptions(t *testing.T, args ...string) Options {
	t.Helper()
	return parsedOptionsWithLivetest(t, nil, args...)
}

// parsedOptionsWithLivetest is parsedOptions for the probe command built
// with runLivetest.
func parsedOptionsWithLivetest(
	t *testing.T,
	runLivetest livetest.RunFunc,
	args ...string,
) Options {
	t.Helper()
	var got Options
	cmd := newCommand(
		io.Discard,
		runLivetest,
		func(_ context.Context, opts Options, _, _ io.Writer) error {
			got = opts
			return nil
		},
	)
	require.NoError(t, cmd.Run(context.Background(),
		append([]string{"probe", "--host", "a.test"}, args...)))
	return got
}

func TestCommand_Options(t *testing.T) {
	opts := parsedOptions(t, "--max-ttl", "8", "--timeout", "3s", "--dns-mode", "https")
	assert.Equal(t, []string{"a.test"}, opts.Hosts)
	assert.Equal(t, Config{MaxTTL: 8, Timeout: 3 * time.Second}, opts.Config)
	assert.Equal(t, config.DNSModeHTTPS, opts.DNS.Mode)
	assert.Equal(t, config.DNSQueryIPv4, opts.DNS.QType)
	assert.Nil(t, opts.QUICHosts, "without --quic-host, every target's QUIC is checked")

	opts = parsedOptions(t, "--host", "b.test:8443", "--quic-host", "b.test:8443")
	assert.Equal(t, []string{"b.test:8443"}, opts.QUICHosts)
}

func TestCommand_SafeSNI(t *testing.T) {
	assert.Empty(t, parsedOptions(t).SafeSNI, "without the flag, probe looks for one")
	assert.Equal(t, "safe.test",
		parsedOptions(t, "--safe-sni", "safe.test").SafeSNI)
}

func TestCommand_TryRecommended(t *testing.T) {
	assert.False(t, parsedOptions(t).TryRecommended)

	called := false
	runLivetest := func(
		context.Context, []string, []string, []string, []livetest.Case, io.Writer, io.Writer,
	) error {
		called = true
		return nil
	}
	opts := parsedOptionsWithLivetest(t, runLivetest, "--try-recommended")
	assert.True(t, opts.TryRecommended)
	require.NotNil(t, opts.Livetest)
	require.NoError(
		t,
		opts.Livetest(context.Background(), nil, nil, nil, nil, io.Discard, io.Discard),
	)
	assert.True(t, called, "Livetest is the function the command was built with")
}

func TestCommand_DNSArgs(t *testing.T) {
	opts := parsedOptions(t,
		"--dns-timeout", "1500", "--dns-https-url", "https://192.0.2.53/dns-query",
		"--dns-mode", "https", "--dns-addr", "192.0.2.53:53")
	assert.Equal(t, []string{
		"--dns-addr=192.0.2.53:53",
		"--dns-mode=https",
		"--dns-https-url=https://192.0.2.53/dns-query",
		"--dns-timeout=1500",
	}, opts.DNSArgs, "only the flags that are set, in the order of the flag list")
}

func TestCommand_DNSArgs_noneSet(t *testing.T) {
	assert.Empty(t, parsedOptions(t).DNSArgs, "defaults are not passed on")
}

func TestDescribeDNS(t *testing.T) {
	opts := config.DefaultConfig().DNS
	assert.Equal(t, "udp (8.8.8.8:53)", describeDNS(opts))

	opts.Mode = config.DNSModeHTTPS
	opts.HTTPSURL = "https://192.0.2.53/dns-query"
	assert.Equal(t, "https (https://192.0.2.53/dns-query)", describeDNS(opts))

	opts.Mode = config.DNSModeSystem
	assert.Equal(t, "system", describeDNS(opts))
}
