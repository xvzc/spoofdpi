package config

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/urfave/cli/v3"
)

func TestCreateCommand_Flags(t *testing.T) {
	tcs := []struct {
		name   string
		args   []string
		assert func(t *testing.T, cfg *Config)
	}{
		{
			name: "default values (no flags)",
			args: []string{"spoofdpi", "--clean"},
			assert: func(t *testing.T, cfg *Config) {
				// Verify defaults are preserved
				assert.Equal(t, zerolog.InfoLevel, cfg.App.LogLevel)
				assert.False(t, cfg.App.NoTUI)
				assert.False(t, cfg.App.AutoConfigureNetwork)
				assert.Equal(t, "127.0.0.1:8080", cfg.App.ListenAddr.String())
				assert.Equal(t, uint8(8), cfg.Desync.FakeTTL.Default)
				assert.Equal(t, int64(5000), cfg.DNS.Timeout.Milliseconds())
				assert.Equal(t, int64(10000), cfg.Conn.TCPTimeout.Milliseconds())
				assert.Equal(t, int64(120000), cfg.Conn.UDPIdleTimeout.Milliseconds())
				assert.Equal(t, "8.8.8.8:53", cfg.DNS.Addr.String())
				assert.Equal(t, DNSModeUDP, cfg.DNS.Mode)
				assert.Equal(t, "https://dns.google/dns-query", cfg.DNS.HTTPSURL)
				assert.Equal(t, DNSQueryAll, cfg.DNS.QType)
				assert.True(t, cfg.App.IPv6)
				assert.Equal(t, uint8(0), cfg.Desync.TLS.FakePreflight)
				assert.False(t, cfg.Desync.TLS.Disorder)
				assert.Equal(t, HTTPSSplitModeSNI, cfg.Desync.TLS.SplitMode)
				assert.Equal(t, uint8(35), cfg.Desync.TLS.ChunkSize)
				assert.False(t, cfg.Desync.TLS.Skip)
				assert.Equal(t, uint8(0), cfg.Desync.UDP.FakePreflight)
				assert.Equal(t, 64, len(cfg.Desync.UDP.FakePreflightData))
				assert.Equal(t, 0, cfg.App.FreebsdFIB, "freebsd-fib has no default")
			},
		},
		{
			name: "all flags set with custom values",
			args: []string{
				"spoofdpi",
				"--clean", // Ensure no config file interferes
				"--log-level", "debug",
				"--no-tui",
				"--auto-configure-network",
				"--listen-addr", "127.0.0.1:9090",
				"--gateway", "192.168.1.1",
				"--ipv6",
				"--desync-fake-ttl-default", "128",
				"--dns-timeout", "6000",
				"--tcp-timeout", "5000",
				"--udp-idle-timeout", "5000",
				"--dns-addr", "1.1.1.1:53",
				"--dns-mode", "https",
				"--dns-https-url", "https://cloudflare-dns.com/dns-query",
				"--dns-qtype", "ipv6",
				"--dns-cache",
				"--desync-tls-fake-preflight", "10",
				"--desync-tls-fake-preflight-data", "0x16, 0x03",
				"--desync-tls-disorder",
				"--desync-tls-split-mode", "chunk:50",
				"--desync-tls-skip",
				"--desync-udp-fake-preflight", "5",
				"--desync-udp-fake-preflight-data", "0x01, 0x02",
			},
			assert: func(t *testing.T, cfg *Config) {
				// General
				assert.Equal(t, zerolog.DebugLevel, cfg.App.LogLevel)
				assert.True(t, cfg.App.NoTUI)
				assert.True(t, cfg.App.AutoConfigureNetwork)

				// Server
				assert.Equal(t, "127.0.0.1:9090", cfg.App.ListenAddr.String())
				assert.True(t, cfg.App.IPv6)
				assert.Equal(t, uint8(128), cfg.Desync.FakeTTL.Default)
				assert.Equal(t, 5000*time.Millisecond, cfg.Conn.TCPTimeout)
				assert.Equal(t, 5000*time.Millisecond, cfg.Conn.UDPIdleTimeout)

				// DNS
				assert.Equal(t, "1.1.1.1:53", cfg.DNS.Addr.String())
				assert.Equal(t, DNSModeHTTPS, cfg.DNS.Mode)
				assert.Equal(
					t,
					"https://cloudflare-dns.com/dns-query",
					cfg.DNS.HTTPSURL,
				)
				assert.Equal(t, DNSQueryAll, cfg.DNS.QType, "follows --ipv6")
				assert.Equal(t, 6000*time.Millisecond, cfg.DNS.Timeout)

				// HTTPS
				assert.Equal(t, uint8(10), cfg.Desync.TLS.FakePreflight)
				assert.Equal(t, []byte{0x16, 0x03}, cfg.Desync.TLS.FakePreflightData)
				assert.True(t, cfg.Desync.TLS.Disorder)
				assert.Equal(t, HTTPSSplitModeChunk, cfg.Desync.TLS.SplitMode)
				assert.Equal(t, uint8(50), cfg.Desync.TLS.ChunkSize)
				assert.True(t, cfg.Desync.TLS.Skip)

				// UDP
				assert.Equal(t, uint8(5), cfg.Desync.UDP.FakePreflight)
				assert.Equal(t, []byte{0x01, 0x02}, cfg.Desync.UDP.FakePreflightData)
			},
		},
		{
			name: "alternative values",
			args: []string{
				"spoofdpi",
				"--clean",
				"--log-level", "error",
				"--dns-mode", "system",
				"--desync-tls-split-mode", "random",
			},
			assert: func(t *testing.T, cfg *Config) {
				assert.Equal(t, zerolog.ErrorLevel, cfg.App.LogLevel)
				assert.Equal(t, DNSModeSystem, cfg.DNS.Mode)
				assert.Equal(t, HTTPSSplitModeRandom, cfg.Desync.TLS.SplitMode)
			},
		},
		{
			name: "ipv6 listen addr",
			args: []string{
				"spoofdpi",
				"--clean",
				"--listen-addr", "[::1]:1080",
			},
			assert: func(t *testing.T, cfg *Config) {
				assert.Equal(t, "[::1]:1080", cfg.App.ListenAddr.String())
				ip := net.ParseIP("::1")
				assert.True(t, cfg.App.ListenAddr.IP.Equal(ip))
			},
		},
		{
			name: "socks5 default port",
			args: []string{
				"spoofdpi",
				"--clean",
				"--app-mode", "socks5",
			},
			assert: func(t *testing.T, cfg *Config) {
				assert.Equal(t, "127.0.0.1:1080", cfg.App.ListenAddr.String())
				assert.Equal(t, AppModeSOCKS5, cfg.App.Mode)
			},
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var capturedCfg *Config
			runFunc := func(ctx context.Context, configDir string, cfg *Config) error {
				capturedCfg = cfg
				return nil
			}

			cmd := CreateCommand(runFunc, "v0.0.0", "commit", "build")
			// We need to suppress stdout/stderr for cleaner test output,
			// or we can let it be.
			// cmd.Writer = io.Discard
			// cmd.ErrWriter = io.Discard

			err := cmd.Run(context.Background(), tc.args)
			require.NoError(t, err)
			require.NotNil(t, capturedCfg, "Run function was not called")

			tc.assert(t, capturedCfg)
		})
	}
}

func TestCreateCommand_ConnTimeoutRange(t *testing.T) {
	tcs := []struct {
		value   string
		want    time.Duration
		wantErr string
	}{
		{value: "0", wantErr: "value 0 out of range[1-3600000]"},
		{value: "1", want: time.Millisecond},
		{value: "120000", want: 2 * time.Minute},
		{value: "3600000", want: time.Hour},
		{value: "3600001", wantErr: "value 3600001 out of range[1-3600000]"},
	}
	flags := map[string]func(*Config) time.Duration{
		"--tcp-timeout":      func(c *Config) time.Duration { return c.Conn.TCPTimeout },
		"--udp-idle-timeout": func(c *Config) time.Duration { return c.Conn.UDPIdleTimeout },
	}
	for flag, get := range flags {
		for _, tc := range tcs {
			t.Run(flag+"="+tc.value, func(t *testing.T) {
				var got *Config
				runFunc := func(ctx context.Context, configDir string, cfg *Config) error {
					got = cfg
					return nil
				}

				cmd := CreateCommand(runFunc, "v0.0.0", "commit", "build")
				err := cmd.Run(
					context.Background(),
					[]string{"spoofdpi", "--clean", flag, tc.value},
				)
				if tc.wantErr != "" {
					assert.ErrorContains(t, err, tc.wantErr)
					assert.Nil(t, got)
					return
				}
				require.NoError(t, err)
				require.NotNil(t, got)
				assert.Equal(t, tc.want, get(got))
			})
		}
	}
}

func TestCreateCommand_FreeBSDFIB(t *testing.T) {
	tcs := []struct {
		value   string
		want    int
		wantErr string
	}{
		{value: "0", wantErr: "value 0 out of range[1-15]"},
		{value: "1", want: 1},
		{value: "15", want: 15},
		{value: "16", wantErr: "value 16 out of range[1-15]"},
	}
	for _, tc := range tcs {
		t.Run(tc.value, func(t *testing.T) {
			var got *Config
			runFunc := func(ctx context.Context, configDir string, cfg *Config) error {
				got = cfg
				return nil
			}

			cmd := CreateCommand(runFunc, "v0.0.0", "commit", "build")
			err := cmd.Run(
				context.Background(),
				[]string{"spoofdpi", "--clean", "--freebsd-fib", tc.value},
			)
			if tc.wantErr != "" {
				assert.ErrorContains(t, err, tc.wantErr)
				assert.Nil(t, got)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, got)
			assert.Equal(t, tc.want, got.App.FreebsdFIB)
		})
	}
}

func TestCreateCommand_OverrideTOML(t *testing.T) {
	tomlContent := `
[app]
    log-level = "debug"
    silent = true
    system-proxy = true

[connection]
    listen-addr = "127.0.0.1:8080"
    tcp-timeout = 1000
    udp-idle-timeout = 1000
    fake-ttl-default = 100

[dns]
    addr = "8.8.8.8:53"
    cache = true
    mode = "https"
    https-url = "https://1.1.1.1/dns-query"
    qtype = "ipv4"
    timeout = 1000

[tls]
    disorder = true
    fake-preflight = 5
    fake-preflight-data = [0x01, 0x02, 0x03]
    split-mode = "chunk:20"
    skip = true

[[rules]]
    name = "test-rule"
    priority = 100
    match = {
        domains = ["example.com"],
        cidrs = ["192.168.1.0/24"],
    }
    dns = {
        mode = "udp",
        addr = "8.8.4.4:53",
        https-url = "https://8.8.8.8/dns-query",
        qtype = "ipv6",
        block = true,
        cache = false,
    }
    tls = {
        disorder = false,
        fake-preflight = 2,
        fake-preflight-data = [0xAA, 0xBB],
        split-mode = "chunk:10",
        skip = true,
    }
`
	tmpDir := t.TempDir()
	configPath := filepath.Join(tmpDir, "spoofdpi.toml")
	err := os.WriteFile(configPath, []byte(tomlContent), 0o644)
	require.NoError(t, err)

	var capturedCfg *Config
	runFunc := func(ctx context.Context, configDir string, cfg *Config) error {
		capturedCfg = cfg
		return nil
	}

	cmd := CreateCommand(runFunc, "v0.0.0", "commit", "build")

	args := []string{
		"spoofdpi",
		"--config", configPath,
		"--log-level", "error",
		"--no-tui=false",
		"--auto-configure-network=false",
		"--listen-addr", "127.0.0.1:9090",
		"--dns-timeout", "2000",
		"--tcp-timeout", "2000",
		"--udp-idle-timeout", "2000",
		"--desync-fake-ttl-default", "200",
		"--dns-addr", "1.1.1.1:53",
		"--dns-cache=false",
		"--dns-mode", "udp",
		"--dns-https-url", "https://8.8.8.8/dns-query",
		"--dns-qtype", "ipv6",
		"--desync-tls-disorder=false",
		"--desync-tls-fake-preflight", "10",
		"--desync-tls-fake-preflight-data", "0xff,0xff",
		"--desync-tls-split-mode", "chunk:10",
		"--desync-tls-skip=false",
		"--desync-udp-fake-preflight", "20",
		"--desync-udp-fake-preflight-data", "0xcc,0xdd",
	}

	err = cmd.Run(context.Background(), args)
	require.NoError(t, err)
	require.NotNil(t, capturedCfg)

	// Verify Overrides
	// General
	assert.Equal(t, zerolog.ErrorLevel, capturedCfg.App.LogLevel)
	assert.False(t, capturedCfg.App.NoTUI)
	assert.False(t, capturedCfg.App.AutoConfigureNetwork)

	// Server
	assert.Equal(t, "127.0.0.1:9090", capturedCfg.App.ListenAddr.String())
	assert.Equal(t, 2000*time.Millisecond, capturedCfg.DNS.Timeout)
	assert.Equal(t, 2000*time.Millisecond, capturedCfg.Conn.TCPTimeout)
	assert.Equal(t, 2000*time.Millisecond, capturedCfg.Conn.UDPIdleTimeout)
	assert.Equal(t, uint8(200), capturedCfg.Desync.FakeTTL.Default)

	// DNS
	assert.Equal(t, "1.1.1.1:53", capturedCfg.DNS.Addr.String())
	assert.Equal(t, DNSModeUDP, capturedCfg.DNS.Mode)
	assert.Equal(t, "https://8.8.8.8/dns-query", capturedCfg.DNS.HTTPSURL)

	// HTTPS
	assert.False(t, capturedCfg.Desync.TLS.Disorder)
	assert.Equal(t, uint8(10), capturedCfg.Desync.TLS.FakePreflight)
	assert.Equal(t, []byte{0xff, 0xff}, capturedCfg.Desync.TLS.FakePreflightData)
	assert.Equal(t, HTTPSSplitModeChunk, capturedCfg.Desync.TLS.SplitMode)
	assert.Equal(t, uint8(10), capturedCfg.Desync.TLS.ChunkSize)
	assert.False(t, capturedCfg.Desync.TLS.Skip)

	// UDP
	assert.Equal(t, uint8(20), capturedCfg.Desync.UDP.FakePreflight)
	assert.Equal(t, []byte{0xcc, 0xdd}, capturedCfg.Desync.UDP.FakePreflightData)
	assert.Equal(t, []byte{0xcc, 0xdd}, capturedCfg.Desync.UDP.FakePreflightData)

	// Verify TOML-only fields are preserved
	require.Len(t, capturedCfg.Rules.DNS, 1)
	rule := capturedCfg.Rules.DNS[0]
	assert.Equal(t, "test-rule", rule.Name)
	assert.Equal(t, "example.com", rule.Match.Domains[0])
}

// TestCreateCommand_EnumUsageMatchesValidator guards the enum flags' help text
// against drifting away from the values their validators actually accept.
// Regression test: --dns-mode advertised <'udp'|'doh'|'sys'> while only
// "udp", "https" and "system" were accepted, and --desync-tls-split-mode (then
// --https-split-mode) listed
// "sni" twice while omitting "first-byte".
func TestCreateCommand_EnumUsageMatchesValidator(t *testing.T) {
	tcs := []struct {
		flag   string
		values []string
	}{
		{flag: "app-mode", values: availableAppModeValues},
		{flag: "dns-mode", values: availableDNSModeValues},
		{flag: "desync-tls-split-mode", values: availableHTTPSModeValues},
		{flag: "desync-quic-mode", values: availableQUICModeValues},
	}

	runFunc := func(ctx context.Context, configDir string, cfg *Config) error {
		return nil
	}
	cmd := CreateCommand(runFunc, "v0.0.0", "commit", "build")

	usageOf := func(t *testing.T, name string) string {
		t.Helper()
		for _, f := range cmd.Flags {
			if !slices.Contains(f.Names(), name) {
				continue
			}
			df, ok := f.(cli.DocGenerationFlag)
			require.True(t, ok, "flag --%s does not expose its usage", name)
			return df.GetUsage()
		}
		t.Fatalf("flag --%s not found", name)
		return ""
	}

	for _, tc := range tcs {
		t.Run(tc.flag, func(t *testing.T) {
			// The hint must list every accepted value, exactly once each,
			// and advertise nothing the validator would reject.
			assert.Contains(t, usageOf(t, tc.flag), enumUsage(tc.values))
		})
	}
}

// TestEnumUsage pins the rendering of the usage hint.
func TestEnumUsage(t *testing.T) {
	assert.Equal(
		t,
		`<"udp"|"https"|"system">`,
		enumUsage([]string{"udp", "https", "system"}),
	)
	assert.Equal(t, `<"only">`, enumUsage([]string{"only"}))
}

func TestDNSFlags(t *testing.T) {
	run := func(args ...string) (DNSOptions, error) {
		opts := DefaultConfig().DNS
		var overrides []func(*DNSOptions)
		cmd := &cli.Command{
			Name: "test",
			Flags: DNSFlags(func(apply func(*DNSOptions)) {
				overrides = append(overrides, apply)
			}),
		}
		err := cmd.Run(context.Background(), append([]string{"test"}, args...))
		for _, apply := range overrides {
			apply(&opts)
		}
		return opts, err
	}

	t.Run("unset flags leave the options alone", func(t *testing.T) {
		opts, err := run()
		require.NoError(t, err)
		assert.Equal(t, DefaultConfig().DNS, opts)
	})

	t.Run("set flags override", func(t *testing.T) {
		opts, err := run(
			"--dns-addr", "1.1.1.1:53",
			"--dns-mode", "https",
			"--dns-https-url", "https://1.1.1.1/dns-query",
			"--dns-timeout", "1",
		)
		require.NoError(t, err)
		assert.Equal(t, "1.1.1.1:53", opts.Addr.String())
		assert.Equal(t, DNSModeHTTPS, opts.Mode)
		assert.Equal(t, "https://1.1.1.1/dns-query", opts.HTTPSURL)
		assert.Equal(t, time.Millisecond, opts.Timeout)
	})

	for _, args := range [][]string{
		{"--dns-addr", "nope"},
		{"--dns-mode", "tcp"},
		{"--dns-https-url", "ftp://x"},
		{"--dns-timeout", "70000"},
		{"--dns-timeout", "0"},
	} {
		t.Run("rejects "+args[0]+" "+args[1], func(t *testing.T) {
			_, err := run(args...)
			assert.Error(t, err)
		})
	}
}

func TestCreateCommand_QUICFlags(t *testing.T) {
	t.Run("set fields", func(t *testing.T) {
		cfg, warns := runWithTOML(t, "",
			"--desync-quic-skip",
			"--desync-quic-mode", "drop",
			"--desync-quic-fake-preflight", "7",
			"--desync-safe-sni", "example.org",
		)
		assert.Equal(t,
			QUICOptions{Skip: true, Mode: QUICModeDrop, FakePreflight: 7}, cfg.Desync.QUIC)
		assert.Equal(t, "example.org", cfg.Desync.SafeSNI)
		assert.Empty(t, warns)
	})

	t.Run("flags beat TOML", func(t *testing.T) {
		cfg, _ := runWithTOML(t, `
[desync]
safe-sni = "toml.example"

[desync.quic]
mode = "drop"
fake-preflight = 1
`,
			"--desync-quic-mode", "fake",
			"--desync-quic-fake-preflight", "9",
			"--desync-safe-sni", "flag.example",
		)
		assert.Equal(t, QUICOptions{Mode: QUICModeFake, FakePreflight: 9}, cfg.Desync.QUIC)
		assert.Equal(t, "flag.example", cfg.Desync.SafeSNI)
	})

	for _, args := range [][]string{
		{"--desync-quic-mode", "block"},
		{"--desync-quic-fake-preflight", "256"},
		{"--desync-quic-fake-preflight", "-1"},
		{"--desync-safe-sni", "192.0.2.1"},
		{"--desync-safe-sni", ""},
		{"--desync-safe-sni", "a_b.com"},
	} {
		t.Run("rejects "+strings.Join(args, " "), func(t *testing.T) {
			_, _, err := runCmd(t, "", args...)
			assert.Error(t, err)
		})
	}
}

// TestCreateCommand_FlagsMarkTOMLKeys checks that each config flag marks the
// TOML path of its option, and that the path is a real TOML key: setting it
// in a TOML file, to the value given to the flag, loads the same Config,
// marks included. The value differs from the default, so a path that no
// TOML decoder reads would leave the Config at its defaults and fail.
func TestCreateCommand_FlagsMarkTOMLKeys(t *testing.T) {
	// flagsWithoutKey are the flags that set no option of the TOML config:
	// they choose the config file, print the version, or are deprecated
	// and ignored.
	flagsWithoutKey := []string{
		"clean", "config", "version",
		"dns-cache", "dns-qtype", "gateway", "https-chunk-size",
	}
	tcs := []struct {
		flag string
		args []string
		key  string
		toml string
	}{
		{"app-mode", []string{"socks5"}, "app.mode", `"socks5"`},
		{"listen-addr", []string{"127.0.0.1:9090"}, "app.listen-addr", `"127.0.0.1:9090"`},
		{"log-level", []string{"debug"}, "app.log-level", `"debug"`},
		{"no-tui", nil, "app.no-tui", "true"},
		{"auto-configure-network", nil, "app.auto-configure-network", "true"},
		{"ipv6", []string{"--ipv6=false"}, "app.ipv6", "false"},
		{"freebsd-fib", []string{"3"}, "app.freebsd-fib", "3"},
		{"tcp-timeout", []string{"5000"}, "connection.tcp-timeout", "5000"},
		{"udp-idle-timeout", []string{"5000"}, "connection.udp-idle-timeout", "5000"},
		{"dns-addr", []string{"1.1.1.1:53"}, "dns.addr", `"1.1.1.1:53"`},
		{"dns-mode", []string{"https"}, "dns.mode", `"https"`},
		{
			"dns-https-url",
			[]string{"https://1.1.1.1/dns-query"},
			"dns.https-url", `"https://1.1.1.1/dns-query"`,
		},
		{"dns-timeout", []string{"6000"}, "dns.timeout", "6000"},
		{"desync-fake-ttl-default", []string{"20"}, "desync.fake-ttl.default", "20"},
		// The deprecated flag's hop count 5 gives the TTL 4.
		{"default-fake-ttl", []string{"5"}, "desync.fake-ttl.default", "4"},
		{"desync-fake-ttl-min", []string{"2"}, "desync.fake-ttl.min", "2"},
		{"desync-fake-ttl-max", []string{"200"}, "desync.fake-ttl.max", "200"},
		{
			"desync-fake-ttl-offset",
			[]string{"--desync-fake-ttl-offset=-3"},
			"desync.fake-ttl.offset", "-3",
		},
		{"desync-tls-fake-preflight", []string{"3"}, "desync.tls.fake-preflight", "3"},
		{
			"desync-tls-fake-preflight-data",
			[]string{"0x16,0x03"},
			"desync.tls.fake-preflight-data", "[0x16, 0x03]",
		},
		{"desync-tls-disorder", nil, "desync.tls.disorder", "true"},
		{
			"desync-tls-split-mode",
			[]string{"chunk:50"},
			"desync.tls.split-mode",
			`"chunk:50"`,
		},
		{"desync-tls-skip", nil, "desync.tls.skip", "true"},
		{"desync-tls-fake-stutter", []string{"2"}, "desync.tls.fake-stutter", "2"},
		{
			"desync-tls-fake-seq-offset",
			[]string{"100"},
			"desync.tls.fake-seq-offset",
			"100",
		},
		{
			"desync-tls-fake-ack-offset",
			[]string{"200"},
			"desync.tls.fake-ack-offset",
			"200",
		},
		{"desync-tls-fake-bad-md5sig", nil, "desync.tls.fake-bad-md5sig", "true"},
		{"desync-tls-syn-ack-timeout", []string{"50"}, "desync.tls.syn-ack-timeout", "50"},
		{"https-fake-count", []string{"3"}, "desync.tls.fake-preflight", "3"},
		{
			"https-fake-packet",
			[]string{"0x16,0x03"},
			"desync.tls.fake-preflight-data", "[0x16, 0x03]",
		},
		{"https-disorder", nil, "desync.tls.disorder", "true"},
		{"https-split-mode", []string{"chunk:50"}, "desync.tls.split-mode", `"chunk:50"`},
		{"https-skip", nil, "desync.tls.skip", "true"},
		{"desync-udp-fake-preflight", []string{"5"}, "desync.udp.fake-preflight", "5"},
		{
			"desync-udp-fake-preflight-data",
			[]string{"0x01,0x02"},
			"desync.udp.fake-preflight-data", "[0x01, 0x02]",
		},
		{"desync-udp-skip", nil, "desync.udp.skip", "true"},
		{"udp-fake-count", []string{"5"}, "desync.udp.fake-preflight", "5"},
		{
			"udp-fake-packet",
			[]string{"0x01,0x02"},
			"desync.udp.fake-preflight-data", "[0x01, 0x02]",
		},
		{"udp-skip", nil, "desync.udp.skip", "true"},
		{"desync-quic-skip", nil, "desync.quic.skip", "true"},
		{"desync-quic-mode", []string{"drop"}, "desync.quic.mode", `"drop"`},
		{"desync-quic-fake-preflight", []string{"7"}, "desync.quic.fake-preflight", "7"},
		{"desync-safe-sni", []string{"example.org"}, "desync.safe-sni", `"example.org"`},
	}

	t.Run("every flag is covered", func(t *testing.T) {
		helpFlag, helpTemplate := cli.HelpFlag, cli.RootCommandHelpTemplate
		t.Cleanup(
			func() { cli.HelpFlag, cli.RootCommandHelpTemplate = helpFlag, helpTemplate },
		)
		var names []string
		for _, f := range CreateCommand(nil, "", "", "").Flags {
			names = append(names, f.Names()[0])
		}
		covered := slices.Clone(flagsWithoutKey)
		for _, tc := range tcs {
			covered = append(covered, tc.flag)
		}
		assert.ElementsMatch(t, names, covered)
	})

	for _, flag := range flagsWithoutKey {
		t.Run(flag+" marks nothing", func(t *testing.T) {
			args := []string{"--" + flag}
			switch flag {
			case "clean", "version":
				t.Skip("--clean is always given; --version exits")
			case "config":
				args = nil // runCmd gives --config with a TOML
			case "dns-qtype", "gateway":
				args = append(args, "ipv4")
			case "https-chunk-size":
				args = append(args, "10")
			}
			toml := ""
			if flag == "config" {
				toml = "# empty\n"
			}
			cfg, _ := runWithTOML(t, toml, args...)
			assert.Empty(t, cfg.set)
		})
	}

	defaults, _ := runWithTOML(t, "")
	for _, tc := range tcs {
		t.Run(tc.flag, func(t *testing.T) {
			args := tc.args
			if len(args) == 0 || !strings.HasPrefix(args[0], "--") {
				args = append([]string{"--" + tc.flag}, args...)
			}
			fromFlag, _ := runWithTOML(t, "", args...)
			assert.Equal(t, map[string]bool{tc.key: true}, fromFlag.set)

			fromTOML, _ := runWithTOML(t, tc.key+" = "+tc.toml+"\n")
			assert.Equal(t, fromFlag, fromTOML, "the TOML key sets what the flag sets")

			unmarked := *fromFlag
			unmarked.set = nil
			assert.NotEqual(t, defaults, &unmarked, "the value is not the default")
		})
	}
}
