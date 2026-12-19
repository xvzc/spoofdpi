package config

import (
	"bytes"
	"context"
	"io"
	"maps"
	"net"
	"os"
	"path/filepath"
	"runtime"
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
				assert.Equal(t, uint8(8), cfg.Desync.FakeTTLDefault)
				assert.Equal(t, int64(5000), cfg.DNS.Timeout.Milliseconds())
				assert.Equal(t, int64(10000), cfg.Conn.TCPTimeout.Milliseconds())
				assert.Equal(t, int64(120000), cfg.Conn.UDPIdleTimeout.Milliseconds())
				assert.Equal(t, "8.8.8.8:53", cfg.DNS.Addr.String())
				assert.Equal(t, DNSModeUDP, cfg.DNS.Mode)
				assert.Equal(t, "https://dns.google/dns-query", cfg.DNS.HTTPSURL)
				assert.Equal(t, IPFamilyIPv4|IPFamilyIPv6, cfg.Conn.IPFamilies)
				assert.Equal(t, uint8(0), cfg.Desync.TLSFakePreflight)
				assert.False(t, cfg.Desync.TLSSplitDisorder)
				assert.Equal(t, TLSSplit{Mode: TLSSplitSNI}, cfg.Desync.TLSSplit)
				assert.False(t, cfg.Desync.TLSSkip)
				assert.Equal(t, uint8(0), cfg.Desync.UDPFakePreflight)
				assert.Equal(t, 64, len(cfg.Desync.UDPFakePreflightData))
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
				"--conn-ip-families", "ipv4",
				"--desync-fake-ttl-default", "128",
				"--dns-timeout", "6000",
				"--conn-tcp-timeout", "5000",
				"--conn-udp-idle-timeout", "5000",
				"--dns-addr", "1.1.1.1:53",
				"--dns-mode", "https",
				"--dns-https-url", "https://cloudflare-dns.com/dns-query",
				"--desync-tls-fake-preflight", "10",
				"--desync-tls-fake-preflight-data", "0x16, 0x03",
				"--desync-tls-split-disorder",
				"--desync-tls-split", "mode=chunk:size=50",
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
				assert.Equal(t, IPFamilyIPv4, cfg.Conn.IPFamilies)
				assert.Equal(t, uint8(128), cfg.Desync.FakeTTLDefault)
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
				assert.Equal(t, 6000*time.Millisecond, cfg.DNS.Timeout)

				// HTTPS
				assert.Equal(t, uint8(10), cfg.Desync.TLSFakePreflight)
				assert.Equal(t, []byte{0x16, 0x03}, cfg.Desync.TLSFakePreflightData)
				assert.True(t, cfg.Desync.TLSSplitDisorder)
				assert.Equal(
					t,
					TLSSplit{Mode: TLSSplitChunk, ChunkSizes: []int{50}},
					cfg.Desync.TLSSplit,
				)
				assert.True(t, cfg.Desync.TLSSkip)

				// UDP
				assert.Equal(t, uint8(5), cfg.Desync.UDPFakePreflight)
				assert.Equal(t, []byte{0x01, 0x02}, cfg.Desync.UDPFakePreflightData)
			},
		},
		{
			name: "alternative values",
			args: []string{
				"spoofdpi",
				"--clean",
				"--log-level", "error",
				"--dns-mode", "system",
				"--desync-tls-split", "mode=random",
			},
			assert: func(t *testing.T, cfg *Config) {
				assert.Equal(t, zerolog.ErrorLevel, cfg.App.LogLevel)
				assert.Equal(t, DNSModeSystem, cfg.DNS.Mode)
				assert.Equal(t, TLSSplit{Mode: TLSSplitRandom}, cfg.Desync.TLSSplit)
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

// TestCreateCommand_InterceptMode checks that the hidden intercept mode is
// accepted as a flag value, runs on Linux only, and stays out of the help.
func TestCreateCommand_InterceptMode(t *testing.T) {
	t.Run("flag", func(t *testing.T) {
		cfg, _, err := runCmd(t, "", "--app-mode", "intercept")
		if runtime.GOOS != "linux" {
			assert.EqualError(t, err, "intercept mode is supported on Linux only")
			return
		}
		require.NoError(t, err)
		assert.Equal(t, AppModeIntercept, cfg.App.Mode)
	})

	t.Run("help", func(t *testing.T) {
		var out bytes.Buffer
		cmd := CreateCommand(
			func(context.Context, string, *Config) error { return nil },
			"v0.0.0", "commit", "build",
		)
		cmd.Writer = &out
		require.NoError(t, cmd.Run(context.Background(), []string{"spoofdpi", "--help"}))
		assert.Contains(t, out.String(), "--app-mode")
		assert.NotContains(t, out.String(), "intercept")
	})
}

func TestCreateCommand_IPFamily(t *testing.T) {
	tcs := []struct {
		name    string
		args    []string
		want    IPFamily
		wantErr string
	}{
		{name: "default", args: nil, want: IPFamilyIPv4 | IPFamilyIPv6},
		{name: "ipv4", args: []string{"--conn-ip-families", "ipv4"}, want: IPFamilyIPv4},
		{name: "ipv6", args: []string{"--conn-ip-families", "ipv6"}, want: IPFamilyIPv6},
		{
			name: "both, comma separated",
			args: []string{"--conn-ip-families", "ipv6,ipv4"},
			want: IPFamilyIPv4 | IPFamilyIPv6,
		},
		{
			name:    "empty",
			args:    []string{"--conn-ip-families", ""},
			wantErr: "value '' is invalid (allowed: ipv4, ipv6)",
		},
		{
			name:    "duplicate",
			args:    []string{"--conn-ip-families", "ipv4,ipv4"},
			wantErr: "value 'ipv4' is given twice",
		},
		{
			name:    "unknown",
			args:    []string{"--conn-ip-families", "ipv5"},
			wantErr: "value 'ipv5' is invalid (allowed: ipv4, ipv6)",
		},
		{
			name:    "the removed --ipv6 flag",
			args:    []string{"--ipv6"},
			wantErr: "flag provided but not defined: -ipv6",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			cfg, _, err := runCmd(t, "", tc.args...)
			if tc.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tc.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, cfg.Conn.IPFamilies)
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
		"--conn-tcp-timeout":      func(c *Config) time.Duration { return c.Conn.TCPTimeout },
		"--conn-udp-idle-timeout": func(c *Config) time.Duration { return c.Conn.UDPIdleTimeout },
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

[conn]
    tcp-timeout = 1000
    udp-idle-timeout = 1000

[dns]
    addr = "8.8.8.8:53"
    mode = "https"
    https-url = "https://1.1.1.1/dns-query"
    timeout = 1000

[desync]
    fake-ttl-default = 100
    tls-split-disorder = true
    tls-fake-preflight = 5
    tls-fake-preflight-data = [0x01, 0x02, 0x03]
    tls-split = "mode=chunk:size=20"
    tls-skip = true

[[dns.rules]]
    name = "test-rule"
    match = { domains = ["example.com"] }
    mode = "udp"
    addr = "8.8.4.4:53"
    https-url = "https://8.8.8.8/dns-query"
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
		"--conn-tcp-timeout", "2000",
		"--conn-udp-idle-timeout", "2000",
		"--desync-fake-ttl-default", "200",
		"--dns-addr", "1.1.1.1:53",
		"--dns-mode", "udp",
		"--dns-https-url", "https://8.8.8.8/dns-query",
		"--desync-tls-split-disorder=false",
		"--desync-tls-fake-preflight", "10",
		"--desync-tls-fake-preflight-data", "0xff,0xff",
		"--desync-tls-split", "mode=chunk:size=10",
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
	assert.Equal(t, uint8(200), capturedCfg.Desync.FakeTTLDefault)

	// DNS
	assert.Equal(t, "1.1.1.1:53", capturedCfg.DNS.Addr.String())
	assert.Equal(t, DNSModeUDP, capturedCfg.DNS.Mode)
	assert.Equal(t, "https://8.8.8.8/dns-query", capturedCfg.DNS.HTTPSURL)

	// HTTPS
	assert.False(t, capturedCfg.Desync.TLSSplitDisorder)
	assert.Equal(t, uint8(10), capturedCfg.Desync.TLSFakePreflight)
	assert.Equal(t, []byte{0xff, 0xff}, capturedCfg.Desync.TLSFakePreflightData)
	assert.Equal(
		t,
		TLSSplit{Mode: TLSSplitChunk, ChunkSizes: []int{10}},
		capturedCfg.Desync.TLSSplit,
	)
	assert.False(t, capturedCfg.Desync.TLSSkip)

	// UDP
	assert.Equal(t, uint8(20), capturedCfg.Desync.UDPFakePreflight)
	assert.Equal(t, []byte{0xcc, 0xdd}, capturedCfg.Desync.UDPFakePreflightData)
	assert.Equal(t, []byte{0xcc, 0xdd}, capturedCfg.Desync.UDPFakePreflightData)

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
		{flag: "desync-tls-split", values: availableTLSSplitModeValues},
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
		var patch DNSPatch
		cmd := &cli.Command{Name: "test", Flags: DNSFlags(&patch)}
		err := cmd.Run(context.Background(), append([]string{"test"}, args...))
		opts := DefaultConfig().DNS
		patch.ApplyTo(&opts)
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
		assert.True(t, cfg.Desync.QUICSkip)
		assert.Equal(t, QUICModeDrop, cfg.Desync.QUICMode)
		assert.Equal(t, uint8(7), cfg.Desync.QUICFakePreflight)
		assert.Equal(t, "example.org", cfg.Desync.SafeSNI)
		assert.Empty(t, warns)
	})

	t.Run("flags beat TOML", func(t *testing.T) {
		cfg, _ := runWithTOML(t, `
[desync]
safe-sni = "toml.example"
quic-mode = "drop"
quic-fake-preflight = 1
`,
			"--desync-quic-mode", "fake",
			"--desync-quic-fake-preflight", "9",
			"--desync-safe-sni", "flag.example",
		)
		assert.False(t, cfg.Desync.QUICSkip)
		assert.Equal(t, QUICModeFake, cfg.Desync.QUICMode)
		assert.Equal(t, uint8(9), cfg.Desync.QUICFakePreflight)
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

// Each option has the flag --<section>-<tag>, which sets what the TOML key of
// the tag sets, to a value that differs from the default: the flag of a
// runtime section's option sets the same field of the flag patch as the key
// does of the file's. Each other flag is an app option's, or one of
// flagsWithoutOption.
func TestCreateCommand_optionFlags(t *testing.T) {
	// flagsWithoutOption are the flags that set no option of the config: they
	// choose the config file, load no config file, print the version, or add
	// a rule.
	flagsWithoutOption := slices.Concat(
		[]string{"clean", "config", "version"},
		slices.Collect(maps.Values(ruleFlagNames)),
	)

	helpFlag, helpTemplate := cli.HelpFlag, cli.RootCommandHelpTemplate
	t.Cleanup(
		func() { cli.HelpFlag, cli.RootCommandHelpTemplate = helpFlag, helpTemplate },
	)
	var flags []string
	for _, f := range CreateCommand(nil, "", "", "").Flags {
		flags = append(flags, f.Names()[0])
	}

	// Each option with its flag: --<section>-<tag>, or the one in appFlags.
	type optionFlag struct {
		section optionSection
		tag     string
		flag    string
	}
	var optionFlags []optionFlag
	for _, section := range optionSections {
		for _, tag := range section.tags() {
			optionFlags = append(
				optionFlags,
				optionFlag{section, tag, section.name + "-" + tag},
			)
		}
	}
	for _, tag := range appSection.tags() {
		flag, ok := appFlags[tag]
		require.True(t, ok, "app.%s is not in appFlags", tag)
		if flag != "" {
			optionFlags = append(optionFlags, optionFlag{appSection, tag, flag})
		}
	}

	// flagPatch returns the flag patch of a run with args and no config file.
	// It runs before runWithTOML, which clears the warnings that it adds.
	flagPatch := func(t *testing.T, args ...string) RuntimePatch {
		t.Helper()
		var patch RuntimePatch
		cmd := createCommand(
			func(context.Context, string, *Config) error { return nil },
			"", "", "", &patch,
		)
		argv := append([]string{"spoofdpi", "--clean"}, args...)
		require.NoError(t, cmd.Run(context.Background(), argv))
		return patch
	}

	defaults, _ := runWithTOML(t, "")
	known := slices.Clone(flagsWithoutOption)
	for _, o := range optionFlags {
		known = append(known, o.flag)
		t.Run(o.flag, func(t *testing.T) {
			require.Contains(t, flags, o.flag)

			arg := "--" + o.flag
			if value := o.section.sample(t, o.tag).flag; value != "" {
				arg += "=" + value
			}
			wantPatch := RuntimePatch{}
			if o.section.name != appSection.name {
				wantPatch = o.section.samplePatch(t, o.tag)
			}
			assert.Equal(t, wantPatch, flagPatch(t, arg),
				"the flag sets the patch field that the TOML key sets")
			fromFlag, _ := runWithTOML(t, "", arg)
			fromTOML := o.section.loadSample(t, o.tag)
			assert.Equal(t, fromTOML, fromFlag, "the flag sets what the TOML key sets")
			assert.NotEqual(t, o.section.of(defaults), o.section.of(fromFlag),
				"the sample is not the default")
		})
	}

	t.Run("no flag and an empty config file set nothing", func(t *testing.T) {
		assert.Equal(t, RuntimePatch{}, flagPatch(t))
		cfg, _ := runWithTOML(t, "# empty\n")
		assert.Equal(t, defaults, cfg)
	})

	t.Run("every flag is an option's", func(t *testing.T) {
		for _, flag := range flags {
			assert.Contains(t, known, flag, "flag %q is of no option", flag)
		}
	})
}

// A rule flag takes each of its uses whole, commas included.
func TestRuleFlag(t *testing.T) {
	values := []string{
		`match.domains=["a.example", "b.example"], tls-split-disorder=true`,
		`match.cidrs=["10.0.0.0/8"], udp-skip=true`,
	}
	cmd := &cli.Command{
		Name:  "spoofdpi",
		Flags: []cli.Flag{ruleFlag(desyncRulesPath)},
		Action: func(ctx context.Context, cmd *cli.Command) error {
			assert.Equal(t, values, cmd.Value("desync-rule"))
			return nil
		},
	}
	require.NoError(t, cmd.Run(context.Background(), []string{
		"spoofdpi", "--desync-rule", values[0], "--desync-rule=" + values[1],
	}))
}

func TestLoadArgs(t *testing.T) {
	tcs := []struct {
		name   string
		args   []string
		env    string
		assert func(t *testing.T, cfg *Config)
		errHas []string
	}{
		{
			name: "valid rules",
			args: []string{
				"--clean",
				"--desync-rule",
				`match.domains=["a.example"], name="ru", tls-split-disorder=true`,
				"--desync-rule",
				`match.domains=["b.example"], tls-split-disorder=true`,
				"--dns-rule",
				`match.domains=["a.example"], mode="https"`,
			},
			assert: func(t *testing.T, cfg *Config) {
				require.Len(t, cfg.Rules.TLS, 2)
				assert.Equal(t, "--desync-rule[0]", cfg.Rules.TLS[0].Origin)
				assert.Equal(t, "ru", cfg.Rules.TLS[0].Name)
				assert.Equal(t, "--desync-rule[1]", cfg.Rules.TLS[1].Origin)
				require.Len(t, cfg.Rules.DNS, 1)
				assert.Equal(t, "--dns-rule[0]", cfg.Rules.DNS[0].Origin)
			},
		},
		{
			name: "desync rule without match",
			args: []string{
				"--clean",
				"--desync-rule", `match.domains=["a.example"], tls-split-disorder=true`,
				"--desync-rule", `tls-split-disorder=true`,
			},
			errHas: []string{"--desync-rule[1]", "rule must have match attribute"},
		},
		{
			name: "unknown key in dns rule",
			args: []string{
				"--clean", "--dns-rule", `match.domains=["a.example"], nope=1`,
			},
			errHas: []string{"--dns-rule[0]"},
		},
		{
			name:   "unknown flag",
			args:   []string{"--clean", "--bogus"},
			errHas: []string{"bogus"},
		},
		{
			name:   "help flag",
			args:   []string{"-h"},
			errHas: []string{"did not run"},
		},
		{
			name: "match all domains",
			args: []string{
				"--clean", "--desync-rule", `match.domains=["**"], tls-split-disorder=true`,
			},
			assert: func(t *testing.T, cfg *Config) {
				require.Len(t, cfg.Rules.TLS, 1)
			},
		},
		{
			name: "clean ignores SPOOFDPI_CONFIG",
			args: []string{"--clean"},
			env:  filepath.Join(t.TempDir(), "missing.toml"),
			assert: func(t *testing.T, cfg *Config) {
				assert.NotNil(t, cfg)
			},
		},
		{
			name:   "SPOOFDPI_CONFIG is read without clean",
			args:   nil,
			env:    filepath.Join(t.TempDir(), "missing.toml"),
			errHas: []string{"missing.toml"},
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			if tc.env != "" {
				t.Setenv("SPOOFDPI_CONFIG", tc.env)
			}
			helpFlag, helpTemplate := cli.HelpFlag, cli.RootCommandHelpTemplate

			// LoadArgs must only return the error, not print it. The pipe is
			// read concurrently so that large output cannot block the test.
			stdout, stderr := os.Stdout, os.Stderr
			r, w, err := os.Pipe()
			require.NoError(t, err)
			printedCh := make(chan []byte)
			go func() {
				printed, _ := io.ReadAll(r)
				printedCh <- printed
			}()
			os.Stdout, os.Stderr = w, w
			restore := func() { os.Stdout, os.Stderr = stdout, stderr }
			t.Cleanup(restore)
			cfg, loadErr := LoadArgs(context.Background(), tc.args)
			restore()
			require.NoError(t, w.Close())
			printed := <-printedCh
			// Help is printed to stdout by urfave/cli itself.
			if !slices.Contains(tc.args, "-h") {
				assert.Empty(t, string(printed))
			}

			assert.Same(t, helpFlag, cli.HelpFlag)
			assert.Equal(t, helpTemplate, cli.RootCommandHelpTemplate)

			if tc.errHas != nil {
				require.Error(t, loadErr)
				assert.Nil(t, cfg)
				for _, s := range tc.errHas {
					assert.Contains(t, loadErr.Error(), s)
				}
				return
			}
			require.NoError(t, loadErr)
			tc.assert(t, cfg)
		})
	}
}
