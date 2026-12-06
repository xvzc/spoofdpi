package config

import (
	"context"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"os"
	"os/user"
	"slices"
	"strings"
	"time"

	"github.com/rs/zerolog"
	"github.com/urfave/cli/v3"
)

// DefaultConfig returns a fully-populated Config with default values for
// every field. Used as the starting point of the load pipeline
// (defaults → TOML → CLI → Finalize → Validate). Tests that need a
// single section (e.g. base RuntimeConfig for resolveRules) reach in
// via DefaultConfig().RuntimeConfig / .App.
func DefaultConfig() *Config { //exhaustruct:enforce
	return &Config{
		App: AppOptions{ //exhaustruct:enforce
			NoTUI:                false,
			LogLevel:             zerolog.InfoLevel,
			Silent:               false,
			AutoConfigureNetwork: false,
			Mode:                 AppModeHTTP,
			ListenAddr:           net.TCPAddr{},
			FreebsdFIB:           0,
			IPv6:                 true,
		},
		Rules:    nil,
		RuleSets: RuleSets{DNS: nil, Conn: nil, TLS: nil, QUIC: nil, UDP: nil},
		RuntimeConfig: RuntimeConfig{ //exhaustruct:enforce
			Conn: ConnOptions{ //exhaustruct:enforce
				TCPTimeout:     10000 * time.Millisecond,
				UDPIdleTimeout: 120000 * time.Millisecond,
			},
			DNS: DNSOptions{ //exhaustruct:enforce
				Mode:     DNSModeUDP,
				Addr:     net.TCPAddr{IP: net.ParseIP("8.8.8.8"), Port: 53, Zone: ""},
				HTTPSURL: "https://dns.google/dns-query",
				QType:    DNSQueryIPv4,
				Timeout:  5000 * time.Millisecond,
			},
			Desync: DesyncOptions{ //exhaustruct:enforce
				FakeTTL: FakeTTLOptions{ //exhaustruct:enforce
					Default: 8,
					Offset:  0,
					Min:     1,
					Max:     255,
				},
				TLS: HTTPSOptions{ //exhaustruct:enforce
					Disorder:          false,
					FakePreflight:     0,
					FakeStutter:       0,
					FakePreflightData: nil,
					FakeSeqOffset:     0,
					FakeAckOffset:     0,
					FakeBadMD5Sig:     false,
					SynAckTimeout:     100 * time.Millisecond,
					SplitMode:         HTTPSSplitModeSNI,
					ChunkSize:         DefaultChunkSize,
					CustomSplit:       nil,
					Skip:              false,
				},
				UDP: UDPOptions{ //exhaustruct:enforce
					Skip:              false,
					FakePreflight:     0,
					FakePreflightData: make([]byte, 64),
				},
				QUIC: QUICOptions{ //exhaustruct:enforce
					Skip:          false,
					Mode:          QUICModeFake,
					FakePreflight: 0,
				},
				SafeSNI: "www.google.com",
			},
			IPv6: true,
		},
		set: nil,
	}
}

func CreateCommand(
	runFunc func(ctx context.Context, configDir string, cfg *Config) error,
	version string,
	commit string,
	build string,
) *cli.Command {
	cli.RootCommandHelpTemplate = createHelpTemplate()

	// cliOverrides is appended to by Flag.Action below — once per flag the
	// user actually sets. Load applies them after loadTOML so CLI wins.
	var cliOverrides []func(*Config)
	// deprecatedOverrides holds the overrides from deprecated flag names.
	// They are applied before cliOverrides so the current names win.
	//
	// TODO(deprecated): remove once no deprecated flag names are left
	// (--https-*, --udp-fake-count, --udp-fake-packet, --udp-skip,
	// --default-fake-ttl).
	var deprecatedOverrides []func(*Config)
	defaultCfg := DefaultConfig()

	cmd := &cli.Command{
		Name:        "spoofdpi",
		Usage:       "Run the server",
		Description: "Runs the DPI-bypass proxy server.",
		// The server takes options only, so the word "help" is not special.
		HideHelpCommand: true,
		ErrWriter:       io.Discard,
		OnUsageError: func(ctx context.Context, cmd *cli.Command, err error, sub bool) error {
			return err
		},
		Flags: slices.Concat([]cli.Flag{
			&cli.StringFlag{
				Name: "app-mode",
				Usage: fmt.Sprintf(`%s
				Specifies the proxy mode.
				Note that 'socks5' and 'tun' modes are currently experimental.
				(default: %q)`,
					enumUsage(availableAppModeValues),
					defaultCfg.App.Mode.String(),
				),
				OnlyOnce:  true,
				Validator: checkAppMode,
				Action: func(ctx context.Context, cmd *cli.Command, v string) error {
					mode := MustParseServerModeType(v)
					cliOverrides = append(cliOverrides, func(cfg *Config) {
						cfg.App.Mode = mode
						cfg.markSet("app.mode")
					})
					return nil
				},
			},

			&cli.BoolFlag{
				Name: "clean",
				Usage: `
				if set, all configuration files will be ignored (default: false)`,
				OnlyOnce: true,
			},

			&cli.StringFlag{
				Name:    "config",
				Aliases: []string{"c"},
				Usage: `
				Custom location of the config file to load. Options given through the command 
				line flags will override the options set in this file.`,
				OnlyOnce: true,
				Sources:  cli.EnvVars("SPOOFDPI_CONFIG"),
			},

			&cli.Int64Flag{
				Name: "desync-fake-ttl-default",
				Usage: fmt.Sprintf(`
				TTL of fake packets until the hop count to the server is learned.
				(default: %v)`,
					defaultCfg.Desync.FakeTTL.Default,
				),
				OnlyOnce:  true,
				Validator: checkUint8NonZero,
				Action: func(ctx context.Context, cmd *cli.Command, v int64) error {
					n := uint8(v)
					cliOverrides = append(cliOverrides, func(cfg *Config) {
						cfg.Desync.FakeTTL.Default = n
						cfg.markSet("desync.fake-ttl.default")
					})
					return nil
				},
			},

			// Deprecated name of --desync-fake-ttl-default; its value is
			// converted, see legacyFakeTTLDefault.
			//
			// TODO(deprecated): renamed to --desync-fake-ttl-default after
			// v1.6.1; remove with the default-fake-ttl TOML key (legacy.go).
			&cli.Int64Flag{
				Name:      "default-fake-ttl",
				Hidden:    true,
				OnlyOnce:  true,
				Validator: checkUint8NonZero,
				Action: func(ctx context.Context, cmd *cli.Command, v int64) error {
					// v1.6.1's hop count, as the TTL it gave (see
					// legacyFakeTTLDefault).
					n := uint8(legacyFakeTTLDefault(v))
					AddWarnMsg(fmt.Sprintf(
						"'--default-fake-ttl' is deprecated; "+
							"use '--desync-fake-ttl-default %d', the TTL it gave", n))
					deprecatedOverrides = append(deprecatedOverrides, func(cfg *Config) {
						cfg.Desync.FakeTTL.Default = n
						cfg.markSet("desync.fake-ttl.default")
					})
					return nil
				},
			},

			&cli.Int64Flag{
				Name: "desync-fake-ttl-min",
				Usage: fmt.Sprintf(`
				Lower bound of the TTL of fake packets. (default: %v)`,
					defaultCfg.Desync.FakeTTL.Min,
				),
				OnlyOnce:  true,
				Validator: checkUint8NonZero,
				Action: func(ctx context.Context, cmd *cli.Command, v int64) error {
					n := uint8(v)
					cliOverrides = append(cliOverrides, func(cfg *Config) {
						cfg.Desync.FakeTTL.Min = n
						cfg.markSet("desync.fake-ttl.min")
					})
					return nil
				},
			},

			&cli.Int64Flag{
				Name: "desync-fake-ttl-max",
				Usage: fmt.Sprintf(`
				Upper bound of the TTL of fake packets. (default: %v)`,
					defaultCfg.Desync.FakeTTL.Max,
				),
				OnlyOnce:  true,
				Validator: checkUint8NonZero,
				Action: func(ctx context.Context, cmd *cli.Command, v int64) error {
					n := uint8(v)
					cliOverrides = append(cliOverrides, func(cfg *Config) {
						cfg.Desync.FakeTTL.Max = n
						cfg.markSet("desync.fake-ttl.max")
					})
					return nil
				},
			},

			&cli.Int64Flag{
				Name: "desync-fake-ttl-offset",
				Usage: fmt.Sprintf(`
				Added to the learned hop count minus 1 to set the TTL of fake
				packets; not applied to --desync-fake-ttl-default. Use '--desync-fake-ttl-offset=-N' for
				negative values.
				(default: %v)`,
					defaultCfg.Desync.FakeTTL.Offset,
				),
				OnlyOnce:  true,
				Validator: checkInt8,
				Action: func(ctx context.Context, cmd *cli.Command, v int64) error {
					n := int8(v)
					cliOverrides = append(cliOverrides, func(cfg *Config) {
						cfg.Desync.FakeTTL.Offset = n
						cfg.markSet("desync.fake-ttl.offset")
					})
					return nil
				},
			},

			// Deprecated and ignored: DNS answers are always cached.
			//
			// TODO(deprecated): removed after v1.6.0; remove with the
			// 'cache' key of DNSOptions (types.go).
			&cli.BoolFlag{
				Name:     "dns-cache",
				Hidden:   true,
				OnlyOnce: true,
				Action: func(ctx context.Context, cmd *cli.Command, v bool) error {
					AddWarnMsg(
						"'--dns-cache' is deprecated and ignored; DNS answers are always cached",
					)
					return nil
				},
			},

			// Deprecated and ignored: the record types follow --ipv6.
			//
			// TODO(deprecated): removed after v1.6.0; remove with the
			// 'qtype' key of DNSOptions (types.go).
			&cli.StringFlag{
				Name:     "dns-qtype",
				Hidden:   true,
				OnlyOnce: true,
				Action: func(ctx context.Context, cmd *cli.Command, v string) error {
					AddWarnMsg(
						"'--dns-qtype' is deprecated and ignored; use '--ipv6=false' to resolve IPv4 addresses only",
					)
					return nil
				},
			},
		},
			dnsFlags(func(key string, apply func(*DNSOptions)) {
				cliOverrides = append(cliOverrides, func(cfg *Config) {
					apply(&cfg.DNS)
					cfg.markSet("dns." + key)
				})
			}),
			tlsFlags(desyncTLSFlagPrefix, false, defaultCfg, &cliOverrides),
			// TODO(deprecated): --https-* were renamed to --desync-tls-* after
			// v1.6.1; remove with the [https] fallback (legacy.go), then
			// drop tlsFlags' deprecated parameter.
			tlsFlags("https-", true, defaultCfg, &deprecatedOverrides),
			udpFlags(desyncUDPFlagPrefix, false, defaultCfg, &cliOverrides),
			// TODO(deprecated): --udp-fake-count, --udp-fake-packet and
			// --udp-skip were renamed to --desync-udp-* after v1.6.1; remove
			// them with the [udp] fallback (legacy.go), then drop udpFlags'
			// deprecated parameter.
			udpFlags("udp-", true, defaultCfg, &deprecatedOverrides),
			quicFlags(defaultCfg, &cliOverrides),
			[]cli.Flag{
				&cli.Int64Flag{
					Name: "udp-idle-timeout",
					Usage: fmt.Sprintf(`
				Idle timeout for udp connection in milliseconds. 
				Must be at least 1 (default: %v, max: %v)`,
						defaultCfg.Conn.UDPIdleTimeout.Milliseconds(),
						maxConnTimeoutMs,
					),
					Value:     0,
					OnlyOnce:  true,
					Validator: checkConnTimeout,
					Action: func(ctx context.Context, cmd *cli.Command, v int64) error {
						dur := time.Duration(v * int64(time.Millisecond))
						cliOverrides = append(cliOverrides, func(cfg *Config) {
							cfg.Conn.UDPIdleTimeout = dur
							cfg.markSet("connection.udp-idle-timeout")
						})
						return nil
					},
				},

				&cli.StringFlag{
					Name: "listen-addr",
					Usage: `
				IP address to listen on (default: 127.0.0.1:8080 for http, or 127.0.0.1:1080 for socks5)`,
					OnlyOnce:  true,
					Validator: checkHostPort,
					Action: func(ctx context.Context, cmd *cli.Command, v string) error {
						if v == "" {
							return nil
						}
						addr := MustParseTCPAddr(v)
						cliOverrides = append(cliOverrides, func(cfg *Config) {
							cfg.App.ListenAddr = addr
							cfg.markSet("app.listen-addr")
						})
						return nil
					},
				},

				// Deprecated and ignored: spoofdpi uses the system's route.
				// Any value is accepted, so that an old one does not fail.
				//
				// TODO(deprecated): removed after v1.6.0; remove with the
				// 'gateway' key of AppOptions (types.go).
				&cli.StringSliceFlag{
					Name:   "gateway",
					Hidden: true,
					Action: func(ctx context.Context, cmd *cli.Command, v []string) error {
						AddWarnMsg(
							"'--gateway' is deprecated and ignored; spoofdpi uses the system's route",
						)
						return nil
					},
				},

				&cli.StringFlag{
					Name: "log-level",
					Usage: `
				Set log level (default: "info")`,
					OnlyOnce:  true,
					Validator: checkLogLevel,
					Action: func(ctx context.Context, cmd *cli.Command, v string) error {
						level := MustParseLogLevel(v)
						cliOverrides = append(cliOverrides, func(cfg *Config) {
							cfg.App.LogLevel = level
							cfg.markSet("app.log-level")
						})
						return nil
					},
				},

				&cli.BoolFlag{
					Name: "no-tui",
					Usage: fmt.Sprintf(`
				Disable TUI and run in headless mode. (default: %v)`,
						defaultCfg.App.NoTUI,
					),
					OnlyOnce: true,
					Action: func(ctx context.Context, cmd *cli.Command, v bool) error {
						noTUI := v
						cliOverrides = append(cliOverrides, func(cfg *Config) {
							cfg.App.NoTUI = noTUI
							cfg.markSet("app.no-tui")
						})
						return nil
					},
				},

				&cli.BoolFlag{
					Name: "auto-configure-network",
					Usage: fmt.Sprintf(`
				Automatically set system-wide proxy configuration (default: %v)`,
						defaultCfg.App.AutoConfigureNetwork,
					),
					OnlyOnce: true,
					Action: func(ctx context.Context, cmd *cli.Command, v bool) error {
						auto := v
						cliOverrides = append(cliOverrides, func(cfg *Config) {
							cfg.App.AutoConfigureNetwork = auto
							cfg.markSet("app.auto-configure-network")
						})
						return nil
					},
				},

				&cli.BoolFlag{
					Name: "ipv6",
					Usage: fmt.Sprintf(`
				Use IPv6 when the system has an IPv6 route: DNS lookups ask for
				IPv6 addresses too, and tun mode routes IPv6 into the TUN. Without
				an IPv6 route, spoofdpi runs with IPv4 only. Pass '--ipv6=false'
				to not use IPv6. Rules without their own 'ipv6' follow this
				option. (default: %v)`,
						defaultCfg.App.IPv6,
					),
					OnlyOnce: true,
					Action: func(ctx context.Context, cmd *cli.Command, v bool) error {
						ipv6 := v
						cliOverrides = append(cliOverrides, func(cfg *Config) {
							cfg.App.IPv6 = ipv6
							cfg.markSet("app.ipv6")
						})
						return nil
					},
				},

				&cli.Int64Flag{
					Name: "tcp-timeout",
					Usage: fmt.Sprintf(`
				Timeout for tcp connection in milliseconds. 
				Must be at least 1 (default: %v, max: %v)`,
						defaultCfg.Conn.TCPTimeout.Milliseconds(),
						maxConnTimeoutMs,
					),
					Value:     0,
					OnlyOnce:  true,
					Validator: checkConnTimeout,
					Action: func(ctx context.Context, cmd *cli.Command, v int64) error {
						dur := time.Duration(v * int64(time.Millisecond))
						cliOverrides = append(cliOverrides, func(cfg *Config) {
							cfg.Conn.TCPTimeout = dur
							cfg.markSet("connection.tcp-timeout")
						})
						return nil
					},
				},

				&cli.Int64Flag{
					Name: "freebsd-fib",
					Usage: `
				FIB (1-15) that spoofdpi's own traffic uses in tun mode on
				FreeBSD. Required there; the FIB must be used by spoofdpi alone`,
					Value:     0,
					OnlyOnce:  true,
					Validator: checkFreeBSDFibID,
					Action: func(ctx context.Context, cmd *cli.Command, v int64) error {
						fib := int(v)
						cliOverrides = append(cliOverrides, func(cfg *Config) {
							cfg.App.FreebsdFIB = fib
							cfg.markSet("app.freebsd-fib")
						})
						return nil
					},
				},

				&cli.BoolFlag{
					Name: "version",
					Usage: `
				Print version; this may contain some other relevant information`,
					Aliases:  []string{"v"},
					OnlyOnce: true,
				},
			}),
		Action: func(ctx context.Context, cmd *cli.Command) error {
			if cmd.Bool("version") {
				fmt.Printf("spoofdpi %s %s (%s)\n", version, commit, build)
				fmt.Println("Official docs at https://spoofdpi.xvzc.dev")
				os.Exit(0)
			}

			// The server takes options only. Reject a stray word before
			// loading the config, as it is most likely a mistyped command.
			if cmd.NArg() > 0 {
				return fmt.Errorf("unexpected argument %q", cmd.Args().First())
			}

			cfg, configDir, err := Load(cmd, slices.Concat(deprecatedOverrides, cliOverrides))
			if err != nil {
				return err
			}

			return runFunc(ctx, configDir, cfg)
		},
	}

	cli.HelpFlag = &cli.BoolFlag{
		Name:    "help",
		Aliases: []string{"h"},
		Usage: `
        show help`,
	}

	return cmd
}

// enumUsage renders the accepted values of an enum flag as a usage hint,
// e.g. <"udp"|"https"|"system">. It is derived from the same slice the
// flag's validator checks against, so the help text cannot drift away from
// what the flag actually accepts.
func enumUsage(values []string) string {
	quoted := make([]string, len(values))
	for i, v := range values {
		quoted[i] = fmt.Sprintf("%q", v)
	}
	return "<" + strings.Join(quoted, "|") + ">"
}

func determineRealHome() string {
	sudoUser := os.Getenv("SUDO_USER")
	if sudoUser != "" {
		u, err := user.Lookup(sudoUser)
		if err == nil {
			return u.HomeDir
		}
	}

	u, err := user.Current()
	if err != nil {
		log.Fatal(err)
	}
	return u.HomeDir
}

func createHelpTemplate() string {
	return fmt.Sprintf(`NAME:
  %s
USAGE:
  %s {{if .Flags}}%s{{end}}
DESCRIPTION:
  {{.Description}}{{if .Flags}}
GLOBAL OPTIONS:
  {{range .VisibleFlags}}%s{{if .Aliases}}{{range .Aliases}}%s{{end}}{{end}} %s %s %s
	{{end}}{{end}}
	`,
		"{{.Name}} - {{.Usage}}",
		"{{.Name}}", // spoofdpi
		"[global options]",
		"--{{.Name}}", // --option
		", -{{.}}",    // -o
		"{{.TypeName}}",
		"{{.Usage}}",
		"{{.DefaultText}}",
	)
}

// DNSFlags builds the --dns-addr, --dns-mode, --dns-https-url and
// --dns-timeout flags. Each flag the user sets validates its value and
// passes a closure that writes the parsed value to override; the caller
// decides when to run it, e.g. after the TOML is loaded so the flags win.
func DNSFlags(override func(apply func(*DNSOptions))) []cli.Flag {
	return dnsFlags(func(_ string, apply func(*DNSOptions)) { override(apply) })
}

// dnsFlags is DNSFlags that also passes override the key of the option in
// the [dns] table, such as "mode".
func dnsFlags(override func(key string, apply func(*DNSOptions))) []cli.Flag {
	defaultDNS := DefaultConfig().DNS

	return []cli.Flag{
		&cli.StringFlag{
			Name: "dns-addr",
			Usage: fmt.Sprintf(`<ip:port>
				Upstream DNS server address for standard UDP queries. (default: %v)`,
				defaultDNS.Addr.String(),
			),
			OnlyOnce:  true,
			Validator: checkHostPort,
			Action: func(ctx context.Context, cmd *cli.Command, v string) error {
				addr := MustParseTCPAddr(v)
				override("addr", func(o *DNSOptions) {
					o.Addr = addr
				})
				return nil
			},
		},

		&cli.StringFlag{
			Name: "dns-mode",
			Usage: fmt.Sprintf(`%s
				Default resolution mode for domains that do not match any specific rule.
				(default: %q)`,
				enumUsage(availableDNSModeValues),
				defaultDNS.Mode.String(),
			),
			Value:     "udp",
			OnlyOnce:  true,
			Validator: checkDNSMode,
			Action: func(ctx context.Context, cmd *cli.Command, v string) error {
				mode := MustParseDNSModeType(v)
				override("mode", func(o *DNSOptions) {
					o.Mode = mode
				})
				return nil
			},
		},

		&cli.StringFlag{
			Name: "dns-https-url",
			Usage: fmt.Sprintf(`<https_url>
				Endpoint URL for DNS over HTTPS (DoH) queries. 
				(default: %q)`,
				defaultDNS.HTTPSURL,
			),
			Value:     "https://dns.google/dns-query",
			OnlyOnce:  true,
			Validator: checkHTTPSEndpoint,
			Action: func(ctx context.Context, cmd *cli.Command, v string) error {
				url := v
				override("https-url", func(o *DNSOptions) {
					o.HTTPSURL = url
				})
				return nil
			},
		},

		&cli.Int64Flag{
			Name: "dns-timeout",
			Usage: fmt.Sprintf(`
				Timeout for each DNS lookup in milliseconds.
				Must be at least 1 (default: %v, max: %v)`,
				defaultDNS.Timeout.Milliseconds(),
				math.MaxUint16,
			),
			Value:     0,
			OnlyOnce:  true,
			Validator: checkDNSTimeout,
			Action: func(ctx context.Context, cmd *cli.Command, v int64) error {
				dur := time.Duration(v * int64(time.Millisecond))
				override("timeout", func(o *DNSOptions) {
					o.Timeout = dur
				})
				return nil
			},
		},
	}
}

// Prefixes of the flags for the [desync.tls], [desync.udp] and
// [desync.quic] sections.
const (
	desyncTLSFlagPrefix  = "desync-tls-"
	desyncUDPFlagPrefix  = "desync-udp-"
	desyncQUICFlagPrefix = "desync-quic-"
)

// overrideAdder returns the function the flags of one section call from their
// Action to record the override fn of the flag name. For a deprecated flag it
// also warns, naming the flag with the same option under newPrefix; renamed
// maps the options whose name changed too (old option → new option). The
// overrides of deprecated flags go to a separate list that Load applies
// before the current ones, so the current name wins when both are given.
func overrideAdder(
	prefix string,
	newPrefix string,
	deprecated bool,
	renamed map[string]string,
	overrides *[]func(*Config),
) func(name string, fn func(*Config)) {
	return func(name string, fn func(*Config)) {
		if deprecated {
			opt := strings.TrimPrefix(name, prefix)
			if r, ok := renamed[opt]; ok {
				opt = r
			}
			AddWarnMsg(
				fmt.Sprintf("'--%s' is deprecated; use '--%s%s'", name, newPrefix, opt),
			)
		}
		*overrides = append(*overrides, fn)
	}
}

// udpFlags builds the flags for the [desync.udp] section, named prefix+<option>.
// The deprecated --udp-* names are built from the same definitions with
// deprecated set: they are hidden from the help and warn when used; see
// overrideAdder.
func udpFlags(
	prefix string,
	deprecated bool,
	defaultCfg *Config,
	overrides *[]func(*Config),
) []cli.Flag {
	// The deprecated --udp-* flags keep the option names they had, so
	// one of them points to a renamed --desync-udp-* flag.
	add := overrideAdder(prefix, desyncUDPFlagPrefix, deprecated,
		map[string]string{
			"fake-count":  "fake-preflight",
			"fake-packet": "fake-preflight-data",
		}, overrides)
	preflight, preflightData := "fake-preflight", "fake-preflight-data"
	if deprecated {
		preflight, preflightData = "fake-count", "fake-packet"
	}

	return []cli.Flag{
		&cli.Int64Flag{
			Name:   prefix + preflight,
			Hidden: deprecated,
			Usage: fmt.Sprintf(`
				Number of fake packets to be sent before the first datagram.
				(default: %v)`,
				defaultCfg.Desync.UDP.FakePreflight,
			),
			Value:     0,
			OnlyOnce:  true,
			Validator: int64Range(0, math.MaxUint8),
			Action: func(ctx context.Context, cmd *cli.Command, v int64) error {
				n := uint8(v)
				add(prefix+preflight, func(cfg *Config) {
					cfg.Desync.UDP.FakePreflight = n
					cfg.markSet("desync.udp.fake-preflight")
				})
				return nil
			},
		},

		&cli.StringFlag{
			Name:   prefix + preflightData,
			Hidden: deprecated,
			Usage: `<byte_array>
				Comma-separated hexadecimal byte array sent as the fake packets
				before the first datagram. (default: 64 zero bytes)`,
			Value:     MustParseHexCSV(defaultCfg.Desync.UDP.FakePreflightData),
			OnlyOnce:  true,
			Validator: checkHexBytesStr,
			Action: func(ctx context.Context, cmd *cli.Command, v string) error {
				pkt := MustParseBytes(v)
				add(prefix+preflightData, func(cfg *Config) {
					cfg.Desync.UDP.FakePreflightData = pkt
					cfg.markSet("desync.udp.fake-preflight-data")
				})
				return nil
			},
		},

		&cli.BoolFlag{
			Name:   prefix + "skip",
			Hidden: deprecated,
			Usage: fmt.Sprintf(`
				If set, UDP traffic will be processed without any DPI bypass techniques.
				(default: %v)`,
				defaultCfg.Desync.UDP.Skip,
			),
			OnlyOnce: true,
			Action: func(ctx context.Context, cmd *cli.Command, v bool) error {
				skip := v
				add(prefix+"skip", func(cfg *Config) {
					cfg.Desync.UDP.Skip = skip
					cfg.markSet("desync.udp.skip")
				})
				return nil
			},
		},
	}
}

// quicFlags builds the --desync-quic-* flags for the [desync.quic] section
// and --desync-safe-sni.
func quicFlags(defaultCfg *Config, overrides *[]func(*Config)) []cli.Flag {
	add := func(fn func(*Config)) { *overrides = append(*overrides, fn) }

	return []cli.Flag{
		&cli.BoolFlag{
			Name: desyncQUICFlagPrefix + "skip",
			Usage: fmt.Sprintf(`
				If set, QUIC traffic will be processed without any DPI bypass techniques.
				Takes precedence over '--desync-quic-mode'. (default: %v)`,
				defaultCfg.Desync.QUIC.Skip,
			),
			OnlyOnce: true,
			Action: func(ctx context.Context, cmd *cli.Command, v bool) error {
				skip := v
				add(func(cfg *Config) {
					cfg.Desync.QUIC.Skip = skip
					cfg.markSet("desync.quic.skip")
				})
				return nil
			},
		},

		&cli.StringFlag{
			Name: desyncQUICFlagPrefix + "mode",
			Usage: fmt.Sprintf(`%s
				Specifies how to handle QUIC traffic: 'fake' sends fake packets
				before the first datagram, 'drop' drops it so that browsers fall
				back to TCP. (default: %q)`,
				enumUsage(availableQUICModeValues),
				defaultCfg.Desync.QUIC.Mode.String(),
			),
			Value:     defaultCfg.Desync.QUIC.Mode.String(),
			OnlyOnce:  true,
			Validator: checkOneOf(availableQUICModeValues...),
			Action: func(ctx context.Context, cmd *cli.Command, v string) error {
				mode := mustParseQUICMode(v)
				add(func(cfg *Config) {
					cfg.Desync.QUIC.Mode = mode
					cfg.markSet("desync.quic.mode")
				})
				return nil
			},
		},

		&cli.Int64Flag{
			Name: desyncQUICFlagPrefix + "fake-preflight",
			Usage: fmt.Sprintf(`
				Number of fake QUIC packets to be sent before the first datagram;
				0 sends none. (default: %v)`,
				defaultCfg.Desync.QUIC.FakePreflight,
			),
			Value:     0,
			OnlyOnce:  true,
			Validator: int64Range(0, math.MaxUint8),
			Action: func(ctx context.Context, cmd *cli.Command, v int64) error {
				n := uint8(v)
				add(func(cfg *Config) {
					cfg.Desync.QUIC.FakePreflight = n
					cfg.markSet("desync.quic.fake-preflight")
				})
				return nil
			},
		},

		&cli.StringFlag{
			Name: "desync-safe-sni",
			Usage: fmt.Sprintf(`<host_name>
				Server name carried by fake packets that must not name the real
				destination, such as the fake QUIC packets. When not set, one is
				picked at startup. (default: %q)`,
				defaultCfg.Desync.SafeSNI,
			),
			Value:     defaultCfg.Desync.SafeSNI,
			OnlyOnce:  true,
			Validator: CheckHostname,
			Action: func(ctx context.Context, cmd *cli.Command, v string) error {
				name := v
				add(func(cfg *Config) {
					cfg.Desync.SafeSNI = name
					cfg.markSet("desync.safe-sni")
				})
				return nil
			},
		},
	}
}

// tlsFlags builds the flags for the [desync.tls] section, named prefix+<option>.
// The deprecated --https-* names are built from the same definitions with
// deprecated set: they are hidden from the help and warn when used; see
// overrideAdder.
func tlsFlags(
	prefix string,
	deprecated bool,
	defaultCfg *Config,
	overrides *[]func(*Config),
) []cli.Flag {
	// The deprecated --https-* flags keep the option names they had, so
	// some of them point to a renamed --desync-tls-* flag.
	add := overrideAdder(prefix, desyncTLSFlagPrefix, deprecated,
		map[string]string{
			"fake-count":  "fake-preflight",
			"fake-packet": "fake-preflight-data",
		}, overrides)
	preflight, preflightData := "fake-preflight", "fake-preflight-data"
	if deprecated {
		preflight, preflightData = "fake-count", "fake-packet"
	}

	flags := []cli.Flag{
		&cli.Int64Flag{
			Name:   prefix + preflight,
			Hidden: deprecated,
			Usage: fmt.Sprintf(`
				Number of fake packets to be sent before the Client Hello.
				(default: %v)`,
				defaultCfg.Desync.TLS.FakePreflight,
			),
			Value:     0,
			OnlyOnce:  true,
			Validator: checkUint8,
			Action: func(ctx context.Context, cmd *cli.Command, v int64) error {
				n := uint8(v)
				add(prefix+preflight, func(cfg *Config) {
					cfg.Desync.TLS.FakePreflight = n
					cfg.markSet("desync.tls.fake-preflight")
				})
				return nil
			},
		},

		&cli.StringFlag{
			Name:   prefix + preflightData,
			Hidden: deprecated,
			Usage: `<byte_array>
				Comma-separated hexadecimal byte array sent as the fake packets
				before the Client Hello. (default: a Client Hello for the safe-sni
				name, padded to the length of the real one)`,
			Value:     "",
			OnlyOnce:  true,
			Validator: checkHexBytesStr,
			Action: func(ctx context.Context, cmd *cli.Command, v string) error {
				pkt := MustParseBytes(v)
				add(prefix+preflightData, func(cfg *Config) {
					cfg.Desync.TLS.FakePreflightData = pkt
					cfg.markSet("desync.tls.fake-preflight-data")
				})
				return nil
			},
		},

		&cli.BoolFlag{
			Name:   prefix + "disorder",
			Hidden: deprecated,
			Usage: fmt.Sprintf(`
				If set, sends fragmented Client Hello packets out-of-order. (default: %v)`,
				defaultCfg.Desync.TLS.Disorder,
			),
			OnlyOnce: true,
			Action: func(ctx context.Context, cmd *cli.Command, v bool) error {
				disorder := v
				add(prefix+"disorder", func(cfg *Config) {
					cfg.Desync.TLS.Disorder = disorder
					cfg.markSet("desync.tls.disorder")
				})
				return nil
			},
		},

		&cli.StringFlag{
			Name:   prefix + "split-mode",
			Hidden: deprecated,
			Usage: fmt.Sprintf(`%s
				Specifies the default packet fragmentation strategy to use.
				'chunk:N' splits into chunks of N bytes; 'chunk' alone uses %v.
				(default: %q)`,
				enumUsage(availableHTTPSModeValues),
				defaultCfg.Desync.TLS.ChunkSize,
				defaultCfg.Desync.TLS.SplitMode.String(),
			),
			Value:     "chunk",
			OnlyOnce:  true,
			Validator: checkHTTPSSplitMode,
			Action: func(ctx context.Context, cmd *cli.Command, v string) error {
				mode, size := mustParseSplitMode(v)
				add(prefix+"split-mode", func(cfg *Config) {
					cfg.Desync.TLS.SplitMode = mode
					if size > 0 {
						cfg.Desync.TLS.ChunkSize = size
					}
					cfg.markSet("desync.tls.split-mode")
				})
				return nil
			},
		},

		&cli.BoolFlag{
			Name:   prefix + "skip",
			Hidden: deprecated,
			Usage: fmt.Sprintf(`
				If set, TLS traffic will be processed without any DPI bypass techniques. 
				(default: %v)`,
				defaultCfg.Desync.TLS.Skip,
			),
			OnlyOnce: true,
			Action: func(ctx context.Context, cmd *cli.Command, v bool) error {
				skip := v
				add(prefix+"skip", func(cfg *Config) {
					cfg.Desync.TLS.Skip = skip
					cfg.markSet("desync.tls.skip")
				})
				return nil
			},
		},
	}

	// Options added after the rename have no deprecated --https-* name.
	if deprecated {
		// --https-chunk-size is no longer supported: chunk sizes are part
		// of --desync-tls-split-mode now. The flag is kept only to warn.
		//
		// TODO(deprecated): remove with the chunk-size warning in types.go.
		return append(flags,
			&cli.Int64Flag{
				Name:     prefix + "chunk-size",
				Hidden:   true,
				OnlyOnce: true,
				Action: func(ctx context.Context, cmd *cli.Command, v int64) error {
					AddWarnMsg(
						"'--https-chunk-size' is no longer supported and is ignored; " +
							"use '--desync-tls-split-mode chunk:N'",
					)
					return nil
				},
			},
		)
	}

	return append(flags,
		&cli.Int64Flag{
			Name: prefix + "fake-stutter",
			Usage: fmt.Sprintf(`
				Number of fake copies of each segment of the Client Hello to
				send with it; the real segment goes at a random position among
				them. (default: %v)`,
				defaultCfg.Desync.TLS.FakeStutter,
			),
			OnlyOnce:  true,
			Validator: checkUint8,
			Action: func(ctx context.Context, cmd *cli.Command, v int64) error {
				n := uint8(v)
				add(prefix+"fake-stutter", func(cfg *Config) {
					cfg.Desync.TLS.FakeStutter = n
					cfg.markSet("desync.tls.fake-stutter")
				})
				return nil
			},
		},

		&cli.Int64Flag{
			Name: prefix + "fake-seq-offset",
			Usage: fmt.Sprintf(`
				Offset added (mod 2^32) to the connection's real sequence number
				in fake packets. (default: %v)`,
				defaultCfg.Desync.TLS.FakeSeqOffset,
			),
			OnlyOnce:  true,
			Validator: checkSeqOffset,
			Action: func(ctx context.Context, cmd *cli.Command, v int64) error {
				add(prefix+"fake-seq-offset", func(cfg *Config) {
					cfg.Desync.TLS.FakeSeqOffset = v
					cfg.markSet("desync.tls.fake-seq-offset")
				})
				return nil
			},
		},

		&cli.Int64Flag{
			Name: prefix + "fake-ack-offset",
			Usage: fmt.Sprintf(`
				Offset added (mod 2^32) to the connection's real acknowledgment
				number in fake packets. (default: %v)`,
				defaultCfg.Desync.TLS.FakeAckOffset,
			),
			OnlyOnce:  true,
			Validator: checkSeqOffset,
			Action: func(ctx context.Context, cmd *cli.Command, v int64) error {
				add(prefix+"fake-ack-offset", func(cfg *Config) {
					cfg.Desync.TLS.FakeAckOffset = v
					cfg.markSet("desync.tls.fake-ack-offset")
				})
				return nil
			},
		},

		&cli.BoolFlag{
			Name: prefix + "fake-bad-md5sig",
			Usage: fmt.Sprintf(`
				If set, fake packets carry a TCP MD5 signature option with a
				random digest, so that a server they reach may drop them.
				(default: %v)`,
				defaultCfg.Desync.TLS.FakeBadMD5Sig,
			),
			OnlyOnce: true,
			Action: func(ctx context.Context, cmd *cli.Command, v bool) error {
				add(prefix+"fake-bad-md5sig", func(cfg *Config) {
					cfg.Desync.TLS.FakeBadMD5Sig = v
					cfg.markSet("desync.tls.fake-bad-md5sig")
				})
				return nil
			},
		},

		&cli.Int64Flag{
			Name: prefix + "syn-ack-timeout",
			Usage: fmt.Sprintf(`
				Maximum time in milliseconds to wait for the server's SYN/ACK
				to learn sequence numbers and the hop count before sending
				fake packets. 0 disables waiting. (default: %v, max: %v)`,
				defaultCfg.Desync.TLS.SynAckTimeout.Milliseconds(),
				math.MaxUint16,
			),
			OnlyOnce:  true,
			Validator: checkUint16,
			Action: func(ctx context.Context, cmd *cli.Command, v int64) error {
				dur := time.Duration(v) * time.Millisecond
				add(prefix+"syn-ack-timeout", func(cfg *Config) {
					cfg.Desync.TLS.SynAckTimeout = dur
					cfg.markSet("desync.tls.syn-ack-timeout")
				})
				return nil
			},
		},
	)
}
