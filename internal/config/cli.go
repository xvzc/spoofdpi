package config

import (
	"context"
	"errors"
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
		},
		Rules: RuleSets{DNS: nil, Conn: nil, TLS: nil, QUIC: nil, UDP: nil},
		RuntimeConfig: RuntimeConfig{ //exhaustruct:enforce
			Conn: ConnOptions{ //exhaustruct:enforce
				TCPTimeout:     10000 * time.Millisecond,
				UDPIdleTimeout: 120000 * time.Millisecond,
				IPFamilies:     IPFamilyIPv4 | IPFamilyIPv6,
			},
			DNS: DNSOptions{ //exhaustruct:enforce
				Mode:     DNSModeUDP,
				Addr:     net.TCPAddr{IP: net.ParseIP("8.8.8.8"), Port: 53, Zone: ""},
				HTTPSURL: "https://dns.google/dns-query",
				Timeout:  5000 * time.Millisecond,
			},
			Desync: DesyncOptions{ //exhaustruct:enforce
				SafeSNI: "www.google.com",

				FakeTTLDefault: 8,
				FakeTTLOffset:  0,
				FakeTTLMin:     1,
				FakeTTLMax:     255,

				TLSSkip: false,
				TLSSplit: TLSSplit{
					Mode:       TLSSplitSNI,
					ChunkSizes: nil,
					Positions:  nil,
				},
				TLSSplitDisorder:     false,
				TLSFakePreflight:     0,
				TLSFakePreflightData: nil,
				TLSFakeStutter:       0,
				TLSFakeSeqOffset:     0,
				TLSFakeAckOffset:     0,
				TLSFakeBadMD5Sig:     false,
				TLSSynAckTimeout:     100 * time.Millisecond,

				QUICSkip:          false,
				QUICMode:          QUICModeFake,
				QUICFakePreflight: 0,

				UDPSkip:              false,
				UDPFakePreflight:     0,
				UDPFakePreflightData: make([]byte, 64),
			},
		},
		safeSNISet: false,
	}
}

func CreateCommand(
	runFunc func(ctx context.Context, configDir string, cfg *Config) error,
	version string,
	commit string,
	build string,
) *cli.Command {
	return createCommand(runFunc, version, commit, build, &RuntimePatch{})
}

// LoadArgs loads the Config that the server command would run with for args,
// the server's arguments without the program name, without running it. It
// leaves cli.HelpFlag and cli.RootCommandHelpTemplate as they were. Callers
// must not pass --version, which prints the version and calls os.Exit, or
// --help, which prints the help instead of loading. Like serve, it appends
// warnings to WarnMsgs, and callers pass --clean unless the config file
// should be read.
func LoadArgs(ctx context.Context, args []string) (*Config, error) {
	helpFlag, helpTemplate := cli.HelpFlag, cli.RootCommandHelpTemplate
	defer func() { cli.HelpFlag, cli.RootCommandHelpTemplate = helpFlag, helpTemplate }()

	var cfg *Config
	cmd := CreateCommand(
		func(_ context.Context, _ string, c *Config) error {
			cfg = c
			return nil
		},
		"", "", "")
	if err := cmd.Run(ctx, append([]string{"spoofdpi"}, args...)); err != nil {
		return nil, err
	}
	if cfg == nil {
		return nil, errors.New("the server command did not run")
	}
	return cfg, nil
}

// createCommand is CreateCommand whose flags of the runtime sections write
// the options they set to flagPatch.
func createCommand(
	runFunc func(ctx context.Context, configDir string, cfg *Config) error,
	version string,
	commit string,
	build string,
	flagPatch *RuntimePatch,
) *cli.Command {
	cli.RootCommandHelpTemplate = createHelpTemplate()

	// The Action of each flag that the user sets writes its option to
	// flagPatch or, for an app option, appends a closure to appOverrides.
	// Load applies them after the config file, so the flags win.
	var appOverrides []func(*AppOptions)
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
					appOverrides = append(appOverrides, func(o *AppOptions) {
						o.Mode = mode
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
					defaultCfg.Desync.FakeTTLDefault,
				),
				OnlyOnce:  true,
				Validator: checkUint8NonZero,
				Action: func(ctx context.Context, cmd *cli.Command, v int64) error {
					n := uint8(v)
					flagPatch.Desync.FakeTTLDefault = &n
					return nil
				},
			},

			&cli.Int64Flag{
				Name: "desync-fake-ttl-min",
				Usage: fmt.Sprintf(`
				Lower bound of the TTL of fake packets. (default: %v)`,
					defaultCfg.Desync.FakeTTLMin,
				),
				OnlyOnce:  true,
				Validator: checkUint8NonZero,
				Action: func(ctx context.Context, cmd *cli.Command, v int64) error {
					n := uint8(v)
					flagPatch.Desync.FakeTTLMin = &n
					return nil
				},
			},

			&cli.Int64Flag{
				Name: "desync-fake-ttl-max",
				Usage: fmt.Sprintf(`
				Upper bound of the TTL of fake packets. (default: %v)`,
					defaultCfg.Desync.FakeTTLMax,
				),
				OnlyOnce:  true,
				Validator: checkUint8NonZero,
				Action: func(ctx context.Context, cmd *cli.Command, v int64) error {
					n := uint8(v)
					flagPatch.Desync.FakeTTLMax = &n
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
					defaultCfg.Desync.FakeTTLOffset,
				),
				OnlyOnce:  true,
				Validator: checkInt8,
				Action: func(ctx context.Context, cmd *cli.Command, v int64) error {
					n := int8(v)
					flagPatch.Desync.FakeTTLOffset = &n
					return nil
				},
			},

			ruleFlag(desyncRulesPath),
		},
			DNSFlags(&flagPatch.DNS),
			[]cli.Flag{ruleFlag(dnsRulesPath)},
			tlsFlags(defaultCfg, &flagPatch.Desync),
			udpFlags(defaultCfg, &flagPatch.Desync),
			quicFlags(defaultCfg, &flagPatch.Desync),
			[]cli.Flag{
				&cli.Int64Flag{
					Name: "conn-udp-idle-timeout",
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
						flagPatch.Conn.UDPIdleTimeout = &dur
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
						appOverrides = append(appOverrides, func(o *AppOptions) {
							o.ListenAddr = addr
						})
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
						appOverrides = append(appOverrides, func(o *AppOptions) {
							o.LogLevel = level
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
						appOverrides = append(appOverrides, func(o *AppOptions) {
							o.NoTUI = noTUI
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
						appOverrides = append(appOverrides, func(o *AppOptions) {
							o.AutoConfigureNetwork = auto
						})
						return nil
					},
				},

				&cli.StringSliceFlag{
					Name: "conn-ip-families",
					Usage: fmt.Sprintf(`<"ipv4"|"ipv6">,...
				IP address families that connections use, such as 'ipv4' or
				'ipv4,ipv6'. A family the system cannot reach fails when
				dialed. On an IPv6-only network with NAT64, a set with
				'ipv6' reaches IPv4 destinations through NAT64.
				(default: %q)`,
						strings.Join(defaultCfg.Conn.IPFamilies.Strings(), ","),
					),
					OnlyOnce:  true,
					Validator: func(v []string) error { _, err := ParseIPFamily(v); return err },
					Action: func(ctx context.Context, cmd *cli.Command, v []string) error {
						families, err := ParseIPFamily(v)
						if err != nil {
							return err
						}
						flagPatch.Conn.IPFamilies = &families
						return nil
					},
				},

				ruleFlag(connRulesPath),

				&cli.Int64Flag{
					Name: "conn-tcp-timeout",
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
						flagPatch.Conn.TCPTimeout = &dur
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
						appOverrides = append(appOverrides, func(o *AppOptions) {
							o.FreebsdFIB = fib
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

			cfg, configDir, err := Load(cmd, flagPatch, appOverrides)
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

// ruleFlagNames maps the TOML path of each rule array to the flag that adds
// a rule to it.
var ruleFlagNames = map[string]string{
	dnsRulesPath:    "dns-rule",
	connRulesPath:   "conn-rule",
	desyncRulesPath: "desync-rule",
}

// ruleFlag builds the flag that adds a rule to the rule array at path, such
// as --desync-rule for [[desync.rules]]. Load reads its values.
func ruleFlag(path string) cli.Flag {
	return &cli.GenericFlag{
		Name: ruleFlagNames[path],
		Usage: fmt.Sprintf(`<toml_inline_table_body>
				Rule for [[%s]], as the inside of a TOML inline table (repeatable)`,
			path,
		),
		Value: &ruleFlagValues{},
	}
}

// ruleFlagValues holds the values of a rule flag, one per use of the flag.
// Unlike a cli.StringSliceFlag, it does not split a value at its commas,
// which separate the keys of the rule.
type ruleFlagValues []string

func (v *ruleFlagValues) Set(s string) error {
	*v = append(*v, s)
	return nil
}

func (v *ruleFlagValues) String() string {
	return strings.Join(*v, " ")
}

func (v *ruleFlagValues) Get() any {
	return []string(*v)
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
// writes the parsed value to patch; the caller decides when to apply it,
// e.g. after the TOML is loaded so the flags win.
func DNSFlags(patch *DNSPatch) []cli.Flag {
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
				patch.Addr = &addr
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
				patch.Mode = &mode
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
				patch.HTTPSURL = &url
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
				patch.Timeout = &dur
				return nil
			},
		},
	}
}

// Prefixes of the flags for the tls-*, udp-* and quic-* keys of the
// [desync] table.
const (
	desyncTLSFlagPrefix  = "desync-tls-"
	desyncUDPFlagPrefix  = "desync-udp-"
	desyncQUICFlagPrefix = "desync-quic-"
)

// udpFlags builds the --desync-udp-* flags for the udp-* keys of [desync].
func udpFlags(defaultCfg *Config, patch *DesyncPatch) []cli.Flag {
	const prefix = desyncUDPFlagPrefix

	return []cli.Flag{
		&cli.Int64Flag{
			Name: prefix + "fake-preflight",
			Usage: fmt.Sprintf(`
				Number of fake packets to be sent before the first datagram.
				(default: %v)`,
				defaultCfg.Desync.UDPFakePreflight,
			),
			Value:     0,
			OnlyOnce:  true,
			Validator: int64Range(0, math.MaxUint8),
			Action: func(ctx context.Context, cmd *cli.Command, v int64) error {
				n := uint8(v)
				patch.UDPFakePreflight = &n
				return nil
			},
		},

		&cli.StringFlag{
			Name: prefix + "fake-preflight-data",
			Usage: `<byte_array>
				Comma-separated hexadecimal byte array sent as the fake packets
				before the first datagram. (default: 64 zero bytes)`,
			Value:     MustParseHexCSV(defaultCfg.Desync.UDPFakePreflightData),
			OnlyOnce:  true,
			Validator: checkHexBytesStr,
			Action: func(ctx context.Context, cmd *cli.Command, v string) error {
				pkt := MustParseBytes(v)
				patch.UDPFakePreflightData = &pkt
				return nil
			},
		},

		&cli.BoolFlag{
			Name: prefix + "skip",
			Usage: fmt.Sprintf(`
				If set, UDP traffic will be processed without any DPI bypass techniques.
				(default: %v)`,
				defaultCfg.Desync.UDPSkip,
			),
			OnlyOnce: true,
			Action: func(ctx context.Context, cmd *cli.Command, v bool) error {
				skip := v
				patch.UDPSkip = &skip
				return nil
			},
		},
	}
}

// quicFlags builds the --desync-quic-* flags for the quic-* keys of [desync]
// and --desync-safe-sni.
func quicFlags(defaultCfg *Config, patch *DesyncPatch) []cli.Flag {
	return []cli.Flag{
		&cli.BoolFlag{
			Name: desyncQUICFlagPrefix + "skip",
			Usage: fmt.Sprintf(`
				If set, QUIC traffic will be processed without any DPI bypass techniques.
				Takes precedence over '--desync-quic-mode'. (default: %v)`,
				defaultCfg.Desync.QUICSkip,
			),
			OnlyOnce: true,
			Action: func(ctx context.Context, cmd *cli.Command, v bool) error {
				skip := v
				patch.QUICSkip = &skip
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
				defaultCfg.Desync.QUICMode.String(),
			),
			Value:     defaultCfg.Desync.QUICMode.String(),
			OnlyOnce:  true,
			Validator: checkOneOf(availableQUICModeValues...),
			Action: func(ctx context.Context, cmd *cli.Command, v string) error {
				mode := mustParseQUICMode(v)
				patch.QUICMode = &mode
				return nil
			},
		},

		&cli.Int64Flag{
			Name: desyncQUICFlagPrefix + "fake-preflight",
			Usage: fmt.Sprintf(`
				Number of fake QUIC packets to be sent before the first datagram;
				0 sends none. (default: %v)`,
				defaultCfg.Desync.QUICFakePreflight,
			),
			Value:     0,
			OnlyOnce:  true,
			Validator: int64Range(0, math.MaxUint8),
			Action: func(ctx context.Context, cmd *cli.Command, v int64) error {
				n := uint8(v)
				patch.QUICFakePreflight = &n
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
				patch.SafeSNI = &name
				return nil
			},
		},
	}
}

// tlsFlags builds the --desync-tls-* flags for the tls-* keys of [desync].
func tlsFlags(defaultCfg *Config, patch *DesyncPatch) []cli.Flag {
	const prefix = desyncTLSFlagPrefix

	flags := []cli.Flag{
		&cli.Int64Flag{
			Name: prefix + "fake-preflight",
			Usage: fmt.Sprintf(`
				Number of fake packets to be sent before the Client Hello.
				(default: %v)`,
				defaultCfg.Desync.TLSFakePreflight,
			),
			Value:     0,
			OnlyOnce:  true,
			Validator: checkUint8,
			Action: func(ctx context.Context, cmd *cli.Command, v int64) error {
				n := uint8(v)
				patch.TLSFakePreflight = &n
				return nil
			},
		},

		&cli.StringFlag{
			Name: prefix + "fake-preflight-data",
			Usage: `<byte_array>
				Comma-separated hexadecimal byte array sent as the fake packets
				before the Client Hello. (default: a Client Hello for the safe-sni
				name, padded to the length of the real one)`,
			Value:     "",
			OnlyOnce:  true,
			Validator: checkHexBytesStr,
			Action: func(ctx context.Context, cmd *cli.Command, v string) error {
				pkt := MustParseBytes(v)
				patch.TLSFakePreflightData = &pkt
				return nil
			},
		},

		&cli.BoolFlag{
			Name: prefix + "split-disorder",
			Usage: fmt.Sprintf(`
				If set, sends some pieces of the split Client Hello with TTL 1, so
				that they reach the server only when retransmitted: every other
				piece of the first 10, from the first, and about 1 in 10 after them.
				(default: %v)`,
				defaultCfg.Desync.TLSSplitDisorder,
			),
			OnlyOnce: true,
			Action: func(ctx context.Context, cmd *cli.Command, v bool) error {
				disorder := v
				patch.TLSSplitDisorder = &disorder
				return nil
			},
		},

		&cli.StringFlag{
			Name: prefix + "split",
			Usage: fmt.Sprintf(`<mode=MODE[:KEY=VALUE]...>
				Specifies how the Client Hello is split. MODE is one of %s.
				'chunk' takes size=N or size=N..M (1-255, default %d); 'custom'
				takes pos=ITEM,..., where ITEM is N, N..M, or an anchor (sni,
				midsni, endsni, end) optionally followed by +N, -N, +N..M or -N..M.
				(default: %q)`,
				enumUsage(availableTLSSplitModeValues),
				DefaultChunkSize,
				defaultCfg.Desync.TLSSplit.String(),
			),
			Value:    defaultCfg.Desync.TLSSplit.String(),
			OnlyOnce: true,
			Validator: func(v string) error {
				_, err := ParseTLSSplit(v)
				return err
			},
			Action: func(ctx context.Context, cmd *cli.Command, v string) error {
				split, err := ParseTLSSplit(v)
				if err != nil {
					return err
				}
				patch.TLSSplit = &split
				return nil
			},
		},

		&cli.BoolFlag{
			Name: prefix + "skip",
			Usage: fmt.Sprintf(`
				If set, TLS traffic will be processed without any DPI bypass techniques. 
				(default: %v)`,
				defaultCfg.Desync.TLSSkip,
			),
			OnlyOnce: true,
			Action: func(ctx context.Context, cmd *cli.Command, v bool) error {
				skip := v
				patch.TLSSkip = &skip
				return nil
			},
		},
	}

	return append(flags,
		&cli.Int64Flag{
			Name: prefix + "fake-stutter",
			Usage: fmt.Sprintf(`
				Number of fake copies of each segment of the Client Hello to
				send with it; the real segment goes at a random position among
				them. (default: %v)`,
				defaultCfg.Desync.TLSFakeStutter,
			),
			OnlyOnce:  true,
			Validator: checkUint8,
			Action: func(ctx context.Context, cmd *cli.Command, v int64) error {
				n := uint8(v)
				patch.TLSFakeStutter = &n
				return nil
			},
		},

		&cli.Int64Flag{
			Name: prefix + "fake-seq-offset",
			Usage: fmt.Sprintf(`
				Offset added (mod 2^32) to the connection's real sequence number
				in fake packets. (default: %v)`,
				defaultCfg.Desync.TLSFakeSeqOffset,
			),
			OnlyOnce:  true,
			Validator: checkSeqOffset,
			Action: func(ctx context.Context, cmd *cli.Command, v int64) error {
				patch.TLSFakeSeqOffset = &v
				return nil
			},
		},

		&cli.Int64Flag{
			Name: prefix + "fake-ack-offset",
			Usage: fmt.Sprintf(`
				Offset added (mod 2^32) to the connection's real acknowledgment
				number in fake packets. (default: %v)`,
				defaultCfg.Desync.TLSFakeAckOffset,
			),
			OnlyOnce:  true,
			Validator: checkSeqOffset,
			Action: func(ctx context.Context, cmd *cli.Command, v int64) error {
				patch.TLSFakeAckOffset = &v
				return nil
			},
		},

		&cli.BoolFlag{
			Name: prefix + "fake-bad-md5sig",
			Usage: fmt.Sprintf(`
				If set, fake packets carry a TCP MD5 signature option with a
				random digest, so that a server they reach may drop them.
				(default: %v)`,
				defaultCfg.Desync.TLSFakeBadMD5Sig,
			),
			OnlyOnce: true,
			Action: func(ctx context.Context, cmd *cli.Command, v bool) error {
				patch.TLSFakeBadMD5Sig = &v
				return nil
			},
		},

		&cli.Int64Flag{
			Name: prefix + "syn-ack-timeout",
			Usage: fmt.Sprintf(`
				Maximum time in milliseconds to wait for the server's SYN/ACK
				to learn sequence numbers and the hop count before sending
				fake packets. 0 disables waiting. (default: %v, max: %v)`,
				defaultCfg.Desync.TLSSynAckTimeout.Milliseconds(),
				math.MaxUint16,
			),
			OnlyOnce:  true,
			Validator: checkUint16,
			Action: func(ctx context.Context, cmd *cli.Command, v int64) error {
				dur := time.Duration(v) * time.Millisecond
				patch.TLSSynAckTimeout = &dur
				return nil
			},
		},
	)
}
