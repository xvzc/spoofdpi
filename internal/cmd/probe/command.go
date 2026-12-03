package probe

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"
	"time"
	"unicode"

	"github.com/urfave/cli/v3"
	"github.com/xvzc/spoofdpi/internal/config"
	"golang.org/x/net/idna"
)

const helpTemplate = `NAME:
  {{.Name}} - {{.Usage}}
USAGE:
  {{.Name}} [options]
DESCRIPTION:
  {{.Description}}
OPTIONS:
  {{range .VisibleFlags}}{{.}}
  {{end}}
`

// NewCommand returns the probe command.
func NewCommand() *cli.Command {
	return newCommand(os.Stderr)
}

// newCommand is NewCommand with the writer for the DNS line and
// warnings.
func newCommand(stderr io.Writer) *cli.Command {
	var dnsOverrides []func(*config.DNSOptions)
	var dnsFlags []cli.Flag
	for _, f := range config.DNSFlags(func(apply func(*config.DNSOptions)) {
		dnsOverrides = append(dnsOverrides, apply)
	}) {
		// Their usage already states the default, which is not the flag's
		// zero value: the server's help does not print the latter either.
		switch f := f.(type) {
		case *cli.StringFlag:
			f.HideDefault = true
		case *cli.Int64Flag:
			f.HideDefault = true
		}
		dnsFlags = append(dnsFlags, f)
	}

	return &cli.Command{
		Name:  "probe",
		Usage: "Measure hop counts and DPI behavior of sites",
		Description: `Measures the actual hop count to each --url, a host name or IPv4
  address, over TCP and over UDP, both on port 443, and the hop count
  spoofdpi learns from the server's SYN/ACK and UDP reply. UDP reaches the
  server when it answers a QUIC probe with a Version Negotiation packet or
  an ICMP port unreachable. Hop counts are numbers of routers, as spoofdpi
  learns them. It then checks whether the server answers a QUIC v1 Initial
  for the site, compared with one for example.com, for the quic section of
  the report. Then, for the https section, it checks how a DPI blocks the
  site's ClientHello: whether it resets the connection or drops it
  silently, whether the ClientHello gets through in small chunks, with
  disorder or after a fake ClientHello, and the hop the DPI is at, then how
  the server handles fake ClientHellos that reach it. A blocked site can
  take minutes. Host names are resolved to IPv4 with the [dns]
  settings of the config file and the --dns-* options; rules are not
  applied. The learned hop counts, the hop of a DPI that blocks silently,
  and the fake checks need packet capture, usually root.`,
		CustomRootCommandHelpTemplate: helpTemplate,
		ErrWriter:                     io.Discard,
		OnUsageError: func(ctx context.Context, cmd *cli.Command, err error, sub bool) error {
			return err
		},
		// Keep a comma in a URL.
		DisableSliceFlagSeparator: true,
		Flags: append([]cli.Flag{
			&cli.StringSliceFlag{
				Name: "url",
				Usage: "site to probe: a host name or IPv4 address, without scheme, " +
					"port or path (repeatable, at least one)",
				Validator: checkTargets,
			},
			&cli.IntFlag{
				Name:     "max-ttl",
				Usage:    "highest TTL to try, 1 to 255",
				Value:    32,
				OnlyOnce: true,
			},
			&cli.DurationFlag{
				Name: "timeout",
				Usage: "timeout of each connection attempt, each wait for a UDP reply, " +
					"and each wait for an answer in the DPI checks",
				Value:    2 * time.Second,
				OnlyOnce: true,
			},
			&cli.StringFlag{
				Name: "config",
				Usage: "spoofdpi config file to read the [dns] section from " +
					"(default: the default locations)",
				OnlyOnce: true,
				Sources:  cli.EnvVars("SPOOFDPI_CONFIG"),
			},
			&cli.BoolFlag{
				Name:     "clean",
				Usage:    "do not read a config file",
				OnlyOnce: true,
			},
		}, dnsFlags...),
		Action: func(ctx context.Context, cmd *cli.Command) error {
			if cmd.Args().Present() {
				return fmt.Errorf("unexpected arguments: %q", cmd.Args().Slice())
			}
			clean := cmd.Bool("clean")
			dnsOpts, configFile, err := dnsOptions(clean, cmd.String("config"), dnsOverrides)
			if err != nil {
				return err
			}
			opts := Options{
				URLs: cmd.StringSlice("url"),
				Config: Config{
					MaxTTL:  cmd.Int("max-ttl"),
					Timeout: cmd.Duration("timeout"),
				},
				DNS:       dnsOpts,
				DNSSource: describeDNS(dnsOpts, configFile, clean),
			}
			return Run(ctx, opts, cmd.Root().Writer, stderr)
		},
	}
}

// Target is a site to probe, parsed from a --url value.
type Target struct {
	// Input is the --url value as given.
	Input string
	// Host is the host name, in lower case and with an internationalized
	// name in its ASCII (punycode) form, or the IPv4 literal.
	Host string
}

// The ports every target is measured on: TCP and the DPI checks on
// httpsPort, UDP and the QUIC check on quicPort.
const (
	httpsPort = 443
	quicPort  = 443
)

// ParseTarget parses a --url value: a host name or an IPv4 literal,
// without scheme, port or path. Every target measures TCP and UDP, the
// DPI checks of its https section and the QUIC check of its quic section.
// The host is lowercased, and an internationalized name converted to
// punycode, as a browser sends it in the SNI.
func ParseTarget(s string) (Target, error) {
	switch {
	case s == "":
		return Target{}, errors.New("host is missing")
	case strings.Contains(s, "://"):
		return Target{}, fmt.Errorf("%q: give the host only, without a scheme", s)
	case strings.ContainsAny(s, "/?#"):
		return Target{}, fmt.Errorf("%q: give the host only, without a path", s)
	case strings.Contains(s, "@"):
		return Target{}, fmt.Errorf("%q: give the host only, without user info", s)
	case strings.ContainsAny(s, "[]") || isIPv6(s):
		return Target{}, fmt.Errorf("%q: only host names and IPv4 addresses are probed", s)
	case strings.Contains(s, ":"):
		return Target{}, fmt.Errorf(
			"%q: give the host only, without a port (443 is used)",
			s,
		)
	case strings.ContainsFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}):
		return Target{}, fmt.Errorf("%q: not a host name", s)
	case isDottedNumbers(s):
		// A resolver would take such a name for an address too.
		if a, err := netip.ParseAddr(s); err != nil || !a.Is4() {
			return Target{}, fmt.Errorf("%q: not an IPv4 address", s)
		}
		return Target{Input: s, Host: s}, nil
	}
	host := strings.ToLower(s)
	if !isASCII(host) {
		ascii, err := idna.Lookup.ToASCII(host)
		if err != nil {
			return Target{}, fmt.Errorf("%q: not a valid host name: %w", s, err)
		}
		host = ascii
	}
	return Target{Input: s, Host: host}, nil
}

// isDottedNumbers reports whether s is made of digits and dots only.
func isDottedNumbers(s string) bool {
	return strings.Trim(s, "0123456789.") == ""
}

// isASCII reports whether s has only ASCII characters.
func isASCII(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return r > unicode.MaxASCII })
}

// isIPv6 reports whether s is an IPv6 literal, an IPv4-mapped one
// included.
func isIPv6(s string) bool {
	a, err := netip.ParseAddr(s)
	return err == nil && !a.Is4()
}

// checkTargets validates --url values. Its errors do not name the flag:
// the flag parser adds it.
func checkTargets(values []string) error {
	for _, v := range values {
		if _, err := ParseTarget(v); err != nil {
			return err
		}
	}
	return nil
}

// dnsOptions returns the DNS options probe resolves with, and the config
// file they were read from ("" if none): the defaults overlaid with the
// [dns] section of the config file that spoofdpi serve would load, unless
// clean is set, then with the given flag overrides. Lookups are always
// IPv4, since only an IPv4 address is probed.
func dnsOptions(
	clean bool,
	configFile string,
	overrides []func(*config.DNSOptions),
) (config.DNSOptions, string, error) {
	opts := config.DefaultConfig().DNS
	path := ""
	if !clean {
		var err error
		opts, path, err = config.LoadDNS(configFile)
		if err != nil {
			return config.DNSOptions{}, "", err
		}
	}
	for _, apply := range overrides {
		apply(&opts)
	}
	opts.QType = config.DNSQueryIPv4
	return opts, path, nil
}

// describeDNS describes the DNS options opts, read from configFile, for
// the line Run prints, such as "https (https://1.1.1.1/dns-query), config
// /etc/spoofdpi.toml".
func describeDNS(opts config.DNSOptions, configFile string, clean bool) string {
	s := opts.Mode.String()
	switch opts.Mode {
	case config.DNSModeHTTPS:
		s += " (" + opts.HTTPSURL + ")"
	case config.DNSModeUDP:
		s += " (" + opts.Addr.String() + ")"
	}
	switch {
	case clean:
		return s + ", no config file (--clean)"
	case configFile != "":
		return s + ", config " + configFile
	default:
		return s + ", no config file"
	}
}
