package probe

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"
	"time"
	"unicode"

	"github.com/urfave/cli/v3"
	"github.com/xvzc/spoofdpi/internal/cmd/livetest"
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

// NewCommand returns the probe command. runLivetest runs the recommended
// cases when --try-recommended is given.
func NewCommand(runLivetest livetest.RunFunc) *cli.Command {
	return newCommand(os.Stderr, runLivetest, Run)
}

// newCommand is NewCommand with the writer for the DNS line and
// warnings, and the function that runs the probe.
func newCommand(
	stderr io.Writer,
	runLivetest livetest.RunFunc,
	run func(ctx context.Context, opts Options, stdout, stderr io.Writer) error,
) *cli.Command {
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
		Description: `Measures, for each --host, the hop count over TCP and UDP, how a DPI
  blocks the site over TLS and QUIC and which desync methods get past it,
  and how the server handles fake packets, all on the host's port over TCP
  and UDP. Host names are resolved with the --dns-* options. Some checks
  need packet capture, usually root. A blocked site can take minutes.`,
		CustomRootCommandHelpTemplate: helpTemplate,
		HideHelpCommand:               true,
		ErrWriter:                     io.Discard,
		OnUsageError: func(ctx context.Context, cmd *cli.Command, err error, sub bool) error {
			return err
		},
		// A comma in a --host value reaches ParseTarget, which rejects it,
		// rather than splitting the value into two hosts.
		DisableSliceFlagSeparator: true,
		Flags: append([]cli.Flag{
			&cli.StringSliceFlag{
				Name: "host",
				Usage: "site to probe, as host[:port]: a host name or IPv4 address, " +
					"port 443 by default (repeatable, at least one)",
				Validator: checkTargets,
			},
			&cli.StringSliceFlag{
				Name: "quic-host",
				Usage: "--host whose QUIC checks run, as host[:port]; when given, " +
					"only these targets' QUIC is checked (repeatable)",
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
				Name: "safe-sni",
				Usage: "host name the fake packets carry as their server name; by " +
					"default, the first of some well-known names that verifies over TLS",
				OnlyOnce:  true,
				Validator: config.CheckHostname,
			},
			&cli.BoolFlag{
				Name: "try-recommended",
				Usage: "after the report, run livetest with the recommended cases " +
					"once residual blocks clear",
				OnlyOnce: true,
			},
		}, dnsFlags...),
		Action: func(ctx context.Context, cmd *cli.Command) error {
			if cmd.Args().Present() {
				return fmt.Errorf("unexpected arguments: %q", cmd.Args().Slice())
			}
			var quicHosts []string
			if cmd.IsSet("quic-host") {
				quicHosts = cmd.StringSlice("quic-host")
			}
			opts := Options{
				Hosts:     cmd.StringSlice("host"),
				QUICHosts: quicHosts,
				Config: Config{
					MaxTTL:  cmd.Int("max-ttl"),
					Timeout: cmd.Duration("timeout"),
				},
				DNS:            dnsOptions(dnsOverrides),
				DNSArgs:        dnsArgs(cmd, dnsFlags),
				SafeSNI:        cmd.String("safe-sni"),
				TryRecommended: cmd.Bool("try-recommended"),
				Livetest:       runLivetest,
			}
			return run(ctx, opts, cmd.Root().Writer, stderr)
		},
	}
}

// Target is a site to probe, parsed from a --host value.
type Target struct {
	// Input is the host of the --host value as given, without the port.
	Input string
	// Host is the host name, in lower case and with an internationalized
	// name in its ASCII (punycode) form, or the IPv4 literal.
	Host string
	// Port is the port every check of the target goes to, over TCP and
	// over UDP.
	Port int
}

// addrPort returns the address of t's server at addr, an address of
// t.Host.
func (t Target) addrPort(addr netip.Addr) netip.AddrPort {
	return netip.AddrPortFrom(addr, uint16(t.Port))
}

// String returns the target as the report shows it: its host as given,
// with the port when it is not 443.
func (t Target) String() string { return livetest.JoinHost(t.Input, t.Port) }

// ParseTarget parses a --host value, host[:port]: a host name or an IPv4
// literal, with port 443 when none is given. Every target measures TCP
// and UDP, the DPI checks of its https section and, unless --quic-host
// leaves it out, the QUIC check of its quic section, on its port. The
// host is lowercased, and an internationalized name converted to
// punycode, as a browser sends it in the SNI.
func ParseTarget(s string) (Target, error) {
	if isIPv6(s) {
		return Target{}, fmt.Errorf("%q: only host names and IPv4 addresses are probed", s)
	}
	input, port, err := livetest.SplitHost(s)
	if err != nil {
		return Target{}, err
	}
	switch {
	case strings.Contains(input, ":"):
		return Target{}, fmt.Errorf("%q: only host names and IPv4 addresses are probed", s)
	case isDottedNumbers(input):
		// A resolver would take such a name for an address too.
		if a, err := netip.ParseAddr(input); err != nil || !a.Is4() {
			return Target{}, fmt.Errorf("%q: not an IPv4 address", s)
		}
		return Target{Input: input, Host: input, Port: port}, nil
	}
	host := strings.ToLower(input)
	if !isASCII(host) {
		ascii, err := idna.Lookup.ToASCII(host)
		if err != nil {
			return Target{}, fmt.Errorf("%q: not a valid host name: %w", s, err)
		}
		host = ascii
	}
	return Target{Input: input, Host: host, Port: port}, nil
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

// checkTargets validates --host values. Its errors do not name the flag:
// the flag parser adds it.
func checkTargets(values []string) error {
	for _, v := range values {
		if _, err := ParseTarget(v); err != nil {
			return err
		}
	}
	return nil
}

// dnsOptions returns the DNS options probe resolves with: the defaults
// with the given flag overrides applied. Lookups are always IPv4, since
// only an IPv4 address is probed.
func dnsOptions(overrides []func(*config.DNSOptions)) config.DNSOptions {
	opts := config.DefaultConfig().DNS
	for _, apply := range overrides {
		apply(&opts)
	}
	opts.QType = config.DNSQueryIPv4
	return opts
}

// dnsArgs returns the flags of dnsFlags that cmd sets, in the form
// "--name=value".
func dnsArgs(cmd *cli.Command, dnsFlags []cli.Flag) []string {
	var args []string
	for _, f := range dnsFlags {
		name := f.Names()[0]
		if cmd.IsSet(name) {
			args = append(args, fmt.Sprintf("--%s=%v", name, cmd.Value(name)))
		}
	}
	return args
}

// describeDNS describes the DNS options opts for the line Run prints, such
// as "https (https://1.1.1.1/dns-query)".
func describeDNS(opts config.DNSOptions) string {
	s := opts.Mode.String()
	switch opts.Mode {
	case config.DNSModeHTTPS:
		s += " (" + opts.HTTPSURL + ")"
	case config.DNSModeUDP:
		s += " (" + opts.Addr.String() + ")"
	}
	return s
}
