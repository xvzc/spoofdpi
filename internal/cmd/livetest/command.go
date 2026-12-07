package livetest

import (
	"context"
	"crypto/x509"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/urfave/cli/v3"
)

// serverCategory is the help category of the server options that the
// livetest command takes as common options.
const serverCategory = "server"

// helpTemplate is the livetest command's help. It lists the livetest
// command's own options in full, then, under SERVER OPTIONS, the names of
// the server options it takes, given as its %s.
const helpTemplate = `NAME:
  {{.Name}} - {{.Usage}}
USAGE:
  {{.Name}} [options]
DESCRIPTION:
  {{.Description}}
OPTIONS:
  {{range .VisibleFlags}}{{if not .GetCategory}}{{.}}
  {{end}}{{end}}
SERVER OPTIONS:
  These options of 'spoofdpi serve' apply to every case, the baseline
  included; an option a case sets replaces the common one. See
  'spoofdpi serve --help'.
%s
`

// NewCommand returns the livetest command. executable returns the spoofdpi
// binary each case runs, normally the running binary itself. serverFlags
// are the server command's flags: the ones a case may set are read from
// them, so that new server flags are covered, and the command takes them
// as common options of every case.
func NewCommand(
	executable func() (string, error),
	serverFlags []cli.Flag,
) *cli.Command {
	return newCommand(executable, serverFlags, os.Stderr, "", nil)
}

// commonFlags returns the server flags that a case may set, which the
// livetest command takes as common options, in the help category
// serverCategory.
func commonFlags(serverFlags []cli.Flag) []cli.Flag {
	var flags []cli.Flag
	for _, f := range serverFlags {
		if controlReason(ServerFlag{Names: f.Names()}) != "" {
			continue
		}
		if c, ok := f.(cli.CategorizableFlag); ok {
			c.SetCategory(serverCategory)
		}
		flags = append(flags, f)
	}
	return flags
}

// commonArgs returns the flags of flags set on cmd as spoofdpi arguments,
// each as --NAME=VALUE, so that a negative value is not read as an option,
// and a slice flag once per value.
func commonArgs(cmd *cli.Command, flags []cli.Flag) []string {
	var args []string
	for _, f := range flags {
		name := f.Names()[0]
		if !cmd.IsSet(name) {
			continue
		}
		switch v := cmd.Value(name).(type) {
		case []string:
			for _, s := range v {
				args = append(args, "--"+name+"="+s)
			}
		default:
			args = append(args, fmt.Sprintf("--%s=%v", name, v))
		}
	}
	return args
}

// commonFlagsHelp lists the visible flags of flags for the help, as
// "--NAME" separated by commas, in lines of up to 78 columns.
func commonFlagsHelp(flags []cli.Flag) string {
	var lines []string
	line := " "
	for _, f := range flags {
		if v, ok := f.(cli.VisibleFlag); ok && !v.IsVisible() {
			continue
		}
		word := " --" + f.Names()[0] + ","
		if len(line)+len(word) > 78 {
			lines = append(lines, line)
			line = " "
		}
		line += word
	}
	lines = append(lines, strings.TrimSuffix(line, ","))
	return strings.Join(lines, "\n")
}

// caseFlagsFromServer returns the server flags a case may set and the ones
// the livetest command controls, read from the server command's flags.
func caseFlagsFromServer(flags []cli.Flag) CaseFlags {
	serverFlags := make([]ServerFlag, 0, len(flags))
	for _, f := range flags {
		doc, ok := f.(cli.DocGenerationFlag)
		serverFlags = append(serverFlags, ServerFlag{
			Names:      f.Names(),
			TakesValue: ok && doc.TakesValue(),
		})
	}
	return SplitServerFlags(serverFlags)
}

// newCommand is NewCommand with the writer for progress and warnings, the
// address spoofdpi listens on, where empty means a free port that Run
// picks, and the certificates the requests trust, where nil means the
// system's.
func newCommand(
	executable func() (string, error),
	serverFlags []cli.Flag,
	stderr io.Writer,
	listen string,
	rootCAs *x509.CertPool,
) *cli.Command {
	caseFlags := caseFlagsFromServer(serverFlags)
	common := commonFlags(serverFlags)
	return &cli.Command{
		Name:  "livetest",
		Usage: "Test DPI-bypass options against real sites",
		Description: `Runs spoofdpi once per case and reports the outcomes of HTTPS requests
  to each --host, and of QUIC checks for the hosts whose servers speak
  QUIC on their port, or for the --quic-host ones when given. Each --add
  adds a case with the spoofdpi options it gives; the cases are numbered
  from 1. The "default" case runs first with spoofdpi's defaults. Every
  case, with the server options given, runs against every --host. Options
  the command sets itself, unknown options and other arguments in an
  --add are ignored with a warning.`,
		CustomRootCommandHelpTemplate: fmt.Sprintf(helpTemplate, commonFlagsHelp(common)),
		HideHelpCommand:               true,
		ErrWriter:                     io.Discard,
		OnUsageError: func(ctx context.Context, cmd *cli.Command, err error, sub bool) error {
			return err
		},
		// Commas in an --add value belong to spoofdpi's arguments.
		DisableSliceFlagSeparator: true,
		Flags: append([]cli.Flag{
			&cli.StringSliceFlag{
				Name: "host",
				Usage: "site to test, as host[:port], port 443 by default; an IPv6 " +
					"address in brackets, as [::1]:8443 (repeatable, at least one)",
			},
			&cli.StringSliceFlag{
				Name: "quic-host",
				Usage: "--host to check over QUIC, as host[:port]; when given, only " +
					"these are, without checking which servers speak QUIC (repeatable)",
			},
			&cli.StringSliceFlag{
				Name: "add",
				Usage: `spoofdpi options of a case, such as "--desync-tls-split mode=chunk:size=8" ` +
					`(repeatable, at least one, run in order)`,
			},
			&cli.IntFlag{
				Name:     "repeat",
				Usage:    "requests, or QUIC checks, per host and case",
				Value:    defaultRepeat,
				OnlyOnce: true,
			},
			&cli.DurationFlag{
				Name:     "timeout",
				Usage:    "timeout of each request",
				Value:    defaultTimeout,
				OnlyOnce: true,
			},
			&cli.StringFlag{
				Name:     "user-agent",
				Usage:    "User-Agent header of each request (must not be empty)",
				Value:    DefaultUserAgent,
				OnlyOnce: true,
			},
			&cli.StringFlag{
				Name:     "out",
				Usage:    "directory to write each case's log to, as <case>.log (default: no logs)",
				OnlyOnce: true,
			},
		}, common...),
		Action: func(ctx context.Context, cmd *cli.Command) error {
			if cmd.Args().Present() {
				return fmt.Errorf("unexpected arguments: %q", cmd.Args().Slice())
			}
			bin, err := executable()
			if err != nil {
				return fmt.Errorf("find the spoofdpi executable: %w", err)
			}
			opts := Options{
				Bin:        bin,
				Hosts:      cmd.StringSlice("host"),
				Adds:       cmd.StringSlice("add"),
				CommonArgs: commonArgs(cmd, common),
				Repeat:     cmd.Int("repeat"),
				Timeout:    cmd.Duration("timeout"),
				CaseFlags:  caseFlags,
				UserAgent:  cmd.String("user-agent"),
				OutDir:     cmd.String("out"),
				listen:     listen,
				rootCAs:    rootCAs,
			}
			if cmd.IsSet("quic-host") {
				opts.QUICHosts = cmd.StringSlice("quic-host")
			}
			return Run(ctx, opts, cmd.Root().Writer, stderr)
		},
	}
}
