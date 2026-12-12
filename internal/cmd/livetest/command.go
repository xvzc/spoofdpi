package livetest

import (
	"context"
	"crypto/x509"
	"fmt"
	"io"
	"os"
	"slices"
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
  included. See 'spoofdpi serve --help'.
%s
`

// NewCommand returns the livetest command. executable returns the spoofdpi
// binary each case runs, normally the running binary itself. serverFlags
// are the server command's flags: the command takes its --desync-rule as
// the cases, and the ones it does not set itself as common options of
// every case, so that new server flags are covered.
func NewCommand(
	executable func() (string, error),
	serverFlags []cli.Flag,
) *cli.Command {
	return newCommand(executable, serverFlags, os.Stderr, "", nil)
}

// caseRuleFlag is the name of the server flag that gives the cases.
const caseRuleFlag = "desync-rule"

// reservedFlags are the server flags the livetest command does not take:
// those it sets itself, and those that do not run the server.
var reservedFlags = []string{
	"no-tui", "app-mode", "listen-addr", "log-level", "clean", "config",
	"auto-configure-network", "freebsd-fib", "help", "version",
}

// serverOptions sorts the server flags that the livetest command takes,
// all but those with a name or alias in reservedFlags: caseRule is
// --desync-rule, given the livetest command's usage, and common are the
// others, put in the help category serverCategory.
func serverOptions(serverFlags []cli.Flag) (caseRule cli.Flag, common []cli.Flag) {
	for _, f := range serverFlags {
		names := f.Names()
		switch {
		case slices.ContainsFunc(names, func(name string) bool {
			return slices.Contains(reservedFlags, name)
		}):
			continue
		case names[0] == caseRuleFlag:
			if g, ok := f.(*cli.GenericFlag); ok {
				g.Usage = "desync rule of a case, as the inside of a TOML inline " +
					"table, with match (repeatable; one case each, run in order)"
			}
			caseRule = f
			continue
		}
		if c, ok := f.(cli.CategorizableFlag); ok {
			c.SetCategory(serverCategory)
		}
		common = append(common, f)
	}
	return caseRule, common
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
	caseRule, common := serverOptions(serverFlags)
	return &cli.Command{
		Name:  "livetest",
		Usage: "Test DPI-bypass options against real sites",
		Description: `Runs spoofdpi once per case and reports the outcomes of HTTPS requests
  to each --host and of QUIC checks. Each --desync-rule adds a case that
  runs spoofdpi with that rule; the cases are numbered from 1. The
  "default" case runs first with spoofdpi's defaults; without
  --desync-rule, it is the only one. Every case, with the server options
  given, tries every --host: an https:// one over HTTPS, a quic:// one
  over QUIC, and one without a scheme over HTTPS, and over QUIC when its
  server speaks QUIC on its port.`,
		CustomRootCommandHelpTemplate: fmt.Sprintf(helpTemplate, commonFlagsHelp(common)),
		HideHelpCommand:               true,
		ErrWriter:                     io.Discard,
		OnUsageError: func(ctx context.Context, cmd *cli.Command, err error, sub bool) error {
			return err
		},
		// Commas in a value of a server option belong to the value.
		DisableSliceFlagSeparator: true,
		Flags: append([]cli.Flag{
			&cli.StringSliceFlag{
				Name: "host",
				Usage: "site to test, as [https://|quic://]host[:port], port 443 by " +
					"default; an IPv6 address in brackets, as [::1]:8443 (repeatable, " +
					"at least one)",
			},
			caseRule,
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
			rules, _ := cmd.Value(caseRuleFlag).([]string)
			opts := Options{
				Bin:        bin,
				Hosts:      cmd.StringSlice("host"),
				Rules:      rules,
				CommonArgs: commonArgs(cmd, common),
				Repeat:     cmd.Int("repeat"),
				Timeout:    cmd.Duration("timeout"),
				UserAgent:  cmd.String("user-agent"),
				OutDir:     cmd.String("out"),
				listen:     listen,
				rootCAs:    rootCAs,
			}
			return Run(ctx, opts, cmd.Root().Writer, stderr)
		},
	}
}
