package main

import (
	"context"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/urfave/cli/v3"
	livetestcmd "github.com/xvzc/spoofdpi/internal/cmd/livetest"
	"github.com/xvzc/spoofdpi/internal/cmd/probe"
)

// subcommand is a command run as "spoofdpi <name> ...". Only the selected
// command is built, so that the server command's writes to cli's help
// globals do not happen for other commands. The livetest command builds a server
// command too, only to read its flags, and restores those globals.
type subcommand struct {
	name  string
	usage string
	build func() *cli.Command
	// runsServer is set for the server command, whose errors keep the
	// server's error output.
	runsServer bool
}

// commandRegistry holds the server command, run when no subcommand is
// given, and the subcommands in the order the help lists them.
type commandRegistry struct {
	newServer   func() *cli.Command
	subcommands []subcommand
}

// newCommandRegistry returns the registry whose server command newServer
// builds. serverFlags returns the server's flags, which the livetest command,
// and the probe command when it runs livetest, read.
func newCommandRegistry(
	newServer func() *cli.Command,
	serverFlags func() []cli.Flag,
	executable func() (string, error),
) commandRegistry {
	return commandRegistry{
		newServer: newServer,
		subcommands: []subcommand{
			{
				name:       "serve",
				usage:      "Run the server",
				build:      newServer,
				runsServer: true,
			},
			{
				name:  "livetest",
				usage: "Test DPI-bypass options against real sites",
				build: func() *cli.Command {
					return livetestcmd.NewCommand(executable, serverFlags())
				},
			},
			{
				name:  "probe",
				usage: "Measure hop counts and DPI behavior of sites",
				build: func() *cli.Command {
					return probe.NewCommand(livetestcmd.NewRunFunc(executable, serverFlags))
				},
			},
		},
	}
}

// selectedCommand is the command to run and the arguments to run it with.
type selectedCommand struct {
	cmd        *cli.Command
	args       []string
	runsServer bool
	// err is set when args name no command; cmd is nil then, and main
	// reports err like a server error.
	err error
}

// rootHelpArgs are the arguments that, given alone, show the root help.
var rootHelpArgs = []string{"-h", "--help"}

// selectCommand picks the command for the program arguments args. A
// subcommand is selected only when its name is exactly the first argument.
// The root help is selected only when a help option is the only argument. A
// first argument that is neither a subcommand nor an option is an unknown
// command. Everything else runs the server command with args unchanged.
func (r commandRegistry) selectCommand(args []string) selectedCommand {
	if len(args) == 2 && slices.Contains(rootHelpArgs, args[1]) {
		return selectedCommand{cmd: r.newRootHelp(), args: []string{args[0], "--help"}}
	}
	if len(args) > 1 {
		if sub, ok := r.subcommand(args[1]); ok {
			// The subcommand name takes the place of the program name,
			// which cli.Command.Run skips.
			return sub.selected(args[1:])
		}
		if !strings.HasPrefix(args[1], "-") {
			return selectedCommand{err: fmt.Errorf("unknown command %q", args[1])}
		}
	}
	return selectedCommand{cmd: r.newServer(), args: args, runsServer: true}
}

func (r commandRegistry) subcommand(name string) (subcommand, bool) {
	for _, sub := range r.subcommands {
		if sub.name == name {
			return sub, true
		}
	}
	return subcommand{}, false
}

// selected builds sub to run with args, which start with its name.
func (sub subcommand) selected(args []string) selectedCommand {
	cmd := sub.build()
	cmd.Name = "spoofdpi " + sub.name
	return selectedCommand{cmd: cmd, args: args, runsServer: sub.runsServer}
}

const rootHelpTemplate = `DESCRIPTION:
  {{.Name}} - Simple and fast anti-censorship tool to bypass DPI
COPYRIGHT:
  Apache License, Version 2.0, January 2004
USAGE:
  {{.Name}} [command] [options]
COMMANDS:
%s

Without a command, {{.Name}} runs 'serve'.
Run '{{.Name}} <command> --help' for the options of a command.
`

// newRootHelp returns a command that shows the subcommands. It does not
// list the server's flags; "spoofdpi serve --help" does.
func (r commandRegistry) newRootHelp() *cli.Command {
	return &cli.Command{
		Name:                          "spoofdpi",
		CustomRootCommandHelpTemplate: fmt.Sprintf(rootHelpTemplate, r.commandsHelp()),
		HideHelpCommand:               true,
		ErrWriter:                     io.Discard,
		Action:                        func(ctx context.Context, cmd *cli.Command) error { return nil },
	}
}

// commandsHelp lists the subcommands, one "  name  usage" line each.
func (r commandRegistry) commandsHelp() string {
	width := 0
	for _, sub := range r.subcommands {
		width = max(width, len(sub.name))
	}
	lines := make([]string, len(r.subcommands))
	for i, sub := range r.subcommands {
		lines[i] = fmt.Sprintf("  %-*s  %s", width, sub.name, sub.usage)
	}
	return strings.Join(lines, "\n")
}
