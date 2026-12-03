package serve

import (
	"context"
	"slices"

	"github.com/urfave/cli/v3"
	"github.com/xvzc/spoofdpi/internal/config"
)

// BuildInfo is what --version prints and the startup log shows; main fills
// it from its ldflags vars.
type BuildInfo struct{ Version, Commit, Build string }

// NewCommand returns the server command, which runs the server with info.
// Like config.CreateCommand, it sets cli.HelpFlag and
// cli.RootCommandHelpTemplate for the server.
func NewCommand(info BuildInfo) *cli.Command {
	return config.CreateCommand(
		func(ctx context.Context, configDir string, cfg *config.Config) error {
			return runApp(ctx, info, configDir, cfg)
		},
		info.Version,
		info.Commit,
		info.Build,
	)
}

// Flags returns the server command's flags plus the help flag it runs with,
// leaving cli.HelpFlag and cli.RootCommandHelpTemplate as they were.
func Flags() []cli.Flag {
	helpFlag, helpTemplate := cli.HelpFlag, cli.RootCommandHelpTemplate
	defer func() { cli.HelpFlag, cli.RootCommandHelpTemplate = helpFlag, helpTemplate }()

	// The command is never run, so it needs no run function.
	server := config.CreateCommand(nil, "", "", "")
	// The help flag is added to the server's flags only when it runs.
	return append(slices.Clone(server.Flags), cli.HelpFlag)
}
