package serve

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/urfave/cli/v3"
	"github.com/xvzc/spoofdpi/internal/config"
)

// loadConfig loads the config that the TOML toml and the flags args give,
// as the server command does. Like config.CreateCommand, it sets cli's help
// flag and template, so its tests do not run in parallel.
func loadConfig(t *testing.T, toml string, args ...string) *config.Config {
	t.Helper()
	helpFlag, helpTemplate := cli.HelpFlag, cli.RootCommandHelpTemplate
	t.Cleanup(
		func() { cli.HelpFlag, cli.RootCommandHelpTemplate = helpFlag, helpTemplate },
	)

	path := filepath.Join(t.TempDir(), "spoofdpi.toml")
	require.NoError(t, os.WriteFile(path, []byte(toml), 0o644))
	var cfg *config.Config
	cmd := config.CreateCommand(
		func(_ context.Context, _ string, c *config.Config) error {
			cfg = c
			return nil
		},
		"", "", "",
	)
	require.NoError(t,
		cmd.Run(t.Context(), append([]string{"spoofdpi", "--config", path}, args...)))
	return cfg
}
