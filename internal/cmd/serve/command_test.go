package serve

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/urfave/cli/v3"
)

func flagNames(flags []cli.Flag) []string {
	var names []string
	for _, f := range flags {
		names = append(names, f.Names()...)
	}
	return names
}

func TestFlags(t *testing.T) {
	helpFlag, helpTemplate := cli.HelpFlag, cli.RootCommandHelpTemplate
	flags := Flags()
	assert.Same(t, helpFlag, cli.HelpFlag, "cli's help flag is kept")
	assert.Equal(
		t,
		helpTemplate,
		cli.RootCommandHelpTemplate,
		"cli's help template is kept",
	)

	names := flagNames(flags)
	for _, name := range []string{"help", "h", "version", "app-mode", "desync-tls-fake-stutter"} {
		assert.Contains(t, names, name)
	}

	server := NewCommand(BuildInfo{})
	t.Cleanup(
		func() { cli.HelpFlag, cli.RootCommandHelpTemplate = helpFlag, helpTemplate },
	)
	assert.Equal(t, flagNames(server.Flags), names[:len(names)-len(cli.HelpFlag.Names())],
		"the server's flags come first, in order")
	assert.Equal(t, cli.HelpFlag.Names(), names[len(names)-len(cli.HelpFlag.Names()):],
		"the server's help flag comes last")
}

func TestNewCommand(t *testing.T) {
	helpFlag, helpTemplate := cli.HelpFlag, cli.RootCommandHelpTemplate
	t.Cleanup(
		func() { cli.HelpFlag, cli.RootCommandHelpTemplate = helpFlag, helpTemplate },
	)

	cmd := NewCommand(BuildInfo{Version: "v1", Commit: "abc", Build: "b1"})
	require.NotNil(t, cmd)
	assert.Equal(t, "spoofdpi", cmd.Name)
	assert.NotNil(t, cmd.Action)
	assert.NotSame(t, helpFlag, cli.HelpFlag, "the server's help flag is set")
	assert.Contains(t, flagNames(cmd.Flags), "version")
}
