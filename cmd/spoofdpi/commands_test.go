package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/urfave/cli/v3"
	servecmd "github.com/xvzc/spoofdpi/internal/cmd/serve"
	"github.com/xvzc/spoofdpi/internal/config"
)

func testExecutable() (string, error) { return "/nonexistent/spoofdpi", nil }

// serverRunFunc runs the server with a loaded config.
type serverRunFunc = func(ctx context.Context, configDir string, cfg *config.Config) error

// failServer is a server run function for paths that must not start the
// server.
func failServer(t *testing.T) serverRunFunc {
	return func(context.Context, string, *config.Config) error {
		t.Error("the server was started")
		return nil
	}
}

// testRegistry returns the registry main builds, with a server command that
// runs runServer.
func testRegistry(runServer serverRunFunc) commandRegistry {
	return newCommandRegistry(
		func() *cli.Command { return config.CreateCommand(runServer, version, commit, build) },
		servecmd.Flags,
		testExecutable,
	)
}

func TestSelectCommand(t *testing.T) {
	tcs := []struct {
		name     string
		args     []string
		wantName string
		wantArgs []string
		server   bool
	}{
		{
			name:     "no args run the server",
			args:     []string{"spoofdpi"},
			wantName: "spoofdpi",
			wantArgs: []string{"spoofdpi"},
			server:   true,
		},
		{
			name:     "server flags run the server",
			args:     []string{"spoofdpi", "--desync-tls-fake-stutter", "1"},
			wantName: "spoofdpi",
			wantArgs: []string{"spoofdpi", "--desync-tls-fake-stutter", "1"},
			server:   true,
		},
		{
			name:     "serve",
			args:     []string{"spoofdpi", "serve"},
			wantName: "spoofdpi serve",
			wantArgs: []string{"serve"},
			server:   true,
		},
		{
			name:     "serve with server flags",
			args:     []string{"spoofdpi", "serve", "--desync-tls-fake-stutter", "1"},
			wantName: "spoofdpi serve",
			wantArgs: []string{"serve", "--desync-tls-fake-stutter", "1"},
			server:   true,
		},
		{
			name:     "serve after a flag is an argument of the server",
			args:     []string{"spoofdpi", "--desync-tls-fake-stutter", "1", "serve"},
			wantName: "spoofdpi",
			wantArgs: []string{"spoofdpi", "--desync-tls-fake-stutter", "1", "serve"},
			server:   true,
		},
		{
			name:     "--help",
			args:     []string{"spoofdpi", "--help"},
			wantName: "spoofdpi",
			wantArgs: []string{"spoofdpi", "--help"},
			server:   false,
		},
		{
			name:     "-h",
			args:     []string{"spoofdpi", "-h"},
			wantName: "spoofdpi",
			wantArgs: []string{"spoofdpi", "--help"},
			server:   false,
		},
		{
			name:     "help after a flag is the server's",
			args:     []string{"spoofdpi", "--desync-tls-fake-stutter", "1", "--help"},
			wantName: "spoofdpi",
			wantArgs: []string{"spoofdpi", "--desync-tls-fake-stutter", "1", "--help"},
			server:   true,
		},
		{
			name:     "--version",
			args:     []string{"spoofdpi", "--version"},
			wantName: "spoofdpi",
			wantArgs: []string{"spoofdpi", "--version"},
			server:   true,
		},
		{
			name:     "serve after --",
			args:     []string{"spoofdpi", "--", "serve"},
			wantName: "spoofdpi",
			wantArgs: []string{"spoofdpi", "--", "serve"},
			server:   true,
		},
		{
			name:     "livetest",
			args:     []string{"spoofdpi", "livetest", "--host", "x"},
			wantName: "spoofdpi livetest",
			wantArgs: []string{"livetest", "--host", "x"},
			server:   false,
		},
		{
			name:     "probe",
			args:     []string{"spoofdpi", "probe", "--host", "x"},
			wantName: "spoofdpi probe",
			wantArgs: []string{"probe", "--host", "x"},
			server:   false,
		},
	}

	registry := testRegistry(failServer(t))
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			got := registry.selectCommand(tc.args)
			assert.Equal(t, tc.wantName, got.cmd.Name)
			assert.Equal(t, tc.wantArgs, got.args)
			assert.Equal(t, tc.server, got.runsServer)
		})
	}
}

func TestSelectCommand_UnknownCommand(t *testing.T) {
	tcs := []struct {
		name string
		args []string
		want string
	}{
		{"word", []string{"spoofdpi", "abcde"}, `unknown command "abcde"`},
		{"old run name", []string{"spoofdpi", "run"}, `unknown command "run"`},
		{
			"word with options after it",
			[]string{"spoofdpi", "abcde", "--clean"},
			`unknown command "abcde"`,
		},
		{"help is not a command", []string{"spoofdpi", "help"}, `unknown command "help"`},
		{
			"help of a command",
			[]string{"spoofdpi", "help", "serve"},
			`unknown command "help"`,
		},
		{
			"help of an unknown command",
			[]string{"spoofdpi", "help", "foo"},
			`unknown command "help"`,
		},
	}

	registry := testRegistry(failServer(t))
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			got := registry.selectCommand(tc.args)
			require.EqualError(t, got.err, tc.want)
			assert.Nil(t, got.cmd, "no command is built, so nothing runs")
		})
	}
}

func TestSelectCommand_ServerPathUsesServerCommand(t *testing.T) {
	registry := testRegistry(failServer(t))
	server := config.CreateCommand(failServer(t), version, commit, build)
	for _, args := range [][]string{
		{"spoofdpi"}, {"spoofdpi", "--desync-tls-fake-stutter", "1"},
	} {
		got := registry.selectCommand(args)
		assert.Equal(t, flagNames(server), flagNames(got.cmd), args)
	}
}

func flagNames(cmd *cli.Command) []string {
	var names []string
	for _, f := range cmd.Flags {
		names = append(names, f.Names()...)
	}
	return names
}

// runServerPath runs the program arguments args through selectCommand and
// returns what the server would run with.
func runServerPath(
	t *testing.T,
	args ...string,
) (cfg *config.Config, configDir string, warns []string, err error) {
	t.Helper()
	capture := func(_ context.Context, dir string, c *config.Config) error {
		cfg, configDir = c, dir
		return nil
	}
	selected := testRegistry(capture).selectCommand(args)
	require.True(t, selected.runsServer)
	return runCapturing(t, selected.cmd, selected.args, &cfg, &configDir)
}

// runCapturing runs cmd, resetting the warnings before, and returns the
// warnings it added along with the cfg and configDir the caller captures.
func runCapturing(
	t *testing.T,
	cmd *cli.Command,
	args []string,
	cfg **config.Config,
	configDir *string,
) (*config.Config, string, []string, error) {
	t.Helper()
	config.WarnMsgs = nil
	t.Cleanup(func() { config.WarnMsgs = nil })
	err := cmd.Run(context.Background(), args)
	return *cfg, *configDir, append([]string(nil), config.WarnMsgs...), err
}

func TestServerRejectsPositionalArguments(t *testing.T) {
	t.Setenv("SPOOFDPI_CONFIG", "")
	tcs := []struct {
		name string
		args []string
		want string
	}{
		{
			"after serve",
			[]string{"spoofdpi", "serve", "abcde"},
			`unexpected argument "abcde"`,
		},
		{
			"after serve flags",
			[]string{"spoofdpi", "serve", "--clean", "abcde"},
			`unexpected argument "abcde"`,
		},
		{
			"after a flag",
			[]string{"spoofdpi", "--clean", "abcde"},
			`unexpected argument "abcde"`,
		},
		{"after --", []string{"spoofdpi", "--", "abcde"}, `unexpected argument "abcde"`},
		{
			"after serve --",
			[]string{"spoofdpi", "serve", "--", "abcde"},
			`unexpected argument "abcde"`,
		},
		{
			"serve after --",
			[]string{"spoofdpi", "--", "serve"},
			`unexpected argument "serve"`,
		},
		{
			"before the config is loaded",
			[]string{"spoofdpi", "--config", "/nonexistent.toml", "abcde"},
			`unexpected argument "abcde"`,
		},
		{
			"value after an on/off option",
			[]string{"spoofdpi", "--no-tui", "false"},
			`unexpected argument "false"`,
		},
		{
			"help after serve is not a command",
			[]string{"spoofdpi", "serve", "help"},
			`unexpected argument "help"`,
		},
		{
			"h after a flag is not a command",
			[]string{"spoofdpi", "--clean", "h"},
			`unexpected argument "h"`,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			_, _, _, err := runServerPath(t, tc.args...)
			assert.EqualError(t, err, tc.want)
		})
	}

	t.Run("option values are not positional", func(t *testing.T) {
		cfg, _, _, err := runServerPath(t,
			"spoofdpi", "serve", "--clean", "--listen-addr", "127.0.0.1:1234")
		require.NoError(t, err)
		assert.NotNil(t, cfg)
	})
}

func TestBareInvocationEqualsRun(t *testing.T) {
	t.Setenv("SPOOFDPI_CONFIG", "")
	toml := filepath.Join(t.TempDir(), "spoofdpi.toml")
	require.NoError(
		t,
		os.WriteFile(toml, []byte("[desync]\ntls-split-disorder = true\n"), 0o644),
	)

	for _, args := range [][]string{
		{"--desync-tls-fake-stutter", "1", "--clean"},
		{"--desync-tls-split-disorder", "--clean"},
		{"--config", toml},
		{"--desync-fake-ttl-default", "5", "--clean"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			bareCfg, bareDir, bareWarns, err := runServerPath(t,
				append([]string{"spoofdpi"}, args...)...)
			require.NoError(t, err)
			require.NotNil(t, bareCfg)

			runCfg, runDir, runWarns, err := runServerPath(t,
				append([]string{"spoofdpi", "serve"}, args...)...)
			require.NoError(t, err)

			// Today's behavior: the server command run directly.
			var directCfg *config.Config
			var directDir string
			capture := func(_ context.Context, dir string, c *config.Config) error {
				directCfg, directDir = c, dir
				return nil
			}
			_, _, directWarns, err := runCapturing(t,
				config.CreateCommand(capture, version, commit, build),
				append([]string{"spoofdpi"}, args...), &directCfg, &directDir)
			require.NoError(t, err)

			assert.Equal(t, directCfg, bareCfg)
			assert.Equal(t, directCfg, runCfg)
			assert.Equal(t, directDir, bareDir)
			assert.Equal(t, directDir, runDir)
			assert.Equal(t, directWarns, bareWarns)
			assert.Equal(t, directWarns, runWarns)
		})
	}

	t.Run("a flag given twice fails like the bare invocation", func(t *testing.T) {
		args := []string{
			"--desync-tls-fake-stutter",
			"1",
			"--desync-tls-fake-stutter",
			"2",
			"--clean",
		}
		_, _, _, bareErr := runServerPath(t, append([]string{"spoofdpi"}, args...)...)
		_, _, _, runErr := runServerPath(
			t,
			append([]string{"spoofdpi", "serve"}, args...)...)
		require.Error(t, bareErr)
		require.Error(t, runErr)
		assert.Equal(t, bareErr.Error(), runErr.Error())
	})
}

// helpOutput runs the program arguments args, which must not start the
// server, and returns what they print.
func helpOutput(t *testing.T, args ...string) string {
	t.Helper()
	selected := testRegistry(failServer(t)).selectCommand(args)
	var out bytes.Buffer
	selected.cmd.Writer = &out
	require.NoError(t, selected.cmd.Run(context.Background(), selected.args))
	return out.String()
}

// serverFlagNames are the flags the server help lists.
func serverFlagNames(t *testing.T) []string {
	t.Helper()
	var names []string
	for _, f := range config.CreateCommand(failServer(t), version, commit, build).VisibleFlags() {
		names = append(names, f.Names()[0])
	}
	require.NotEmpty(t, names)
	return names
}

func TestRootHelp(t *testing.T) {
	want := "DESCRIPTION:\n" +
		"  spoofdpi - Simple and fast anti-censorship tool to bypass DPI\n" +
		"COPYRIGHT:\n" +
		"  Apache License, Version 2.0, January 2004\n" +
		"USAGE:\n" +
		"  spoofdpi [command] [options]\n" +
		"COMMANDS:\n" +
		"  serve     Run the server\n" +
		"  livetest  Test DPI-bypass options against real sites\n" +
		"  probe     Measure hop counts and DPI behavior of sites\n" +
		"\n" +
		"Without a command, spoofdpi runs 'serve'.\n" +
		"Run 'spoofdpi <command> --help' for the options of a command.\n"

	for _, arg := range []string{"--help", "-h"} {
		t.Run(arg, func(t *testing.T) {
			out := helpOutput(t, "spoofdpi", arg)
			assert.Equal(t, want, out)
			for _, name := range serverFlagNames(t) {
				assert.NotContains(t, out, "--"+name)
			}
		})
	}
}

func TestServerHelp(t *testing.T) {
	serve := helpOutput(t, "spoofdpi", "serve", "--help")
	assert.Contains(t, serve, "NAME:\n  spoofdpi serve - Run the server\n")
	assert.Contains(
		t,
		serve,
		"USAGE:\n  spoofdpi serve [global options]\nDESCRIPTION:\n  Runs the DPI-bypass proxy server.\nGLOBAL OPTIONS:\n",
	)
	assert.NotContains(t, serve, "COPYRIGHT")
	for _, name := range serverFlagNames(t) {
		assert.Regexp(t, `(?m)^  --`+name+`[ ,]`, serve)
	}

	// A help flag after a server flag is the server's detailed help.
	bare := helpOutput(t, "spoofdpi", "--desync-tls-fake-stutter", "1", "--help")
	assert.Contains(
		t,
		bare,
		"USAGE:\n  spoofdpi [global options]\nDESCRIPTION:\n  Runs the DPI-bypass proxy server.\nGLOBAL OPTIONS:\n",
	)
	_, bareFlags, ok := strings.Cut(bare, "GLOBAL OPTIONS:\n")
	require.True(t, ok)
	_, serveFlags, ok := strings.Cut(serve, "GLOBAL OPTIONS:\n")
	require.True(t, ok)
	assert.Equal(t, bareFlags, serveFlags, "serve lists the same flags")
}

func TestLivetestHelp(t *testing.T) {
	out := helpOutput(t, "spoofdpi", "livetest", "--help")
	assert.Contains(t, out, "USAGE:\n  spoofdpi livetest [options]\n")
	assert.Contains(t, out, "--host ")
	assert.Contains(t, out, "--add ")
	assert.NotContains(t, out, "--url ")
	_, server, ok := strings.Cut(out, "SERVER OPTIONS:\n")
	require.True(t, ok)
	assert.Contains(t, server, "--desync-tls-fake-stutter,",
		"the server options are listed by name")
	assert.NotContains(t, out, "--desync-tls-fake-stutter int",
		"without the server's usage")
	assert.NotContains(t, out, "--app-mode", "options livetest sets are left out")
}

func TestProbeHelp(t *testing.T) {
	out := helpOutput(t, "spoofdpi", "probe", "--help")
	assert.Contains(t, out, "USAGE:\n  spoofdpi probe [options]\n")
	assert.Contains(t, out, "--host ")
	assert.NotContains(t, out, "--url ")
	assert.Contains(t, out, "--dns-mode ")
	assert.NotContains(t, out, "--desync-tls-fake-stutter")
}

func TestSelectCommand_ServerFlagsOnlyForLivetest(t *testing.T) {
	for _, args := range [][]string{
		{"spoofdpi"},
		{"spoofdpi", "serve"},
		{"spoofdpi", "probe"},
		{"spoofdpi", "--help"},
		{"spoofdpi", "livetest"},
	} {
		called := false
		registry := newCommandRegistry(
			func() *cli.Command { return config.CreateCommand(failServer(t), version, commit, build) },
			func() []cli.Flag { called = true; return servecmd.Flags() },
			testExecutable,
		)
		registry.selectCommand(args)
		assert.Equal(t, args[len(args)-1] == "livetest", called, args)
	}
}

func TestSelectCommand_ProbeReadsServerFlagsOnlyForLivetest(t *testing.T) {
	called := false
	registry := newCommandRegistry(
		func() *cli.Command { return config.CreateCommand(failServer(t), version, commit, build) },
		func() []cli.Flag { called = true; return servecmd.Flags() },
		testExecutable,
	)
	selected := registry.selectCommand(
		[]string{"spoofdpi", "probe", "--try-recommended", "--help"},
	)
	var out bytes.Buffer
	selected.cmd.Writer = &out
	require.NoError(t, selected.cmd.Run(context.Background(), selected.args))
	assert.Contains(t, out.String(), "--try-recommended")
	assert.False(t, called, "the probe's livetest reads them only when it runs")
}
