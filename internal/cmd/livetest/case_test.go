package livetest

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/urfave/cli/v3"
	servecmd "github.com/xvzc/spoofdpi/internal/cmd/serve"
	"github.com/xvzc/spoofdpi/internal/config"
)

func TestTestCases(t *testing.T) {
	got := testCases([][]string{
		{"--desync-tls-split-disorder", "--log-level", "info"},
		{},
	}, newArgFilter(testCaseFlags))
	assert.Equal(t, []testCase{
		{id: "default"},
		{
			id:      "1",
			args:    []string{"--desync-tls-split-disorder"},
			ignored: []string{"--log-level info (set by livetest)"},
		},
		{id: "2", args: []string{}},
	}, got, "the baseline runs first, with spoofdpi's defaults; cases are numbered from 1")
}

func TestSpoofdpiArgs(t *testing.T) {
	opts := Options{listen: "127.0.0.1:18080"}
	common := []string{
		"serve", "--no-tui", "--log-level", "debug", "--app-mode", "socks5",
		"--listen-addr", "127.0.0.1:18080", "--auto-configure-network=false", "--clean",
	}
	added := testCase{
		args: []string{"--desync-tls-fake-stutter", "1"},
		id:   "1",
	}
	baseline := testCase{id: baselineID}

	assert.Equal(t,
		append(append([]string{}, common...), "--desync-tls-fake-stutter", "1"),
		spoofdpiArgs(opts, added))

	assert.Equal(
		t,
		common,
		spoofdpiArgs(opts, baseline),
		"the baseline runs with --clean too",
	)

	opts.CaseFlags = testCaseFlags
	opts.CommonArgs = []string{
		"--extra-flag",
		"--desync-tls-fake-stutter=2",
		"--desync-tls-fake-ack-offset",
		"-4",
	}
	assert.Equal(t,
		append(append([]string{}, common...),
			"--extra-flag", "--desync-tls-fake-ack-offset", "-4",
			"--desync-tls-fake-stutter", "1"),
		spoofdpiArgs(opts, added),
		"a flag the case sets is left out of the common options, with its value")
	assert.Equal(t,
		append(append([]string{}, common...), opts.CommonArgs...),
		spoofdpiArgs(opts, baseline), "the baseline runs with every common option")
}

// TestSpoofdpiArgs_ServerParses parses the command lines of cases with
// common options with the server's own parser, which takes most options
// only once.
func TestSpoofdpiArgs_ServerParses(t *testing.T) {
	// config.CreateCommand sets both.
	helpFlag, helpTemplate := cli.HelpFlag, cli.RootCommandHelpTemplate
	t.Cleanup(func() {
		cli.HelpFlag, cli.RootCommandHelpTemplate = helpFlag, helpTemplate
	})
	opts := Options{
		listen:    "127.0.0.1:18080",
		CaseFlags: caseFlagsFromServer(servecmd.Flags()),
		CommonArgs: []string{
			"--dns-mode=https",
			"--desync-fake-ttl-offset=-2",
			"--desync-tls-split-disorder=true",
		},
	}
	parse := func(t *testing.T, c testCase) *config.Config {
		t.Helper()
		var cfg *config.Config
		cmd := config.CreateCommand(
			func(_ context.Context, _ string, c *config.Config) error {
				cfg = c
				return nil
			},
			"", "", "")
		args := spoofdpiArgs(opts, c)
		require.Equal(t, "serve", args[0])
		require.NoError(t,
			cmd.Run(context.Background(), append([]string{"spoofdpi"}, args[1:]...)),
			"%q", args)
		require.NotNil(t, cfg)
		return cfg
	}

	cfg := parse(t, testCase{id: baselineID})
	assert.Equal(t, int8(-2), cfg.Desync.FakeTTL.Offset)
	assert.Equal(t, config.DNSModeHTTPS, cfg.DNS.Mode)

	cfg = parse(t, testCase{id: "1", args: []string{
		"--desync-fake-ttl-offset", "0", "--desync-tls-split-disorder=false",
	}})
	assert.Equal(
		t,
		int8(0),
		cfg.Desync.FakeTTL.Offset,
		"the case's option replaces the common one",
	)
	assert.Equal(t, config.DNSModeHTTPS, cfg.DNS.Mode, "the other common options stay")
}

func TestScanLog(t *testing.T) {
	in := strings.Join([]string{
		"\x1b[32mINF\x1b[0m spoofdpi; version=dev",
		"WRN something odd",
		"INF server started on 127.0.0.1:18080",
		"ERR failed to dial",
		"WRN again",
	}, "\n")
	var out bytes.Buffer
	started := make(chan struct{})

	stats := scanLog(strings.NewReader(in), &out, started)

	select {
	case <-started:
	default:
		t.Fatal("started was not closed")
	}
	assert.Equal(t, 1, stats.warns, "warnings before the start do not count")
	assert.Equal(t, 1, stats.errs)
	assert.Equal(t, "WRN again", stats.last)
	assert.True(
		t,
		strings.HasPrefix(out.String(), "INF spoofdpi; version=dev\n"),
		"color codes stripped",
	)
}
