package livetest

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/urfave/cli/v3"
	servecmd "github.com/xvzc/spoofdpi/internal/cmd/serve"
)

// runCommand runs the livetest command with args after the command name.
func runCommand(
	t *testing.T,
	executable func() (string, error),
	args ...string,
) (stdout, stderr string, err error) {
	t.Helper()
	return runCommandVia(t, executable, "", args...)
}

// runCommandVia is runCommand with spoofdpi listening on listen, such as
// a fake proxy's address.
func runCommandVia(
	t *testing.T,
	executable func() (string, error),
	listen string,
	args ...string,
) (stdout, stderr string, err error) {
	t.Helper()
	var outBuf, errBuf bytes.Buffer
	_, rootCAs := testTLS()
	cmd := newCommand(executable, servecmd.Flags(), &errBuf, listen, rootCAs)
	cmd.Writer = &outBuf
	err = cmd.Run(context.Background(), append([]string{"spoofdpi livetest"}, args...))
	return outBuf.String(), errBuf.String(), err
}

func binary(path string) func() (string, error) {
	return func() (string, error) { return path, nil }
}

func TestCommand_Run(t *testing.T) {
	bin := fakeSpoofdpi(t)
	outDir := filepath.Join(t.TempDir(), "logs")
	rule1 := `match.domains=["ok.test"], tls-split="mode=chunk:size=8", tls-split-disorder=true`
	rule2 := `name="ru", match.domains=["ok.test"], tls-fake-preflight=2`

	stdout, stderr, err := runCommandVia(t, binary(bin), fakeProxy(t, DefaultUserAgent),
		"--repeat", "1",
		"--host", "https://ok.test",
		"--host", "https://ok.test:8443",
		"--desync-rule", rule1,
		"--desync-rule", rule2,
		"--out", outDir,
	)
	require.NoError(t, err, stderr)

	hosts := "" +
		"  ok.test       https  1/1\n" +
		"  ok.test:8443  https  1/1\n"
	assert.Equal(t, ""+
		"case default  warn 1\n"+hosts+
		"\n"+
		"case 1: "+rule1+"  warn 1\n"+hosts+
		"\n"+
		"case 2 (ru): "+rule2+"  warn 1\n"+hosts+
		"\n"+
		"best\n"+
		"  ok.test       https  case default  1/1\n"+
		"  ok.test:8443  https  case default  1/1\n"+
		"\n"+
		"logs: "+outDir+"/<case>.log\n",
		stdout, "every case runs against every host, in order")
	assert.NotContains(t, stderr, "speak QUIC", "no host without a scheme")
	assert.Contains(t, readLog(t, outDir, "default"), "--clean\n")
	assert.Contains(t, readLog(t, outDir, "1"), "--clean --desync-rule="+rule1+"\n",
		"the commas of a rule are kept")
	assert.Contains(t, readLog(t, outDir, "2"), "--clean --desync-rule="+rule2+"\n")
}

func TestCommand_NoRules(t *testing.T) {
	stdout, stderr, err := runCommandVia(t, binary(fakeSpoofdpi(t)),
		fakeProxy(t, DefaultUserAgent),
		"--repeat", "1",
		"--host", "https://ok.test",
	)
	require.NoError(t, err, stderr)
	assert.Equal(t, ""+
		"case default  warn 1\n"+
		"  ok.test  https  1/1\n"+
		"\n"+
		"best\n"+
		"  ok.test  https  case default  1/1\n",
		stdout, "without --desync-rule, only the baseline runs")
}

func TestCommand_SchemeHosts(t *testing.T) {
	stdout, stderr, err := runCommandVia(t, binary(fakeSpoofdpi(t)),
		fakeProxy(t, DefaultUserAgent),
		"--repeat", "1",
		"--timeout", "500ms",
		"--host", "https://ok.test",
		"--host", "QUIC://ok.test:8443",
		"--desync-rule", testRule,
	)
	require.NoError(t, err, stderr)
	assert.NotContains(t, stderr, "speak QUIC", "no server is checked for QUIC support")
	assert.Contains(t, stdout, ""+
		"case 1: "+testRule+"  warn 1\n"+
		"  ok.test       https  1/1\n"+
		"  ok.test:8443  quic   0/1  ",
		"the quic:// host is checked over QUIC only")
}

func TestCommand_CommonOptions(t *testing.T) {
	bin := fakeSpoofdpi(t)
	outDir := filepath.Join(t.TempDir(), "logs")
	dnsRule := `match.domains=["ok.test"], mode="system"`
	connRule := `match.domains=["ok.test"], tcp-timeout=1000`

	stdout, stderr, err := runCommandVia(t, binary(bin), fakeProxy(t, DefaultUserAgent),
		"--repeat", "1",
		"--dns-mode", "https",
		"--desync-fake-ttl-offset", "-2",
		"--dns-rule", dnsRule,
		"--conn-rule", connRule,
		"--host", "https://ok.test",
		"--desync-rule", testRule,
		"--out", outDir,
	)
	require.NoError(t, err, stderr)

	common := "--desync-fake-ttl-offset=-2 --dns-mode=https " +
		"--dns-rule=" + dnsRule + " --conn-rule=" + connRule
	assert.Contains(t, stderr, "livetest: options of every case: "+common+"\n")
	assert.Contains(t, stdout, "case default: "+common+"  warn 1\n",
		"the baseline's header shows the common options, the rules included")
	assert.Contains(t, stdout, "case 1: "+testRule+"  warn 1\n")
	assert.Contains(t, readLog(t, outDir, "default"), "--clean "+common+"\n",
		"the baseline runs with the common options, written with =")
	assert.Contains(t, readLog(t, outDir, "1"),
		"--clean "+common+" --desync-rule="+testRule+"\n",
		"the case runs with the common options, then its rule")
}

func TestCommand_NoCommonOptions(t *testing.T) {
	outDir := filepath.Join(t.TempDir(), "logs")
	_, stderr, err := runCommandVia(
		t,
		binary(fakeSpoofdpi(t)),
		fakeProxy(t, DefaultUserAgent),
		"--repeat",
		"1",
		"--host",
		"https://ok.test",
		"--desync-rule",
		testRule,
		"--out",
		outDir,
	)
	require.NoError(t, err, stderr)
	assert.NotContains(t, stderr, "options of every case")
	assert.Contains(t, readLog(t, outDir, "default"), "--clean\n",
		"only the options given are passed")
}

func TestServerOptions(t *testing.T) {
	caseRule, common := serverOptions(servecmd.Flags())
	require.NotNil(t, caseRule)
	assert.Equal(t, []string{"desync-rule"}, caseRule.Names())
	assert.Contains(t, caseRule.String(), "desync rule of a case, as the inside of a "+
		"TOML inline table, with match (repeatable; one case each, run in order)")

	var names []string
	for _, f := range common {
		names = append(names, f.Names()...)
		if c, ok := f.(cli.CategorizableFlag); ok {
			assert.Equal(t, serverCategory, c.GetCategory(), f.Names()[0])
		}
	}
	for _, name := range []string{"dns-mode", "dns-rule", "conn-rule", "desync-tls-split"} {
		assert.Contains(t, names, name)
	}
	for _, name := range []string{
		"desync-rule",
		"no-tui", "app-mode", "listen-addr", "log-level", "clean", "config", "c",
		"auto-configure-network", "freebsd-fib", "help", "h", "version", "v",
	} {
		assert.NotContains(t, names, name, "every name of a reserved flag is left out")
	}

	own := newCommand(binary("/nonexistent"), servecmd.Flags(), io.Discard, "", nil)
	seen := map[string]bool{}
	for _, f := range own.Flags {
		for _, name := range f.Names() {
			assert.False(t, seen[name], "flag %s is defined once", name)
			seen[name] = true
		}
	}
}

func TestCommonArgs(t *testing.T) {
	flags := []cli.Flag{
		&cli.Int64Flag{Name: "offset"},
		&cli.BoolFlag{Name: "disorder"},
		&cli.StringFlag{Name: "mode"},
		&cli.StringSliceFlag{Name: "gateway"},
		&cli.StringFlag{Name: "unset"},
	}
	var got []string
	cmd := &cli.Command{
		Name:                      "x",
		Flags:                     flags,
		DisableSliceFlagSeparator: true,
		Action: func(_ context.Context, cmd *cli.Command) error {
			got = commonArgs(cmd, flags)
			return nil
		},
	}
	require.NoError(t, cmd.Run(context.Background(), []string{
		"x", "--mode", "https", "--offset", "-5", "--disorder=false",
		"--gateway", "a,b", "--gateway", "c",
	}))
	assert.Equal(t, []string{
		"--offset=-5", "--disorder=false", "--mode=https", "--gateway=a,b", "--gateway=c",
	}, got, "in flag order, with =, a slice flag once per value, unset ones left out")
}

func TestCommand_UserAgent(t *testing.T) {
	bin := fakeSpoofdpi(t)
	stdout, stderr, err := runCommandVia(t, binary(bin), fakeProxy(t, "foo"),
		"--host", "https://ok.test",
		"--desync-rule", testRule,
		"--repeat", "1",
		"--user-agent", "foo",
	)
	require.NoError(t, err, stderr)
	assert.Contains(t, stdout, "https  1/1")
}

func TestCommand_FailedCaseExitsZero(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "spoofdpi")
	require.NoError(t, os.WriteFile(bin, []byte("#!/bin/sh\nexit 1\n"), 0o755))

	stdout, _, err := runCommand(t, binary(bin),
		"--host", "https://ok.test", "--desync-rule", testRule)
	assert.NoError(t, err)
	assert.Contains(t, stdout, "  error: spoofdpi exited before starting")
}

func TestCommand_UsageErrors(t *testing.T) {
	notRun := func() (string, error) {
		t.Error("executable looked up after a flag error")
		return "", errors.New("unreachable")
	}
	rule := []string{"--host", "a.test", "--desync-rule", testRule}
	with := func(args ...string) []string { return append(append([]string{}, rule...), args...) }
	tcs := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{name: "no host", args: nil, wantErr: "at least one --host is required"},
		{
			name:    "add is not a livetest flag",
			args:    with("--add", "--desync-tls-split-disorder"),
			wantErr: "flag provided but not defined: -add",
		},
		{
			name:    "quic host is not a livetest flag",
			args:    with("--quic-host", "a.test"),
			wantErr: "flag provided but not defined: -quic-host",
		},
		{
			name:    "rule without match",
			args:    with("--desync-rule", "tls-split-disorder=true"),
			wantErr: "--desync-rule[1]: rule must have match attribute",
		},
		{
			name: "bad rule",
			args: []string{
				"--host",
				"a.test",
				"--desync-rule",
				`match.domains=["a.test"], x=1`,
			},
			wantErr: "--desync-rule[0]: ",
		},
		{
			name:    "bad dns rule",
			args:    with("--dns-rule", `mode="system"`),
			wantErr: "--dns-rule[0]: rule must have match attribute",
		},
		{
			name:    "app mode is set by livetest",
			args:    with("--app-mode", "socks5"),
			wantErr: "flag provided but not defined: -app-mode",
		},
		{
			name:    "listen addr is set by livetest",
			args:    with("--listen-addr", "127.0.0.1:1"),
			wantErr: "flag provided but not defined: -listen-addr",
		},
		{
			name:    "clean is set by livetest",
			args:    with("--clean"),
			wantErr: "flag provided but not defined: -clean",
		},
		{
			name:    "no tui is set by livetest",
			args:    with("--no-tui"),
			wantErr: "flag provided but not defined: -no-tui",
		},
		{
			name:    "auto configure network is set by livetest",
			args:    with("--auto-configure-network=false"),
			wantErr: "flag provided but not defined: -auto-configure-network",
		},
		{
			name:    "freebsd fib is set by livetest",
			args:    with("--freebsd-fib", "1"),
			wantErr: "flag provided but not defined: -freebsd-fib",
		},
		{
			name:    "version is not a livetest flag",
			args:    with("--version"),
			wantErr: "flag provided but not defined: -version",
		},
		{
			name:    "bad server option value",
			args:    with("--dns-mode", "carrier-pigeon"),
			wantErr: "carrier-pigeon",
		},
		{
			name:    "log level is not a livetest flag",
			args:    with("--log-level", "info"),
			wantErr: "flag provided but not defined: -log-level",
		},
		{
			name:    "url is not a livetest flag",
			args:    []string{"--url", "http://a/"},
			wantErr: "flag provided but not defined: -url",
		},
		{
			name:    "config is not a livetest flag",
			args:    with("--config", "spoofdpi.toml"),
			wantErr: "flag provided but not defined: -config",
		},
		{
			name:    "host with an http scheme",
			args:    []string{"--host", "http://a.test", "--desync-rule", testRule},
			wantErr: `--host: "http://a.test": the scheme must be https:// or quic://`,
		},
		{
			name:    "host with a path",
			args:    []string{"--host", "https://a.test/", "--desync-rule", testRule},
			wantErr: `--host: "https://a.test/": "a.test/": give host[:port], without a path or query`,
		},
		{
			name:    "host with a bad port",
			args:    []string{"--host", "a.test:0", "--desync-rule", testRule},
			wantErr: `--host: "a.test:0": the port must be from 1 to 65535`,
		},
		{
			name:    "ipv6 host without brackets",
			args:    []string{"--host", "::1", "--desync-rule", testRule},
			wantErr: `--host: "::1": put an IPv6 address in brackets`,
		},
		{
			name:    "same host twice",
			args:    with("--host", "a.test:443"),
			wantErr: `--host: "a.test:443" is given twice`,
		},
		{
			name:    "bare and scheme host of one site",
			args:    with("--host", "quic://a.test"),
			wantErr: `--host: "a.test" and "quic://a.test" name the same site`,
		},
		{
			name:    "comma in a host is not a separator",
			args:    []string{"--host", "a.test,b.test", "--desync-rule", testRule},
			wantErr: `--host: "a.test,b.test": give one host per flag`,
		},
		{
			name:    "empty user agent",
			args:    with("--user-agent", ""),
			wantErr: "--user-agent must not be empty",
		},
		{
			name:    "bad repeat",
			args:    with("--repeat", "0"),
			wantErr: "--repeat must be at least 1",
		},
		{
			name:    "listen is not a livetest flag",
			args:    with("--listen", "127.0.0.1:1"),
			wantErr: "flag provided but not defined: -listen",
		},
		{
			name:    "mode is not a livetest flag",
			args:    with("--mode", "http"),
			wantErr: "flag provided but not defined: -mode",
		},
		{
			name:    "start timeout is not a livetest flag",
			args:    with("--start-timeout", "1s"),
			wantErr: "flag provided but not defined: -start-timeout",
		},
		{
			name:    "no baseline is not a livetest flag",
			args:    with("--no-baseline"),
			wantErr: "flag provided but not defined: -no-baseline",
		},
		{
			name:    "tries is not a livetest flag",
			args:    with("--tries", "1"),
			wantErr: "flag provided but not defined: -tries",
		},
		{
			name:    "bad timeout",
			args:    with("--timeout", "0s"),
			wantErr: "--timeout",
		},
		{
			name:    "extra argument",
			args:    with("extra"),
			wantErr: "unexpected arguments",
		},
		{
			name:    "help is not a command",
			args:    []string{"help"},
			wantErr: `unexpected arguments: ["help"]`,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			executable := binary("/nonexistent/spoofdpi")
			if strings.Contains(tc.wantErr, "not defined") {
				executable = notRun
			}
			stdout, stderr, err := runCommand(t, executable, tc.args...)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
			assert.Empty(t, stdout, "no case runs")
			assert.Empty(t, stderr, "no case runs")
		})
	}
}

func TestCommand_ExecutableError(t *testing.T) {
	_, _, err := runCommand(t,
		func() (string, error) { return "", errors.New("no such file") },
		"--host", "a.test", "--desync-rule", testRule,
	)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "find the spoofdpi executable: no such file")
}

func TestCommand_Help(t *testing.T) {
	stdout, _, err := runCommand(t, binary("/nonexistent"), "--help")
	require.NoError(t, err)

	assert.Contains(t, stdout, "livetest [options]")
	for _, flag := range []string{
		"--host", "--desync-rule", "--repeat", "--timeout", "--user-agent", "--out", "--help,",
	} {
		assert.Contains(t, stdout, flag+" ")
	}
	for _, flag := range []string{
		"--add", "--quic-host", "--tries", "--start-timeout", "--mode ", "--listen",
		"--no-baseline",
	} {
		assert.NotContains(t, stdout, flag)
	}
	assert.Contains(t, stdout, "[https://|quic://]host[:port]")
	assert.Regexp(
		t,
		`--desync-rule value +desync rule of a case, as the inside of a TOML `+
			`inline table, with match \(repeatable; one case each, run in order\)`,
		stdout,
	)
	assert.NotContains(t, stdout, "SITE")
	assert.Less(
		t,
		strings.Index(stdout, "--out "),
		strings.Index(stdout, "SERVER OPTIONS:"),
		"livetest's own options come first",
	)
	_, server, ok := strings.Cut(stdout, "SERVER OPTIONS:\n")
	require.True(t, ok)
	assert.NotContains(t, server, "--desync-rule", "it gives the cases")
	assert.Regexp(
		t,
		`(?s)\A.*--desync-fake-ttl-offset,\s.*--dns-mode,\s.*--dns-rule,\s.*--conn-rule,`+
			`\s.*--conn-tcp-timeout\n`,
		server,
		"the server options, the other rule flags included, are listed by name after them",
	)
	assert.Regexp(
		t,
		`--timeout duration +timeout of each request \(default: 6s\)`,
		stdout,
	)
	assert.Regexp(
		t,
		`--repeat int +requests, or QUIC checks, per host and case \(default: 10\)`,
		stdout,
	)
	assert.Contains(t, stdout, `(default: "`+DefaultUserAgent+`")`)
	assert.NotContains(t, stdout, "--log-level")
	for _, flag := range []string{
		"--app-mode", "--listen-addr", "--no-tui", "--url", "--config", "--clean",
		"--freebsd-fib", "--auto-configure-network", "--version",
	} {
		assert.NotContains(t, stdout, flag)
	}
	assert.NotContains(t, stdout, "Specifies", "the server options' usage is left out")
	assert.NotContains(t, stdout, "toml_inline_table_body",
		"--desync-rule has the usage of livetest")
}
