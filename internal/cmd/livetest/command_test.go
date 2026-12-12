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

	stdout, stderr, err := runCommandVia(t, binary(bin), fakeProxy(t, DefaultUserAgent),
		"--repeat",
		"1",
		"--host",
		"ok.test",
		"--host",
		"ok.test:8443",
		"--add",
		"--desync-tls-fake-preflight-data 0x16,0x03",
		"--add",
		"--desync-tls-split-disorder",
		"--out",
		outDir,
	)
	require.NoError(t, err, stderr)

	assert.Regexp(t, `(?m)^case default  warn 1\n`+
		`  ok\.test       https  1/1\n`+
		`  ok\.test:8443  https  1/1\n`, stdout)
	assert.Regexp(t, `(?m)^case 2: --desync-tls-split-disorder  warn 1\n`+
		`  ok\.test       https  1/1\n`+
		`  ok\.test:8443  https  1/1\n`, stdout, "every case runs against every host")
	assert.Contains(
		t,
		stdout,
		"case 1: --desync-tls-fake-preflight-data 0x16,0x03  warn 1\n",
	)
	assert.Contains(t, stdout, "case 2: --desync-tls-split-disorder  warn 1\n")
	assert.Contains(t, readLog(t, outDir, "default"), "--clean\n")
	assert.Contains(
		t,
		readLog(t, outDir, "1"),
		"--clean --desync-tls-fake-preflight-data 0x16,0x03",
	)
	assert.Contains(t, readLog(t, outDir, "2"), "--clean --desync-tls-split-disorder")
}

func TestCommand_QUICHost(t *testing.T) {
	stdout, stderr, err := runCommandVia(t, binary(fakeSpoofdpi(t)),
		fakeProxy(t, DefaultUserAgent),
		"--repeat", "1",
		"--timeout", "500ms",
		"--host", "ok.test",
		"--host", "ok.test:8443",
		"--quic-host", "ok.test:8443",
		"--add", "--desync-tls-split-disorder",
	)
	require.NoError(t, err, stderr)
	assert.NotContains(t, stderr, "speak QUIC", "no server is checked for QUIC support")
	assert.Regexp(t, `(?m)^case 1: --desync-tls-split-disorder  warn 1\n`+
		`  ok\.test       https  1/1\n`+
		`  ok\.test:8443  https  1/1\n`+
		`                quic   0/1`, stdout, "only the --quic-host is checked over QUIC")
}

func TestCommand_CommonOptions(t *testing.T) {
	bin := fakeSpoofdpi(t)
	outDir := filepath.Join(t.TempDir(), "logs")

	stdout, stderr, err := runCommandVia(t, binary(bin), fakeProxy(t, DefaultUserAgent),
		"--repeat", "1",
		"--dns-mode", "https",
		"--desync-fake-ttl-offset", "-2",
		"--desync-tls-split-disorder",
		"--host", "ok.test",
		"--add", "--desync-fake-ttl-offset=-3",
		"--out", outDir,
	)
	require.NoError(t, err, stderr)
	assert.Regexp(
		t,
		`(?m)^case 1: --desync-fake-ttl-offset=-3  warn 1\n  ok\.test  https  1/1`,
		stdout,
	)

	common := "--desync-fake-ttl-offset=-2 --dns-mode=https --desync-tls-split-disorder=true"
	assert.Contains(t, stderr, "livetest: options of every case: "+common+"\n")
	assert.Contains(t, stdout, "case default: "+common+"  warn 1\n",
		"the baseline's header shows the common options")
	assert.Contains(t, readLog(t, outDir, "default"), "--clean "+common+"\n",
		"the baseline runs with the common options, written with =")
	assert.Contains(
		t,
		readLog(t, outDir, "1"),
		"--clean --dns-mode=https --desync-tls-split-disorder=true --desync-fake-ttl-offset=-3\n",
		"the case's own option replaces the common one, which spoofdpi takes once",
	)
	assert.NotContains(t, stderr, "livetest: case 1: --desync-fake-ttl-offset=-3\n",
		"cases have no start line")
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
		"ok.test",
		"--add",
		"--desync-tls-split-disorder",
		"--out",
		outDir,
	)
	require.NoError(t, err, stderr)
	assert.NotContains(t, stderr, "options of every case")
	assert.Contains(t, readLog(t, outDir, "default"), "--clean\n",
		"only the options given are passed")
}

func TestCommonFlags_NoClash(t *testing.T) {
	own := newCommand(binary("/nonexistent"), nil, io.Discard, "", nil)
	var ownNames []string
	for _, f := range own.Flags {
		ownNames = append(ownNames, f.Names()...)
	}
	require.Contains(t, ownNames, "host")
	require.Contains(t, ownNames, "add")
	for _, f := range commonFlags(servecmd.Flags()) {
		for _, name := range f.Names() {
			assert.NotContains(t, ownNames, name, "server option %s", name)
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
		"--host", "ok.test",
		"--add", "--desync-tls-split-disorder",
		"--repeat", "1",
		"--user-agent", "foo",
	)
	require.NoError(t, err, stderr)
	assert.Contains(t, stdout, "https  1/1")
}

func TestCommand_IgnoredFlagExitsZero(t *testing.T) {
	bin := fakeSpoofdpi(t)
	stdout, stderr, err := runCommandVia(t, binary(bin), fakeProxy(t, DefaultUserAgent),
		"--repeat", "1",
		"--host", "ok.test",
		"--add", "--app-mode socks5 --desync-tls-split-disorder",
	)
	require.NoError(t, err, stderr)
	assert.Contains(
		t,
		stderr,
		"livetest: case 1: ignored --app-mode socks5 (set by livetest)",
	)
	assert.NotContains(t, stderr, "--app-mode socks5 --desync-tls-split-disorder")
	assert.Contains(t, stdout, "case 1: --desync-tls-split-disorder  warn 1\n")
}

func TestCommand_FailedCaseExitsZero(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "spoofdpi")
	require.NoError(t, os.WriteFile(bin, []byte("#!/bin/sh\nexit 1\n"), 0o755))

	stdout, _, err := runCommand(t, binary(bin),
		"--host", "ok.test", "--add", "--desync-tls-split-disorder")
	assert.NoError(t, err)
	assert.Contains(t, stdout, "  error: spoofdpi exited before starting")
}

func TestCommand_UsageErrors(t *testing.T) {
	notRun := func() (string, error) {
		t.Error("executable looked up after a flag error")
		return "", errors.New("unreachable")
	}
	tcs := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{name: "no host", args: nil, wantErr: "at least one --host is required"},
		{
			name:    "no add",
			args:    []string{"--host", "a.test"},
			wantErr: "at least one --add is required",
		},
		{
			name: "quic host not a host",
			args: []string{
				"--host", "a.test", "--quic-host", "a.test:8443",
				"--add", "--desync-tls-split-disorder",
			},
			wantErr: `--quic-host: "a.test:8443" is not a --host`,
		},
		{
			name: "quic host twice",
			args: []string{
				"--host", "a.test", "--quic-host", "a.test", "--quic-host", "a.test:443",
				"--add", "--desync-tls-split-disorder",
			},
			wantErr: `--quic-host: "a.test:443" is given twice`,
		},
		{
			name: "quic hosts in one value",
			args: []string{
				"--host", "a.test", "--host", "b.test", "--quic-host", "a.test,b.test",
				"--add", "--desync-tls-split-disorder",
			},
			wantErr: `--quic-host: "a.test,b.test": give one host per flag`,
		},
		{
			name: "app mode is set by livetest",
			args: []string{
				"--host",
				"a.test",
				"--add",
				"--desync-tls-split-disorder",
				"--app-mode",
				"socks5",
			},
			wantErr: "flag provided but not defined: -app-mode",
		},
		{
			name: "listen addr is set by livetest",
			args: []string{
				"--host",
				"a.test",
				"--add",
				"--desync-tls-split-disorder",
				"--listen-addr",
				"127.0.0.1:1",
			},
			wantErr: "flag provided but not defined: -listen-addr",
		},
		{
			name: "clean is set by livetest",
			args: []string{
				"--host",
				"a.test",
				"--add",
				"--desync-tls-split-disorder",
				"--clean",
			},
			wantErr: "flag provided but not defined: -clean",
		},
		{
			name: "no tui is set by livetest",
			args: []string{
				"--host",
				"a.test",
				"--add",
				"--desync-tls-split-disorder",
				"--no-tui",
			},
			wantErr: "flag provided but not defined: -no-tui",
		},
		{
			name: "auto configure network is set by livetest",
			args: []string{
				"--host",
				"a.test",
				"--add",
				"--desync-tls-split-disorder",
				"--auto-configure-network=false",
			},
			wantErr: "flag provided but not defined: -auto-configure-network",
		},
		{
			name: "freebsd fib is set by livetest",
			args: []string{
				"--host",
				"a.test",
				"--add",
				"--desync-tls-split-disorder",
				"--freebsd-fib",
				"1",
			},
			wantErr: "flag provided but not defined: -freebsd-fib",
		},
		{
			name: "version is not a livetest flag",
			args: []string{
				"--host",
				"a.test",
				"--add",
				"--desync-tls-split-disorder",
				"--version",
			},
			wantErr: "flag provided but not defined: -version",
		},
		{
			name: "bad server option value",
			args: []string{
				"--host",
				"a.test",
				"--add",
				"--desync-tls-split-disorder",
				"--dns-mode",
				"carrier-pigeon",
			},
			wantErr: "carrier-pigeon",
		},
		{
			name: "log level is not a livetest flag",
			args: []string{
				"--host",
				"a.test",
				"--add",
				"--desync-tls-split-disorder",
				"--log-level",
				"info",
			},
			wantErr: "flag provided but not defined: -log-level",
		},
		{
			name:    "url is not a livetest flag",
			args:    []string{"--url", "http://a/"},
			wantErr: "flag provided but not defined: -url",
		},
		{
			name: "config is not a livetest flag",
			args: []string{
				"--host",
				"a.test",
				"--add",
				"--desync-tls-split-disorder",
				"--config",
				"spoofdpi.toml",
			},
			wantErr: "flag provided but not defined: -config",
		},
		{
			name:    "empty add",
			args:    []string{"--host", "a.test", "--add", ""},
			wantErr: `--add "": give the options of the case`,
		},
		{
			name: "host with a scheme",
			args: []string{
				"--host",
				"https://a.test/",
				"--add",
				"--desync-tls-split-disorder",
			},
			wantErr: `--host: "https://a.test/": give host[:port], without a scheme`,
		},
		{
			name:    "host with a bad port",
			args:    []string{"--host", "a.test:0", "--add", "--desync-tls-split-disorder"},
			wantErr: `--host: "a.test:0": the port must be from 1 to 65535`,
		},
		{
			name:    "ipv6 host without brackets",
			args:    []string{"--host", "::1", "--add", "--desync-tls-split-disorder"},
			wantErr: `--host: "::1": put an IPv6 address in brackets`,
		},
		{
			name: "same host twice",
			args: []string{
				"--host",
				"a.test",
				"--host",
				"a.test:443",
				"--add",
				"--desync-tls-split-disorder",
			},
			wantErr: `--host: "a.test:443" is given twice`,
		},
		{
			name: "comma in a host is not a separator",
			args: []string{
				"--host",
				"a.test,b.test",
				"--add",
				"--desync-tls-split-disorder",
			},
			wantErr: `--host: "a.test,b.test": give one host per flag`,
		},
		{
			name: "empty user agent",
			args: []string{
				"--host",
				"a.test",
				"--add",
				"--desync-tls-split-disorder",
				"--user-agent",
				"",
			},
			wantErr: "--user-agent must not be empty",
		},
		{
			name: "bad repeat",
			args: []string{
				"--host",
				"a.test",
				"--add",
				"--desync-tls-split-disorder",
				"--repeat",
				"0",
			},
			wantErr: "--repeat must be at least 1",
		},
		{
			name: "listen is not a livetest flag",
			args: []string{
				"--host",
				"a.test",
				"--add",
				"--desync-tls-split-disorder",
				"--listen",
				"127.0.0.1:1",
			},
			wantErr: "flag provided but not defined: -listen",
		},
		{
			name: "mode is not a livetest flag",
			args: []string{
				"--host",
				"a.test",
				"--add",
				"--desync-tls-split-disorder",
				"--mode",
				"http",
			},
			wantErr: "flag provided but not defined: -mode",
		},
		{
			name: "start timeout is not a livetest flag",
			args: []string{
				"--host",
				"a.test",
				"--add",
				"--desync-tls-split-disorder",
				"--start-timeout",
				"1s",
			},
			wantErr: "flag provided but not defined: -start-timeout",
		},
		{
			name: "no baseline is not a livetest flag",
			args: []string{
				"--host",
				"a.test",
				"--add",
				"--desync-tls-split-disorder",
				"--no-baseline",
			},
			wantErr: "flag provided but not defined: -no-baseline",
		},
		{
			name: "tries is not a livetest flag",
			args: []string{
				"--host",
				"a.test",
				"--add",
				"--desync-tls-split-disorder",
				"--tries",
				"1",
			},
			wantErr: "flag provided but not defined: -tries",
		},
		{
			name: "bad timeout",
			args: []string{
				"--host",
				"a.test",
				"--add",
				"--desync-tls-split-disorder",
				"--timeout",
				"0s",
			},
			wantErr: "--timeout",
		},
		{
			name: "extra argument",
			args: []string{
				"--host",
				"a.test",
				"--add",
				"--desync-tls-split-disorder",
				"extra",
			},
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
			_, _, err := runCommand(t, executable, tc.args...)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}
}

func TestCommand_ExecutableError(t *testing.T) {
	_, _, err := runCommand(t,
		func() (string, error) { return "", errors.New("no such file") },
		"--host", "a.test", "--add", "--desync-tls-split-disorder",
	)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "find the spoofdpi executable: no such file")
}

func TestCommand_Help(t *testing.T) {
	stdout, _, err := runCommand(t, binary("/nonexistent"), "--help")
	require.NoError(t, err)

	assert.Contains(t, stdout, "livetest [options]")
	for _, flag := range []string{
		"--host", "--add", "--repeat", "--timeout", "--user-agent", "--out", "--help,",
	} {
		assert.Contains(t, stdout, flag+" ")
	}
	for _, flag := range []string{"--tries", "--start-timeout", "--mode ", "--listen", "--no-baseline"} {
		assert.NotContains(t, stdout, flag)
	}
	assert.Contains(t, stdout, "host[:port]")
	assert.NotContains(t, stdout, "SITE")
	assert.Less(
		t,
		strings.Index(stdout, "--out "),
		strings.Index(stdout, "SERVER OPTIONS:"),
		"livetest's own options come first",
	)
	assert.Regexp(
		t,
		`(?s)SERVER OPTIONS:\n.*--desync-fake-ttl-offset,\s.*--dns-mode,\s.*--conn-tcp-timeout\n`,
		stdout,
		"the server options are listed by name after them",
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
}

func TestCaseFlagsFromServer(t *testing.T) {
	flags := caseFlagsFromServer([]cli.Flag{
		&cli.IntFlag{Name: "desync-tls-fake-stutter"},
		&cli.BoolFlag{Name: "extra-flag"},
		&cli.StringFlag{Name: "config", Aliases: []string{"c"}},
		&cli.BoolFlag{Name: "help", Aliases: []string{"h"}},
	})

	assert.Equal(t, CaseFlags{
		Allowed: []ServerFlag{
			{Names: []string{"desync-tls-fake-stutter"}, TakesValue: true},
			{Names: []string{"extra-flag"}, TakesValue: false},
		},
		Reserved: []ServerFlag{
			{Names: []string{"config", "c"}, TakesValue: true},
			{Names: []string{"help", "h"}, TakesValue: false},
		},
	}, flags)
}

func TestCaseFlagsFromServer_ServerFlags(t *testing.T) {
	serverFlags := servecmd.Flags()
	flags := caseFlagsFromServer(serverFlags)

	byName := func(list []ServerFlag) map[string]ServerFlag {
		m := map[string]ServerFlag{}
		for _, f := range list {
			for _, name := range f.Names {
				m[name] = f
			}
		}
		return m
	}
	allowed, reserved := byName(flags.Allowed), byName(flags.Reserved)

	for name, takesValue := range map[string]bool{
		"desync-tls-fake-stutter":        true,
		"desync-tls-fake-seq-offset":     true,
		"desync-tls-fake-preflight-data": true,
		"desync-tls-split-disorder":      false,
		"desync-udp-skip":                false,
		"desync-udp-fake-preflight":      true,
		"desync-fake-ttl-default":        true,
		"dns-mode":                       true,
	} {
		f, ok := allowed[name]
		if assert.True(t, ok, "%s is allowed", name) {
			assert.Equal(t, takesValue, f.TakesValue, name)
		}
	}
	for name, takesValue := range map[string]bool{
		"no-tui": false, "app-mode": true, "listen-addr": true, "log-level": true,
		"clean": false, "config": true, "c": true, "auto-configure-network": false,
		"freebsd-fib": true,
		"help":        false, "h": false, "version": false, "v": false,
	} {
		assert.NotContains(t, allowed, name)
		f, ok := reserved[name]
		if assert.True(t, ok, "%s is reserved", name) {
			assert.Equal(t, takesValue, f.TakesValue, name)
		}
	}

	// Every server flag is in one of the lists.
	for _, f := range serverFlags {
		for _, name := range f.Names() {
			_, inAllowed := allowed[name]
			_, inReserved := reserved[name]
			assert.True(t, inAllowed != inReserved, name)
		}
	}
}
