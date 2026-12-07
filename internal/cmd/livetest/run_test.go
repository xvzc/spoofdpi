package livetest

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/urfave/cli/v3"
	servecmd "github.com/xvzc/spoofdpi/internal/cmd/serve"
)

func TestNewRunFunc(t *testing.T) {
	bin := fakeSpoofdpi(t)
	called := false
	serverFlags := func() []cli.Flag {
		called = true
		return servecmd.Flags()
	}

	runCases := NewRunFunc(binary(bin), serverFlags)
	assert.False(t, called, "the server flags are read only when the cases run")

	var stdout, stderr bytes.Buffer
	err := runCases(
		context.Background(),
		[]string{"--dns-mode=https"},
		[]string{"ok.test", "ok.test:8443"},
		nil,
		[]Case{
			{
				Args: []string{
					"--desync-tls-split",
					"mode=chunk:size=8",
					"--log-level",
					"info",
				},
			},
		},
		&stdout,
		&stderr,
	)
	require.NoError(t, err, stderr.String())
	assert.True(t, called)

	progress := stderr.String()
	assert.Contains(
		t,
		progress,
		"livetest: case 1: ignored --log-level info (set by livetest)",
	)
	assert.Contains(t, progress, "livetest: options of every case: --dns-mode=https\n",
		"the common options are passed on")
	assert.Contains(t, progress, "livetest: servers that speak QUIC: ",
		"without QUIC hosts, livetest checks which servers speak QUIC")
	assert.NotContains(t, progress, "livetest: case default:", "no start line")
	assert.NotContains(t, progress, "livetest: case 1: --desync", "no start line")
	assert.Regexp(t, `(?s)\Acase default: --dns-mode=https  warn 1\n`+
		`  ok\.test       https  +\d+/10.*\n`+
		`  ok\.test:8443  https  +\d+/10.*`+
		`case 1: --desync-tls-split mode=chunk:size=8  warn 1\n`+
		`  ok\.test       https  +\d+/10.*\n`+
		`  ok\.test:8443  https  +\d+/10`, stdout.String(),
		"every case requests every host 10 times; the baseline's header shows the "+
			"common options")
}

// TestNewRunFunc_CaseHosts runs a case against some of the hosts, with
// the hosts to check over QUIC given.
func TestNewRunFunc_CaseHosts(t *testing.T) {
	runCases := NewRunFunc(binary(fakeSpoofdpi(t)), servecmd.Flags)

	var stdout, stderr bytes.Buffer
	err := runCases(context.Background(), nil,
		[]string{"a.test", "long-name.test:8443", "c.test"}, []string{},
		[]Case{
			{
				Args:  []string{"--desync-tls-split-disorder"},
				Hosts: []string{"c.test", "a.test:443"},
			},
			{Args: []string{"--desync-tls-split", "mode=chunk:size=8"}},
		},
		&stdout, &stderr)
	require.NoError(t, err, stderr.String())
	assert.NotContains(t, stderr.String(), "speak QUIC",
		"with QUIC hosts given, no server is checked for QUIC support")

	out := stdout.String()
	blocks := strings.Split(out, "\n\n")
	require.Len(t, blocks, 4, out)
	assert.Regexp(t, `\Acase default  warn 1\n`+
		`  a\.test               https  +\d+/10.*\n`+
		`  long-name\.test:8443  https  +\d+/10.*\n`+
		`  c\.test               https  +\d+/10.*\z`, blocks[0],
		"the baseline requests every host")
	assert.Regexp(t, `\Acase 1: --desync-tls-split-disorder  warn 1\n`+
		`  a\.test               https  +\d+/10.*\n`+
		`  c\.test               https  +\d+/10.*\z`, blocks[1],
		"the case requests its hosts only, in the order of the run's, laid out as "+
			"the other blocks")
	assert.Regexp(t, `\Acase 2: --desync-tls-split mode=chunk:size=8  warn 1\n`+
		`  a\.test .*\n  long-name\.test:8443 .*\n  c\.test .*\z`, blocks[2],
		"a case without hosts requests every host")
	assert.True(t, strings.HasPrefix(blocks[3], "best\n"), out)
}

// TestNewRunFunc_CaseQUICHosts checks over QUIC, in a case, only the QUIC
// hosts the case requests.
func TestNewRunFunc_CaseQUICHosts(t *testing.T) {
	runCases := NewRunFunc(binary(fakeSpoofdpi(t)), servecmd.Flags)

	var stdout, stderr bytes.Buffer
	err := runCases(
		context.Background(),
		nil,
		[]string{"a.test", "b.test", "c.test"},
		[]string{"a.test", "b.test"},
		[]Case{
			{
				Args:  []string{"--desync-tls-split-disorder"},
				Hosts: []string{"b.test", "c.test"},
			},
		},
		&stdout,
		&stderr,
	)
	require.NoError(t, err, stderr.String())

	out := stdout.String()
	blocks := strings.Split(out, "\n\n")
	require.Len(t, blocks, 3, out)
	assert.Regexp(t, `\Acase default  warn 1\n`+
		`  a\.test  https .*\n`+
		`          quic .*\n`+
		`  b\.test  https .*\n`+
		`          quic .*\n`+
		`  c\.test  https .*\z`, blocks[0],
		"the baseline checks every QUIC host over QUIC")
	assert.Regexp(t, `\Acase 1: --desync-tls-split-disorder  warn 1\n`+
		`  b\.test  https .*\n`+
		`          quic .*\n`+
		`  c\.test  https .*\z`, blocks[1],
		"the case checks over QUIC only the QUIC hosts it requests")
}

func TestNewRunFunc_Errors(t *testing.T) {
	hosts := []string{"a.test"}
	cases := []Case{{Args: []string{"--desync-tls-split-disorder"}}}
	tcs := []struct {
		name       string
		executable func() (string, error)
		hosts      []string
		quicHosts  []string
		cases      []Case
		wantErr    string
	}{
		{
			name:    "no cases",
			hosts:   hosts,
			wantErr: "no cases to test",
		},
		{
			name:    "no hosts",
			cases:   cases,
			wantErr: "no hosts to test",
		},
		{
			name:    "bad host",
			hosts:   []string{"https://a.test/"},
			cases:   cases,
			wantErr: `--host: "https://a.test/": give host[:port], without a scheme`,
		},
		{
			name:      "QUIC host not a host",
			hosts:     hosts,
			quicHosts: []string{"b.test"},
			cases:     cases,
			wantErr:   `--quic-host: "b.test" is not a --host`,
		},
		{
			name:  "case host not a host",
			hosts: hosts,
			cases: []Case{
				{Args: []string{"--desync-tls-split-disorder"}},
				{Args: []string{"--desync-tls-split-disorder"}, Hosts: []string{"b.test"}},
			},
			wantErr: `case 2: "b.test" is not a --host`,
		},
		{
			name:  "case host twice",
			hosts: hosts,
			cases: []Case{
				{
					Args:  []string{"--desync-tls-split-disorder"},
					Hosts: []string{"a.test", "a.test"},
				},
			},
			wantErr: `case 1: "a.test" is given twice`,
		},
		{
			name:  "case without hosts",
			hosts: hosts,
			cases: []Case{
				{Args: []string{"--desync-tls-split-disorder"}, Hosts: []string{}},
			},
			wantErr: "case 1: no hosts to test",
		},
		{
			name: "no executable",
			executable: func() (string, error) {
				return "", errors.New("not found")
			},
			hosts:   hosts,
			cases:   cases,
			wantErr: "find the spoofdpi executable: not found",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			executable := tc.executable
			if executable == nil {
				executable = binary("/nonexistent/spoofdpi")
			}
			runCases := NewRunFunc(executable, servecmd.Flags)

			var stdout, stderr bytes.Buffer
			err := runCases(context.Background(), nil, tc.hosts, tc.quicHosts, tc.cases,
				&stdout, &stderr)
			assert.ErrorContains(t, err, tc.wantErr)
			assert.Empty(t, stdout.String())
			assert.Empty(t, stderr.String(), "no case runs")
		})
	}
}
