package livetest

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewRunFunc(t *testing.T) {
	t.Setenv("SPOOFDPI_CONFIG", filepath.Join(t.TempDir(), "nonexistent.toml"))
	runCases := NewRunFunc(binary(fakeSpoofdpi(t)))

	rule1 := `match.domains=["a.test", "c.test"], tls-split="mode=chunk:size=8"`
	rule2 := `name="q", match.domains=["a.test"], quic-fake-preflight=2`
	var stdout, stderr bytes.Buffer
	err := runCases(context.Background(), []string{"--dns-mode=https"}, []Case{
		{Rule: rule1, Targets: []Target{
			{Host: "c.test", Port: 443, HTTPS: true},
			{Host: "a.test", Port: 443, HTTPS: true},
		}},
		{Rule: rule2, Targets: []Target{
			{Host: "a.test", Port: 443, QUIC: true},
			{Host: "long-name.test", Port: 8443, HTTPS: true, QUIC: true},
		}},
	}, &stdout, &stderr)
	require.NoError(t, err, stderr.String())

	progress := stderr.String()
	assert.Contains(t, progress, "livetest: options of every case: --dns-mode=https\n",
		"the common options are passed on")
	assert.NotContains(t, progress, "speak QUIC", "no server is checked for QUIC support")

	out := stdout.String()
	blocks := strings.Split(out, "\n\n")
	require.Len(t, blocks, 4, out)
	assert.Regexp(t, `\Acase default: --dns-mode=https  warn 1\n`+
		`  c\.test               https  +\d+/10.*\n`+
		`  a\.test               https  +\d+/10.*\n`+
		`                       quic   +\d+/10.*\n`+
		`  long-name\.test:8443  https  +\d+/10.*\n`+
		`                       quic   +\d+/10.*\z`, blocks[0],
		"the baseline requests every target of the cases, in the order they first "+
			"appear, with every protocol a case tries for it, 10 times")
	assert.Regexp(t, `\Acase 1: `+regexp.QuoteMeta(rule1)+`  warn 1\n`+
		`  c\.test               https  +\d+/10.*\n`+
		`  a\.test               https  +\d+/10.*\z`, blocks[1],
		"a case requests its own targets only, laid out as the other blocks")
	assert.Regexp(t, `\Acase 2 \(q\): `+regexp.QuoteMeta(rule2)+`  warn 1\n`+
		`  a\.test               quic   +\d+/10.*\n`+
		`  long-name\.test:8443  https  +\d+/10.*\n`+
		`                       quic   +\d+/10.*\z`, blocks[2],
		"a named case has its name in its header")
	assert.True(t, strings.HasPrefix(blocks[3], "best\n"), out)
}

// TestNewRunFunc_HostSpellings ranks one host spelled two ways by two
// cases as one site.
func TestNewRunFunc_HostSpellings(t *testing.T) {
	t.Setenv("SPOOFDPI_CONFIG", filepath.Join(t.TempDir(), "nonexistent.toml"))
	runCases := NewRunFunc(binary(fakeSpoofdpi(t)))
	rule := `match.domains=["a.test"], tls-split-disorder=true`

	var stdout, stderr bytes.Buffer
	err := runCases(context.Background(), nil, []Case{
		{Rule: rule, Targets: []Target{{Host: "A.test", Port: 443, HTTPS: true}}},
		{Rule: rule, Targets: []Target{{Host: "a.test", Port: 443, HTTPS: true}}},
	}, &stdout, &stderr)
	require.NoError(t, err, stderr.String())

	_, best, ok := strings.Cut(stdout.String(), "best\n")
	require.True(t, ok, stdout.String())
	assert.Equal(t, "  A.test  https  none\n", best,
		"one row, under the spelling that came first")
}

func TestNewRunFunc_Errors(t *testing.T) {
	t.Setenv("SPOOFDPI_CONFIG", filepath.Join(t.TempDir(), "nonexistent.toml"))
	rule := `match.domains=["a.test"], tls-split-disorder=true`
	https := []Target{{Host: "a.test", Port: 443, HTTPS: true}}
	tcs := []struct {
		name       string
		executable func() (string, error)
		cases      []Case
		wantErr    string
	}{
		{
			name:    "no cases",
			wantErr: "no cases to test",
		},
		{
			name: "case without targets",
			cases: []Case{
				{Rule: rule, Targets: https},
				{Rule: rule, Targets: []Target{}},
			},
			wantErr: "case 2: no targets to test",
		},
		{
			name: "target trying no protocol",
			cases: []Case{
				{Rule: rule, Targets: []Target{{Host: "a.test", Port: 8443}}},
			},
			wantErr: `case 1: target "a.test:8443" tries neither HTTPS nor QUIC`,
		},
		{
			name: "target twice",
			cases: []Case{{Rule: rule, Targets: []Target{
				{Host: "a.test", Port: 443, HTTPS: true},
				{Host: "A.test", Port: 443, QUIC: true},
			}}},
			wantErr: `case 1: target "A.test" is given twice`,
		},
		{
			name: "bad target",
			cases: []Case{
				{Rule: rule, Targets: []Target{{Host: "a.test", Port: 0, HTTPS: true}}},
			},
			wantErr: `case 1: target: "a.test:0": the port must be from 1 to 65535`,
		},
		{
			name: "rule without match",
			cases: []Case{
				{Rule: rule, Targets: https},
				{Rule: "tls-split-disorder=true", Targets: https},
			},
			wantErr: "--desync-rule[1]: rule must have match attribute",
		},
		{
			name: "no executable",
			executable: func() (string, error) {
				return "", errors.New("not found")
			},
			cases:   []Case{{Rule: rule, Targets: https}},
			wantErr: "find the spoofdpi executable: not found",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			executable := tc.executable
			if executable == nil {
				executable = binary("/nonexistent/spoofdpi")
			}
			runCases := NewRunFunc(executable)

			var stdout, stderr bytes.Buffer
			err := runCases(context.Background(), nil, tc.cases, &stdout, &stderr)
			assert.EqualError(t, err, tc.wantErr)
			assert.Empty(t, stdout.String())
			assert.Empty(t, stderr.String(), "no case runs")
		})
	}
}

func TestCaseTargets(t *testing.T) {
	got, err := caseTargets([]Target{
		{Host: "a.test", Port: 443, HTTPS: true},
		{Host: "::1", Port: 8443, QUIC: true},
		{Host: "192.0.2.1", Port: 443, HTTPS: true, QUIC: true},
	})
	require.NoError(t, err)
	assert.Equal(t, []target{
		{site: at("a.test"), https: true},
		{site: site{host: "::1", port: 8443}, quic: true},
		{site: at("192.0.2.1"), https: true, quic: true},
	}, got)
}

func TestUnionTargets(t *testing.T) {
	got := unionTargets([]testCase{
		{targets: []target{
			{site: at("b.test"), https: true},
			{site: at("a.test"), quic: true},
		}},
		{targets: []target{
			{site: at("c.test"), quic: true},
			{site: at("A.test"), https: true},
			{site: at("b.test"), https: true},
		}},
	})
	assert.Equal(t, []target{
		{site: at("b.test"), https: true},
		{site: at("a.test"), https: true, quic: true},
		{site: at("c.test"), quic: true},
	}, got, "each site once, in the order it first appears, with the protocols ORed")
	assert.Empty(t, unionTargets(nil))
}
