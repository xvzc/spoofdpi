package livetest

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
)

func TestSpoofdpiArgs(t *testing.T) {
	opts := Options{
		listen: "127.0.0.1:18080",
		CommonArgs: []string{
			"--dns-mode=https",
			`--dns-rule=match.domains=["a.test"], mode="system"`,
			`--conn-rule=match.domains=["a.test"], tcp-timeout=1000`,
		},
	}
	fixed := []string{
		"serve", "--no-tui", "--log-level", "debug", "--app-mode", "socks5",
		"--listen-addr", "127.0.0.1:18080", "--auto-configure-network=false", "--clean",
	}
	rule := `match.domains=["a.test"], tls-split-disorder=true`

	assert.Equal(t, append(append([]string{}, fixed...), opts.CommonArgs...),
		spoofdpiArgs(opts, testCase{id: baselineID}),
		"the baseline runs with --clean and the common options, and no --desync-rule")
	assert.Equal(t,
		append(append(append([]string{}, fixed...), opts.CommonArgs...),
			"--desync-rule="+rule),
		spoofdpiArgs(opts, testCase{id: "2", rule: rule}),
		"a case runs with its own rule last")

	opts.CommonArgs = nil
	assert.Equal(t, fixed, spoofdpiArgs(opts, testCase{id: baselineID}))
}

// TestSpoofdpiArgs_ServerParses parses the command lines of cases with
// common options with the server's own parser.
func TestSpoofdpiArgs_ServerParses(t *testing.T) {
	t.Setenv("SPOOFDPI_CONFIG", filepath.Join(t.TempDir(), "nonexistent.toml"))
	opts := Options{
		listen: "127.0.0.1:18080",
		CommonArgs: []string{
			"--dns-mode=https",
			"--desync-fake-ttl-offset=-2",
			`--dns-rule=match.domains=["a.test"], mode="system"`,
		},
	}
	parse := func(t *testing.T, c testCase) *config.Config {
		t.Helper()
		args := spoofdpiArgs(opts, c)
		require.Equal(t, "serve", args[0])
		cfg, err := config.LoadArgs(context.Background(), args[1:])
		require.NoError(t, err, "%q", args)
		return cfg
	}

	cfg := parse(t, testCase{id: baselineID})
	assert.Equal(t, int8(-2), cfg.Desync.FakeTTLOffset)
	assert.Equal(t, config.DNSModeHTTPS, cfg.DNS.Mode)
	assert.Len(t, cfg.Rules.DNS, 1)
	assert.Empty(t, cfg.Rules.TLS)

	cfg = parse(t, testCase{
		id: "1", rule: `name="x", match.domains=["a.test"], tls-split-disorder=true`,
	})
	require.Len(t, cfg.Rules.TLS, 1)
	assert.Equal(t, "x", cfg.Rules.TLS[0].Name)
	assert.Equal(t, "--desync-rule[0]", cfg.Rules.TLS[0].Origin)
	assert.Equal(t, int8(-2), cfg.Desync.FakeTTLOffset, "the common options stay")
	assert.Len(t, cfg.Rules.DNS, 1)
}

func TestRuleNames(t *testing.T) {
	t.Setenv("SPOOFDPI_CONFIG", filepath.Join(t.TempDir(), "nonexistent.toml"))
	names, err := ruleNames(context.Background(), []string{"--dns-mode=https"}, []string{
		`name="ru", match.domains=["a.test"], tls-split-disorder=true`,
		`match.domains=["a.test"], quic-fake-preflight=2`,
		`name="udp", match.cidrs=["192.0.2.0/24"], udp-fake-preflight=1`,
		`name="ttl", match.domains=["a.test"], fake-ttl-offset=-1`,
	})
	require.NoError(t, err)
	assert.Equal(t, []string{"ru", "", "udp", "ttl"}, names,
		"the name of each rule, whatever kind of flow it is for")

	names, err = ruleNames(context.Background(), nil, nil)
	require.NoError(t, err)
	assert.Empty(t, names)

	_, err = ruleNames(context.Background(), nil, []string{
		`match.domains=["a.test"], tls-split-disorder=true`,
		`tls-split-disorder=true`,
	})
	assert.EqualError(t, err, "--desync-rule[1]: rule must have match attribute",
		"the error names the rule as the server does")
}

// TestRunCase tries each target over the protocols it names only.
func TestRunCase(t *testing.T) {
	server := &fakeSOCKS5{answer: func(_ int, p []byte) [][]byte {
		return [][]byte{quicServerInitial(t, p)}
	}}
	opts := testOptions(fakeSpoofdpi(t), server.start(t))
	opts.Repeat = 1

	results, err := runCase(context.Background(), opts, testCase{
		id: "1", name: "ru", rule: testRule,
		targets: []target{
			{site: at("https.test"), https: true},
			{site: at("quic.test"), quic: true},
			{site: site{host: "both.test", port: 8443}, https: true, quic: true},
		},
	})
	require.NoError(t, err)
	ok := tallyOf(codeOK)
	assert.Equal(t, []result{
		{caseID: "1", caseName: "ru", site: at("https.test"), https: ok, warns: 1},
		{caseID: "1", caseName: "ru", site: at("quic.test"), quic: ok, warns: 1},
		{
			caseID: "1", caseName: "ru", site: site{host: "both.test", port: 8443},
			https: ok, quic: ok, warns: 1,
		},
	}, results)
	server.mu.Lock()
	defer server.mu.Unlock()
	assert.ElementsMatch(t, []string{"quic.test:443", "both.test:8443"}, server.dests,
		"only the targets with QUIC are checked over QUIC")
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
