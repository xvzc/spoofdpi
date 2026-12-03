package livetest

import (
	"bytes"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseAdds(t *testing.T) {
	tcs := []struct {
		name   string
		values []string
		want   []testCase
	}{
		{
			name: "label and args",
			values: []string{
				"label:stutter, --desync-tls-fake-stutter 1  --desync-tls-fake-seq-offset -10",
			},
			want: []testCase{{label: "stutter", args: []string{
				"--desync-tls-fake-stutter", "1", "--desync-tls-fake-seq-offset", "-10",
			}}},
		},
		{
			name:   "label without args",
			values: []string{"label:plain"},
			want:   []testCase{{label: "plain", args: []string{}}},
		},
		{
			name:   "commas after the first are kept",
			values: []string{"label:pkt, --desync-tls-fake-preflight-data 0x16,0x03"},
			want: []testCase{{label: "pkt", args: []string{
				"--desync-tls-fake-preflight-data", "0x16,0x03",
			}}},
		},
		{
			name:   "args without a label keep their commas",
			values: []string{"--desync-tls-fake-preflight-data 0x16,0x03"},
			want: []testCase{{label: "add-1", args: []string{
				"--desync-tls-fake-preflight-data", "0x16,0x03",
			}}},
		},
		{
			name: "automatic labels count every --add",
			values: []string{
				"--desync-tls-fake-stutter 1",
				"label:named, --desync-tls-disorder",
				"--desync-tls-fake-preflight 2",
			},
			want: []testCase{
				{label: "add-1", args: []string{"--desync-tls-fake-stutter", "1"}},
				{label: "named", args: []string{"--desync-tls-disorder"}},
				{label: "add-3", args: []string{"--desync-tls-fake-preflight", "2"}},
			},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseAdds(tc.values, newArgFilter(testCaseFlags))
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestParseAdds_Errors(t *testing.T) {
	tcs := []struct {
		name    string
		values  []string
		wantErr string
	}{
		{
			name:    "reserved label",
			values:  []string{"label:config, --x"},
			wantErr: "reserved",
		},
		{name: "empty label", values: []string{"label:, --x"}, wantErr: "label must be"},
		{
			name:    "label with space",
			values:  []string{"label:a b, --x"},
			wantErr: "label must be",
		},
		{
			name:    "label with slash",
			values:  []string{"label:../x, --x"},
			wantErr: "label must be",
		},
		{
			name:    "duplicate label",
			values:  []string{"label:x, --a", "label:x, --b"},
			wantErr: "duplicate label",
		},
		{
			name:    "label taken by an automatic one",
			values:  []string{"--a", "label:add-1, --b"},
			wantErr: "duplicate label",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseAdds(tc.values, newArgFilter(testCaseFlags))
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}
}

func TestSpoofdpiArgs(t *testing.T) {
	opts := Options{Mode: "http", Listen: "127.0.0.1:18080"}
	common := []string{
		"serve", "--no-tui", "--log-level", "debug", "--app-mode", "http",
		"--listen-addr", "127.0.0.1:18080", "--auto-configure-network=false",
	}
	added := testCase{label: "x", args: []string{"--desync-tls-fake-stutter", "1"}}
	baseline := testCase{label: baselineLabel, baseline: true}

	assert.Equal(t,
		append(append([]string{}, common...), "--clean", "--desync-tls-fake-stutter", "1"),
		spoofdpiArgs(opts, added))
	assert.Equal(
		t,
		common,
		spoofdpiArgs(opts, baseline),
		"baseline loads the user's config",
	)

	opts.Config = "my.toml"
	assert.Equal(
		t,
		append(
			append([]string{}, common...),
			"--config",
			"my.toml",
			"--desync-tls-fake-stutter",
			"1",
		),
		spoofdpiArgs(opts, added),
	)
	assert.Equal(t,
		append(append([]string{}, common...), "--config", "my.toml"),
		spoofdpiArgs(opts, baseline))
}

func TestScanLog(t *testing.T) {
	in := strings.Join([]string{
		"\x1b[32mINF\x1b[0m spoofdpi; version=dev",
		"INF 2026-01-01T00:00:00Z abc \x1b[1mloaded config file;\x1b[0m " +
			"\x1b[36mdir=\x1b[0m/home/u/.config/spoofdpi/spoofdpi.toml",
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
	assert.True(t, stats.configKnown)
	assert.Equal(t, "/home/u/.config/spoofdpi/spoofdpi.toml", stats.config)
	assert.True(
		t,
		strings.HasPrefix(out.String(), "INF spoofdpi; version=dev\n"),
		"color codes stripped",
	)
}

func TestConfigFromLine(t *testing.T) {
	path, ok := configFromLine("WRN 2026 abc config file not found;")
	assert.True(t, ok)
	assert.Empty(t, path)

	path, ok = configFromLine(
		"INF 2026 abc loaded config file; dir=/etc/spoofdpi.toml",
	)
	assert.True(t, ok)
	assert.Equal(t, "/etc/spoofdpi.toml", path)

	path, ok = configFromLine(
		`INF 2026 abc loaded config file; dir="/home/u/my dir/설정.toml"`,
	)
	assert.True(t, ok)
	assert.Equal(t, "/home/u/my dir/설정.toml", path, "quoted values are unquoted")

	_, ok = configFromLine("INF 2026 abc server started on 127.0.0.1:1")
	assert.False(t, ok)
}
