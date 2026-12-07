package livetest

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// testServerFlags mirror the kinds of flags the server command has; the
// real list is checked in command_test.go.
var testServerFlags = []ServerFlag{
	{Names: []string{"desync-tls-fake-stutter"}, TakesValue: true},
	{Names: []string{"desync-tls-fake-seq-offset"}, TakesValue: true},
	{Names: []string{"desync-tls-fake-ack-offset"}, TakesValue: true},
	{Names: []string{"desync-tls-fake-preflight-data"}, TakesValue: true},
	{Names: []string{"desync-tls-fake-preflight"}, TakesValue: true},
	{Names: []string{"desync-tls-split-disorder"}},
	{Names: []string{"extra-flag"}},
	{Names: []string{"no-tui"}},
	{Names: []string{"app-mode"}, TakesValue: true},
	{Names: []string{"listen-addr"}, TakesValue: true},
	{Names: []string{"log-level"}, TakesValue: true},
	{Names: []string{"clean"}},
	{Names: []string{"config", "c"}, TakesValue: true},
	{Names: []string{"auto-configure-network"}},
	{Names: []string{"version", "v"}},
	{Names: []string{"help", "h"}},
}

func TestSplitServerFlags(t *testing.T) {
	names := func(flags []ServerFlag) []string {
		var out []string
		for _, f := range flags {
			out = append(out, f.Names[0])
		}
		return out
	}
	assert.Equal(t, []string{
		"desync-tls-fake-stutter",
		"desync-tls-fake-seq-offset",
		"desync-tls-fake-ack-offset",
		"desync-tls-fake-preflight-data",
		"desync-tls-fake-preflight",
		"desync-tls-split-disorder",
		"extra-flag",
	}, names(testCaseFlags.Allowed))
	assert.Equal(t, []string{
		"no-tui", "app-mode", "listen-addr", "log-level", "clean", "config",
		"auto-configure-network", "version", "help",
	}, names(testCaseFlags.Reserved))
}

func TestArgFilter(t *testing.T) {
	tcs := []struct {
		name        string
		args        []string
		wantKept    []string
		wantIgnored []string
	}{
		{
			name: "allowed flags and values are kept",
			args: []string{
				"--desync-tls-fake-stutter",
				"1",
				"--desync-tls-split-disorder",
			},
			wantKept: []string{
				"--desync-tls-fake-stutter",
				"1",
				"--desync-tls-split-disorder",
			},
		},
		{
			name: "a value that starts with '-' is kept",
			args: []string{
				"--desync-tls-fake-seq-offset",
				"-10",
				"--desync-tls-fake-ack-offset",
				"-1073741824",
			},
			wantKept: []string{
				"--desync-tls-fake-seq-offset",
				"-10",
				"--desync-tls-fake-ack-offset",
				"-1073741824",
			},
		},
		{
			name: "single dash and =v forms of allowed flags are kept",
			args: []string{
				"-desync-tls-fake-stutter=1",
				"-desync-tls-split-disorder",
				"--desync-tls-fake-preflight=2",
			},
			wantKept: []string{
				"-desync-tls-fake-stutter=1",
				"-desync-tls-split-disorder",
				"--desync-tls-fake-preflight=2",
			},
		},
		{
			name:     "commas in a value are kept",
			args:     []string{"--desync-tls-fake-preflight-data", "0x16,0x03"},
			wantKept: []string{"--desync-tls-fake-preflight-data", "0x16,0x03"},
		},
		{
			name: "a bool flag does not take the next argument",
			args: []string{
				"--desync-tls-split-disorder",
				"true",
				"--desync-tls-fake-stutter",
				"1",
			},
			wantKept: []string{
				"--desync-tls-split-disorder",
				"--desync-tls-fake-stutter",
				"1",
			},
			wantIgnored: []string{"argument true"},
		},
		{
			name: "arguments that are not values are dropped",
			args: []string{
				"help",
				"--desync-tls-split-disorder",
				"-",
				"-5",
				"--desync-tls-fake-stutter",
				"1",
				"--desync-tls-fake-preflight=2",
			},
			wantKept: []string{
				"--desync-tls-split-disorder",
				"--desync-tls-fake-stutter",
				"1",
				"--desync-tls-fake-preflight=2",
			},
			wantIgnored: []string{"argument help", "argument -", "argument -5"},
		},
		{
			name:     "flags without a case value are kept",
			args:     []string{"--extra-flag"},
			wantKept: []string{"--extra-flag"},
		},
		{
			name:     "unknown flags are dropped without their value",
			args:     []string{"--tsl-fake-stutter", "1", "--nope=2"},
			wantKept: []string{},
			wantIgnored: []string{
				"unknown flag --tsl-fake-stutter", "argument 1", "unknown flag --nope=2",
			},
		},
		{
			name:        "an unknown flag and its would-be value are both dropped",
			args:        []string{"--tsl-x", "help", "--desync-tls-split-disorder"},
			wantKept:    []string{"--desync-tls-split-disorder"},
			wantIgnored: []string{"unknown flag --tsl-x", "argument help"},
		},
		{
			name:        "-- is an unknown flag",
			args:        []string{"--", "--desync-tls-split-disorder"},
			wantKept:    []string{"--desync-tls-split-disorder"},
			wantIgnored: []string{"unknown flag --"},
		},
		{
			name:        "a reserved flag at the end has no value to drop",
			args:        []string{"--desync-tls-split-disorder", "--config"},
			wantKept:    []string{"--desync-tls-split-disorder"},
			wantIgnored: []string{"--config (set by livetest)"},
		},
	}
	filter := newArgFilter(testCaseFlags)
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			kept, ignored := filter.filter(tc.args)
			assert.Equal(t, tc.wantKept, kept)
			assert.Equal(t, tc.wantIgnored, ignored)
		})
	}
}

func TestArgFilter_ReservedFlags(t *testing.T) {
	tcs := []struct {
		args        []string
		wantIgnored string
	}{
		{[]string{"--config", "F"}, "--config F (set by livetest)"},
		{[]string{"-c", "F"}, "-c F (set by livetest)"},
		{[]string{"--config=F"}, "--config=F (set by livetest)"},
		{[]string{"-config", "F"}, "-config F (set by livetest)"},
		{[]string{"-c=F"}, "-c=F (set by livetest)"},
		{[]string{"--log-level", "debug"}, "--log-level debug (set by livetest)"},
		{[]string{"--log-level=info"}, "--log-level=info (set by livetest)"},
		{[]string{"--app-mode", "socks5"}, "--app-mode socks5 (set by livetest)"},
		{[]string{"-app-mode=socks5"}, "-app-mode=socks5 (set by livetest)"},
		{
			[]string{"--listen-addr", "127.0.0.1:1"},
			"--listen-addr 127.0.0.1:1 (set by livetest)",
		},
		{[]string{"--no-tui"}, "--no-tui (set by livetest)"},
		{[]string{"-no-tui=false"}, "-no-tui=false (set by livetest)"},
		{[]string{"--clean"}, "--clean (set by livetest)"},
		{
			[]string{"--auto-configure-network=true"},
			"--auto-configure-network=true (set by livetest)",
		},
		{[]string{"-auto-configure-network"}, "-auto-configure-network (set by livetest)"},
		{[]string{"-v"}, "-v (a case runs the server)"},
		{[]string{"--version"}, "--version (a case runs the server)"},
		{[]string{"--help"}, "--help (a case runs the server)"},
		{[]string{"-h"}, "-h (a case runs the server)"},
	}
	filter := newArgFilter(testCaseFlags)
	for _, tc := range tcs {
		t.Run(tc.wantIgnored, func(t *testing.T) {
			args := append([]string{"--desync-tls-fake-stutter", "1"}, tc.args...)
			args = append(args, "--desync-tls-split-disorder")
			kept, ignored := filter.filter(args)
			assert.Equal(
				t,
				[]string{"--desync-tls-fake-stutter", "1", "--desync-tls-split-disorder"},
				kept,
			)
			assert.Equal(t, []string{tc.wantIgnored}, ignored)
		})
	}
}
