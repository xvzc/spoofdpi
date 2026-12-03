package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLegacyDesyncTable(t *testing.T) {
	tls := map[string]any{"disorder": true}
	udp := map[string]any{"skip": true}

	tcs := []struct {
		name      string
		in        map[string]any
		topLevel  bool
		wantOK    bool
		wantTable any
		wantWarns []string
	}{
		{
			name:     "nothing set",
			in:       map[string]any{"dns": map[string]any{}},
			topLevel: true,
		},
		{
			name:      "desync alone is returned as is",
			in:        map[string]any{"desync": map[string]any{"tls": tls}},
			topLevel:  true,
			wantOK:    true,
			wantTable: map[string]any{"tls": tls},
		},
		{
			name:      "desync of the wrong type is passed on",
			in:        map[string]any{"desync": int64(1)},
			topLevel:  true,
			wantOK:    true,
			wantTable: int64(1),
		},
		{
			name:      "https alone, top level",
			in:        map[string]any{"https": tls},
			topLevel:  true,
			wantOK:    true,
			wantTable: map[string]any{"tls": tls},
			wantWarns: []string{"'[https]' is deprecated; rename to '[desync.tls]'"},
		},
		{
			name:      "https alone, rule",
			in:        map[string]any{"https": tls},
			wantOK:    true,
			wantTable: map[string]any{"tls": tls},
			wantWarns: []string{"'https' is deprecated; rename to 'desync.tls'"},
		},
		{
			name:      "udp alone, top level",
			in:        map[string]any{"udp": udp},
			topLevel:  true,
			wantOK:    true,
			wantTable: map[string]any{"udp": udp},
			wantWarns: []string{"'[udp]' is deprecated; rename to '[desync.udp]'"},
		},
		{
			name:      "udp alone, rule",
			in:        map[string]any{"udp": udp},
			wantOK:    true,
			wantTable: map[string]any{"udp": udp},
			wantWarns: []string{"'udp' is deprecated; rename to 'desync.udp'"},
		},
		{
			name: "default-fake-ttl alone",
			in: map[string]any{
				"connection": map[string]any{
					"default-fake-ttl": int64(9),
					"tcp-timeout":      int64(1),
				},
			},
			topLevel:  true,
			wantOK:    true,
			wantTable: map[string]any{"hop-count-default": int64(9)},
			wantWarns: []string{
				"'connection.default-fake-ttl' is deprecated; rename to 'desync.hop-count-default'",
			},
		},
		{
			name: "connection without default-fake-ttl",
			in: map[string]any{
				"connection": map[string]any{"tcp-timeout": int64(1)},
			},
			topLevel: true,
		},
		{
			name:     "connection of the wrong type is left to ConnOptions",
			in:       map[string]any{"connection": int64(1)},
			topLevel: true,
		},
		{
			name: "new names win",
			in: map[string]any{
				"https": map[string]any{"disorder": false},
				"udp":   map[string]any{"skip": false},
				"connection": map[string]any{
					"default-fake-ttl": int64(9),
				},
				"desync": map[string]any{
					"tls":               tls,
					"udp":               udp,
					"hop-count-default": int64(5),
				},
			},
			wantOK: true,
			wantTable: map[string]any{
				"tls":               tls,
				"udp":               udp,
				"hop-count-default": int64(5),
			},
			wantWarns: []string{
				"'https' is ignored because 'desync.tls' is set",
				"'udp' is ignored because 'desync.udp' is set",
				"'connection.default-fake-ttl' is ignored because 'desync.hop-count-default' is set",
			},
		},
		{
			name: "desync without tls does not hide https",
			in: map[string]any{
				"https":  tls,
				"desync": map[string]any{"hop-count-offset": int64(-2)},
			},
			topLevel: true,
			wantOK:   true,
			wantTable: map[string]any{
				"tls":              tls,
				"hop-count-offset": int64(-2),
			},
			wantWarns: []string{"'[https]' is deprecated; rename to '[desync.tls]'"},
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			warnMu.Lock()
			WarnMsgs = nil
			warnMu.Unlock()
			t.Cleanup(func() {
				warnMu.Lock()
				WarnMsgs = nil
				warnMu.Unlock()
			})

			got, ok := legacyDesyncTable(tc.in, tc.topLevel)

			require.Equal(t, tc.wantOK, ok)
			if tc.wantOK {
				assert.Equal(t, tc.wantTable, got)
			}
			assert.ElementsMatch(t, tc.wantWarns, WarnMsgs)
		})
	}

	t.Run("does not modify its input", func(t *testing.T) {
		in := map[string]any{
			"https":      tls,
			"connection": map[string]any{"default-fake-ttl": int64(9)},
			"desync":     map[string]any{"hop-count-offset": int64(-2)},
		}
		want := map[string]any{
			"https":      tls,
			"connection": map[string]any{"default-fake-ttl": int64(9)},
			"desync":     map[string]any{"hop-count-offset": int64(-2)},
		}

		legacyDesyncTable(in, true)

		assert.Equal(t, want, in)
	})
}
