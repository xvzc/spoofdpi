package serve

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/measure"
)

// defaultSafeSNI is the safe-sni that the user leaves unset.
var defaultSafeSNI = config.DefaultConfig().Desync.SafeSNI

// safeSNITestTOML sends TLS preflight fakes, with a rule that inherits the
// safe-sni and a rule that sets "rule.test".
const safeSNITestTOML = `
[desync]
tls-fake-preflight = 1

[[desync.rules]]
name = "inherits"
match = { domains = ["a.test"] }
tls-split-disorder = true

[[desync.rules]]
name = "own"
match = { domains = ["b.test"] }
safe-sni = "rule.test"
`

// ruleSafeSNI returns the safe-sni of the flows that the tls rule i of cfg
// alone matches.
func ruleSafeSNI(cfg *config.Config, i int) string {
	merged, _ := config.TLSRuleOptions.Merge(
		&cfg.Desync, []*config.Rule[config.DesyncOptions]{&cfg.Rules.TLS[i]},
	)
	return merged.SafeSNI
}

// unusedFind fails the test if pickSafeSNI searches.
func unusedFind(t *testing.T) func(context.Context) (string, error) {
	return func(context.Context) (string, error) {
		t.Error("find must not be called")
		return "", errors.New("unexpected")
	}
}

func TestPickSafeSNI(t *testing.T) {
	// The default is kept when no candidate verifies, so searching for it
	// would be of no use.
	require.NotContains(t, measure.SafeSNICandidates, defaultSafeSNI)

	t.Run("keeps a safe-sni the user set", func(t *testing.T) {
		var buf bytes.Buffer
		cfg := loadConfig(t, safeSNITestTOML, "--desync-safe-sni", "user.test")

		require.NoError(t, pickSafeSNI(t.Context(), zerolog.New(&buf), cfg, unusedFind(t)))

		assert.Equal(t, "user.test", cfg.Desync.SafeSNI)
		assert.Equal(t, "user.test", ruleSafeSNI(cfg, 0))
		assert.Equal(t, "rule.test", ruleSafeSNI(cfg, 1))
		assert.Contains(t, buf.String(), `"name":"user.test","source":"set"`)
	})

	t.Run("keeps the user's default value", func(t *testing.T) {
		var buf bytes.Buffer
		cfg := loadConfig(t, safeSNITestTOML, "--desync-safe-sni", defaultSafeSNI)

		require.NoError(t, pickSafeSNI(t.Context(), zerolog.New(&buf), cfg, unusedFind(t)))

		assert.Equal(t, defaultSafeSNI, ruleSafeSNI(cfg, 0))
		assert.Contains(t, buf.String(), `"source":"set"`)
	})

	t.Run("sets the found name where it is not set", func(t *testing.T) {
		var buf bytes.Buffer
		cfg := loadConfig(t, safeSNITestTOML)
		find := func(context.Context) (string, error) { return "found.test", nil }

		require.NoError(t, pickSafeSNI(t.Context(), zerolog.New(&buf), cfg, find))

		assert.Equal(t, "found.test", cfg.Desync.SafeSNI)
		assert.Equal(t, "found.test", ruleSafeSNI(cfg, 0))
		assert.Equal(t, "rule.test", ruleSafeSNI(cfg, 1))
		assert.Contains(t, buf.String(), `"name":"found.test","source":"found"`)
	})

	t.Run("keeps the default with a warning when none is found", func(t *testing.T) {
		var buf bytes.Buffer
		cfg := loadConfig(t, safeSNITestTOML)
		find := func(context.Context) (string, error) { return "", errors.New("none verified") }

		require.NoError(t, pickSafeSNI(t.Context(), zerolog.New(&buf), cfg, find))

		assert.Equal(t, defaultSafeSNI, cfg.Desync.SafeSNI)
		assert.Equal(t, defaultSafeSNI, ruleSafeSNI(cfg, 0))
		assert.Equal(t, "rule.test", ruleSafeSNI(cfg, 1))
		assert.Contains(t, buf.String(), `"level":"warn","error":"none verified"`)
	})

	t.Run("keeps the default without a search when no fake uses it", func(t *testing.T) {
		cfg := loadConfig(
			t,
			"[[desync.rules]]\nmatch = { domains = [\"a.test\"] }\ntls-split-disorder = true\n",
		)
		require.False(t, cfg.NeedsPickedSafeSNI())
		var buf bytes.Buffer

		require.NoError(t, pickSafeSNI(t.Context(), zerolog.New(&buf), cfg, unusedFind(t)))

		assert.Equal(t, defaultSafeSNI, cfg.Desync.SafeSNI)
		assert.Equal(t, defaultSafeSNI, ruleSafeSNI(cfg, 0))
		assert.Contains(t, buf.String(),
			`"level":"debug","name":"`+defaultSafeSNI+`","source":"default"`)
	})

	t.Run("aborts when ctx ends during the search", func(t *testing.T) {
		// A signal cancels the context of runApp with a cause, as this does.
		ctx, cancel := context.WithCancelCause(t.Context())
		cfg := loadConfig(t, safeSNITestTOML)
		find := func(ctx context.Context) (string, error) {
			cancel(errors.New("interrupt signal received"))
			<-ctx.Done()
			return "", ctx.Err()
		}

		err := pickSafeSNI(ctx, zerolog.Nop(), cfg, find)

		assert.ErrorIs(t, err, context.Canceled)
		assert.Equal(t, defaultSafeSNI, cfg.Desync.SafeSNI)
	})
}
