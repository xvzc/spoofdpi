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

// safeSNITestConfig returns a config that sends TLS preflight fakes, whose safe-sni
// is base, with a rule that inherits it and a rule that sets "rule.test".
func safeSNITestConfig(base string) *config.Config {
	cfg := config.DefaultConfig()
	cfg.Desync.TLS.FakePreflight = 1
	cfg.Desync.SafeSNI = base
	cfg.Rules = []config.Rule{
		{Name: "inherits", Config: cfg.RuntimeConfig},
		{Name: "own", Config: cfg.RuntimeConfig},
	}
	cfg.Rules[1].Config.Desync.SafeSNI = "rule.test"
	return cfg
}

// unusedFind fails the test if pickSafeSNI searches.
func unusedFind(t *testing.T) func(context.Context) (string, error) {
	return func(context.Context) (string, error) {
		t.Error("find must not be called")
		return "", errors.New("unexpected")
	}
}

func TestPickSafeSNI(t *testing.T) {
	t.Parallel()

	t.Run("keeps a safe-sni the user set", func(t *testing.T) {
		t.Parallel()
		var buf bytes.Buffer
		cfg := safeSNITestConfig("user.test")
		cfg.Rules[0].Config.Desync.SafeSNI = "user.test"

		require.NoError(t, pickSafeSNI(t.Context(), zerolog.New(&buf), cfg, unusedFind(t)))

		assert.Equal(t, "user.test", cfg.Desync.SafeSNI)
		assert.Equal(t, "user.test", cfg.Rules[0].Config.Desync.SafeSNI)
		assert.Equal(t, "rule.test", cfg.Rules[1].Config.Desync.SafeSNI)
		assert.Contains(t, buf.String(), `"name":"user.test","source":"set"`)
	})

	t.Run("sets the found name where it is inherited", func(t *testing.T) {
		t.Parallel()
		var buf bytes.Buffer
		cfg := safeSNITestConfig("")
		find := func(context.Context) (string, error) { return "found.test", nil }

		require.NoError(t, pickSafeSNI(t.Context(), zerolog.New(&buf), cfg, find))

		assert.Equal(t, "found.test", cfg.Desync.SafeSNI)
		assert.Equal(t, "found.test", cfg.Rules[0].Config.Desync.SafeSNI)
		assert.Equal(t, "rule.test", cfg.Rules[1].Config.Desync.SafeSNI)
		assert.Contains(t, buf.String(), `"name":"found.test","source":"found"`)
	})

	t.Run("falls back with a warning when none is found", func(t *testing.T) {
		t.Parallel()
		var buf bytes.Buffer
		cfg := safeSNITestConfig("")
		find := func(context.Context) (string, error) { return "", errors.New("none verified") }

		require.NoError(t, pickSafeSNI(t.Context(), zerolog.New(&buf), cfg, find))

		assert.Equal(t, measure.FallbackSafeSNI, cfg.Desync.SafeSNI)
		assert.Equal(t, measure.FallbackSafeSNI, cfg.Rules[0].Config.Desync.SafeSNI)
		assert.Equal(t, "rule.test", cfg.Rules[1].Config.Desync.SafeSNI)
		assert.Contains(t, buf.String(), `"level":"warn","error":"none verified"`)
	})

	t.Run("fills the fallback without a search when no fake uses it", func(t *testing.T) {
		t.Parallel()
		cfg := config.DefaultConfig()
		cfg.Rules = []config.Rule{{Name: "inherits", Config: cfg.RuntimeConfig}}
		require.False(t, cfg.NeedsPickedSafeSNI())
		var buf bytes.Buffer

		require.NoError(t, pickSafeSNI(t.Context(), zerolog.New(&buf), cfg, unusedFind(t)))

		assert.Equal(t, measure.FallbackSafeSNI, cfg.Desync.SafeSNI)
		assert.Equal(t, measure.FallbackSafeSNI, cfg.Rules[0].Config.Desync.SafeSNI)
		assert.Contains(t, buf.String(),
			`"level":"debug","name":"`+measure.FallbackSafeSNI+`","source":"fallback"`)
	})

	t.Run("aborts when ctx ends during the search", func(t *testing.T) {
		t.Parallel()
		// A signal cancels the context of runApp with a cause, as this does.
		ctx, cancel := context.WithCancelCause(t.Context())
		cfg := safeSNITestConfig("")
		find := func(ctx context.Context) (string, error) {
			cancel(errors.New("interrupt signal received"))
			<-ctx.Done()
			return "", ctx.Err()
		}

		err := pickSafeSNI(ctx, zerolog.Nop(), cfg, find)

		assert.ErrorIs(t, err, context.Canceled)
		assert.Empty(t, cfg.Desync.SafeSNI)
	})
}
