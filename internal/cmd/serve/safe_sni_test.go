package serve

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/urfave/cli/v3"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/measure"
)

// defaultSafeSNI is the safe-sni that the user leaves unset.
var defaultSafeSNI = config.DefaultConfig().Desync.SafeSNI

// loadConfig loads the config that the TOML toml and the flags args give,
// as the server command does. Like config.CreateCommand, it sets cli's help
// flag and template, so its tests do not run in parallel.
func loadConfig(t *testing.T, toml string, args ...string) *config.Config {
	t.Helper()
	helpFlag, helpTemplate := cli.HelpFlag, cli.RootCommandHelpTemplate
	t.Cleanup(
		func() { cli.HelpFlag, cli.RootCommandHelpTemplate = helpFlag, helpTemplate },
	)

	path := filepath.Join(t.TempDir(), "spoofdpi.toml")
	require.NoError(t, os.WriteFile(path, []byte(toml), 0o644))
	var cfg *config.Config
	cmd := config.CreateCommand(
		func(_ context.Context, _ string, c *config.Config) error {
			cfg = c
			return nil
		},
		"", "", "",
	)
	require.NoError(t,
		cmd.Run(t.Context(), append([]string{"spoofdpi", "--config", path}, args...)))
	return cfg
}

// safeSNITestTOML sends TLS preflight fakes, with a rule that inherits the
// safe-sni and a rule that sets "rule.test".
const safeSNITestTOML = `
[desync.tls]
fake-preflight = 1

[[rules]]
name = "inherits"
match = { domains = ["a.test"] }

[[rules]]
name = "own"
match = { domains = ["b.test"] }
desync.safe-sni = "rule.test"
`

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
		assert.Equal(t, "user.test", cfg.Rules[0].Config.Desync.SafeSNI)
		assert.Equal(t, "rule.test", cfg.Rules[1].Config.Desync.SafeSNI)
		assert.Contains(t, buf.String(), `"name":"user.test","source":"set"`)
	})

	t.Run("keeps the user's default value", func(t *testing.T) {
		var buf bytes.Buffer
		cfg := loadConfig(t, safeSNITestTOML, "--desync-safe-sni", defaultSafeSNI)

		require.NoError(t, pickSafeSNI(t.Context(), zerolog.New(&buf), cfg, unusedFind(t)))

		assert.Equal(t, defaultSafeSNI, cfg.Rules[0].Config.Desync.SafeSNI)
		assert.Contains(t, buf.String(), `"source":"set"`)
	})

	t.Run("sets the found name where it is not set", func(t *testing.T) {
		var buf bytes.Buffer
		cfg := loadConfig(t, safeSNITestTOML)
		find := func(context.Context) (string, error) { return "found.test", nil }

		require.NoError(t, pickSafeSNI(t.Context(), zerolog.New(&buf), cfg, find))

		assert.Equal(t, "found.test", cfg.Desync.SafeSNI)
		assert.Equal(t, "found.test", cfg.Rules[0].Config.Desync.SafeSNI)
		assert.Equal(t, "rule.test", cfg.Rules[1].Config.Desync.SafeSNI)
		assert.Contains(t, buf.String(), `"name":"found.test","source":"found"`)
	})

	t.Run("keeps the default with a warning when none is found", func(t *testing.T) {
		var buf bytes.Buffer
		cfg := loadConfig(t, safeSNITestTOML)
		find := func(context.Context) (string, error) { return "", errors.New("none verified") }

		require.NoError(t, pickSafeSNI(t.Context(), zerolog.New(&buf), cfg, find))

		assert.Equal(t, defaultSafeSNI, cfg.Desync.SafeSNI)
		assert.Equal(t, defaultSafeSNI, cfg.Rules[0].Config.Desync.SafeSNI)
		assert.Equal(t, "rule.test", cfg.Rules[1].Config.Desync.SafeSNI)
		assert.Contains(t, buf.String(), `"level":"warn","error":"none verified"`)
	})

	t.Run("keeps the default without a search when no fake uses it", func(t *testing.T) {
		cfg := loadConfig(t, "[[rules]]\nmatch = { domains = [\"a.test\"] }\n")
		require.False(t, cfg.NeedsPickedSafeSNI())
		var buf bytes.Buffer

		require.NoError(t, pickSafeSNI(t.Context(), zerolog.New(&buf), cfg, unusedFind(t)))

		assert.Equal(t, defaultSafeSNI, cfg.Desync.SafeSNI)
		assert.Equal(t, defaultSafeSNI, cfg.Rules[0].Config.Desync.SafeSNI)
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
