package serve

import (
	"context"
	"fmt"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/measure"
)

// findSafeSNI searches the built-in candidates for a name that verifies.
func findSafeSNI(ctx context.Context) (string, error) {
	return measure.FindSafeSNI(ctx, measure.SafeSNICandidates, measure.SafeSNITimeout)
}

// pickSafeSNI sets the safe-sni that the user left unset to the name that
// find returns, when cfg.NeedsPickedSafeSNI. A safe-sni the user set is
// kept, and so is the default when no search is needed or find fails. It
// returns an error, which wraps ctx.Err, only when ctx ends during the
// search.
func pickSafeSNI(
	ctx context.Context,
	logger zerolog.Logger,
	cfg *config.Config,
	find func(ctx context.Context) (string, error),
) error {
	if cfg.IsSet("desync.safe-sni") {
		logger.Info().
			Str("name", cfg.Desync.SafeSNI).
			Str("source", "set").
			Msg("safe-sni")
		return nil
	}

	if !cfg.NeedsPickedSafeSNI() {
		logger.Debug().
			Str("name", cfg.Desync.SafeSNI).
			Str("source", "default").
			Msg("safe-sni")
		return nil
	}

	name, err := find(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("pick safe-sni: %w", ctx.Err())
		}
		logger.Warn().
			Err(err).
			Str("name", cfg.Desync.SafeSNI).
			Msg("no safe-sni candidate verified; keeping the default")
		return nil
	}

	logger.Info().Str("name", name).Str("source", "found").Msg("safe-sni")
	cfg.SetSafeSNI(name)
	return nil
}
