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

// pickSafeSNI fills the safe-sni that cfg leaves to startup. A safe-sni the
// user set is kept. Otherwise, when cfg.NeedsPickedSafeSNI, it is the name
// that find returns, or measure.FallbackSafeSNI when find fails, and else
// measure.FallbackSafeSNI with no search, so nothing reads an empty one. It
// returns an error, which wraps ctx.Err, only when ctx ends during the
// search.
func pickSafeSNI(
	ctx context.Context,
	logger zerolog.Logger,
	cfg *config.Config,
	find func(ctx context.Context) (string, error),
) error {
	if cfg.Desync.SafeSNI != "" {
		logger.Info().
			Str("name", cfg.Desync.SafeSNI).
			Str("source", "set").
			Msg("safe-sni")
		return nil
	}

	if !cfg.NeedsPickedSafeSNI() {
		logger.Debug().
			Str("name", measure.FallbackSafeSNI).
			Str("source", "fallback").
			Msg("safe-sni")
		cfg.SetSafeSNI(measure.FallbackSafeSNI)
		return nil
	}

	name, err := find(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("pick safe-sni: %w", ctx.Err())
		}
		logger.Warn().
			Err(err).
			Str("name", measure.FallbackSafeSNI).
			Msg("no safe-sni candidate verified; using the fallback")
		cfg.SetSafeSNI(measure.FallbackSafeSNI)
		return nil
	}

	logger.Info().Str("name", name).Str("source", "found").Msg("safe-sni")
	cfg.SetSafeSNI(name)
	return nil
}
