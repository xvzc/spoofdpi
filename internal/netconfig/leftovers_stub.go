//go:build !darwin && !linux && !freebsd

package netconfig

import "github.com/rs/zerolog"

// CleanLeftovers does nothing: TUN mode is not supported here.
func CleanLeftovers(zerolog.Logger, CleanupOptions) {}

// checkTUNLeftoversAfterReset does nothing: TUN mode is not supported here.
func checkTUNLeftoversAfterReset(zerolog.Logger) {}
