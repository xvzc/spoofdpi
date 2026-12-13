//go:build !darwin && !windows

package netconfig

import (
	"context"

	"github.com/rs/zerolog"
)

// setupSystemProxy returns no jobs on platforms without system proxy support.
func setupSystemProxy(
	_ context.Context,
	_ zerolog.Logger,
	_ string,
) ([]NetworkJob, error) {
	return nil, nil
}

// CleanSystemProxyLeftovers does nothing on platforms without system proxy
// support.
func CleanSystemProxyLeftovers(zerolog.Logger) {}

// checkSystemProxyLeftoversAfterReset does nothing on platforms without
// system proxy support.
func checkSystemProxyLeftoversAfterReset(zerolog.Logger) {}
