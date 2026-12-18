//go:build !darwin && !windows

package sysproxy

import (
	"context"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/netconfig"
)

// setupSystemProxy returns no jobs on platforms without system proxy support.
func setupSystemProxy(
	_ context.Context,
	_ zerolog.Logger,
	_ string,
) ([]netconfig.NetworkJob, error) {
	return nil, nil
}

// cleanSystemLeftovers does nothing on platforms without system proxy
// support.
func cleanSystemLeftovers(zerolog.Logger) {}

// checkSystemProxyLeftoversAfterReset does nothing on platforms without
// system proxy support.
func checkSystemProxyLeftoversAfterReset(zerolog.Logger) {}
