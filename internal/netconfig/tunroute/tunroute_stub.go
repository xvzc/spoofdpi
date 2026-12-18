//go:build !darwin && !linux && !freebsd

package tunroute

import (
	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/netconfig"
)

// deviceName is the name the TUN device would be created with. TUN mode
// is not supported here, so no device is created.
const deviceName = "tun-spoofdpi"

// jobsFor builds no jobs: TUN mode is not supported here.
func (n *TUN) jobsFor(string) ([]netconfig.NetworkJob, error) {
	return nil, nil
}

// TUN is the network configuration of the TUN mode on unsupported
// platforms. It builds no jobs since the
// TUN mode is unsupported there.
type TUN struct {
	dev Device
}

// newSystemTUN returns the TUN network config for TUN mode on unsupported
// platforms, for the TUN server dev. It ignores opts.
func newSystemTUN(
	logger zerolog.Logger,
	dev Device,
	opts Options,
) (*TUN, error) {
	return &TUN{dev: dev}, nil
}

// cleanSystemLeftovers does nothing: TUN mode is not supported here.
func cleanSystemLeftovers(zerolog.Logger, CleanupOptions) {}

// checkTUNLeftoversAfterReset does nothing: TUN mode is not supported here.
func checkTUNLeftoversAfterReset(zerolog.Logger) {}
