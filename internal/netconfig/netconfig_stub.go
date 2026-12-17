//go:build !darwin && !linux && !freebsd

package netconfig

import "github.com/rs/zerolog"

// TUNName is the name the TUN device would be created with. TUN mode is not
// supported here, so no device is created.
const TUNName = "tun-spoofdpi"

// jobsFor builds no jobs: TUN mode is not supported here.
func (n *TUN) jobsFor(string) ([]NetworkJob, error) {
	return nil, nil
}

// TUN is the network configuration of the TUN mode on unsupported
// platforms. It builds no jobs since the
// TUN mode is unsupported there.
type TUN struct {
	dev TUNDevice
}

// NewTUN returns the TUN network config for TUN mode on unsupported
// platforms, for the TUN server dev. It ignores opts.
func NewTUN(
	logger zerolog.Logger,
	dev TUNDevice,
	opts TUNOptions,
) (*TUN, error) {
	return &TUN{dev: dev}, nil
}
