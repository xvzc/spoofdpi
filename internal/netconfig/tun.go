package netconfig

import (
	"context"

	"github.com/rs/zerolog"
)

// TUNDevice is the TUN server, as the TUN network config sees it.
type TUNDevice interface {
	// DeviceName returns the name of the TUN device. It works only after
	// the server's Start, which creates the device.
	DeviceName() (string, error)
	// SetIPv6Forwarding makes the TUN netstack forward IPv6 when on, and
	// refuse it otherwise.
	SetIPv6Forwarding(on bool)
}

// BuildJobs builds the jobs that route traffic into the TUN device of the
// server, which must have started. It returns the error of
// TUNDevice.DeviceName as it is.
func (n *TUN) BuildJobs(context.Context) ([]NetworkJob, error) {
	tunName, err := n.dev.DeviceName()
	if err != nil {
		return nil, err
	}
	return n.jobsFor(tunName)
}

// CheckLeftoversAfterReset warns about the network configuration of this
// run that ResetJobs left in place.
func (n *TUN) CheckLeftoversAfterReset(logger zerolog.Logger) {
	checkTUNLeftoversAfterReset(logger)
}
