package netconfig

import (
	"context"
	"errors"
	"fmt"
	"net/netip"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/sysnet/route"
)

// TUNOptions tell what the TUN network config routes into the TUN, and
// through which egresses spoofdpi's own traffic leaves. A family is routed
// into the TUN when it is in the global ip-families and the host has an
// egress for it, which TUN mode routes its own traffic out through.
type TUNOptions struct {
	// Egress4 is the IPv4 egress, or nil when no IPv4 is routed into the
	// TUN: when the global ip-families has no ipv4 (IPv4Excluded), or the
	// host has no IPv4 egress, as on an IPv6-only network.
	Egress4 *route.Egress
	// Egress6 is the IPv6 egress, or nil when no IPv6 is routed into the
	// TUN: when the global ip-families has no ipv6, or the host has no IPv6
	// egress.
	Egress6 *route.Egress
	// IPv4Excluded tells that the host has an IPv4 egress that is not
	// routed into the TUN, as the global ip-families has no ipv4.
	IPv4Excluded bool
	// NAT64Prefixes are the NAT64 prefixes of the network that are routed
	// into the TUN with IPv6, besides 2000::/3, wherever they lie: a NAT64
	// address is an IPv6 address (RFC 6052, RFC 6147), so the traffic to
	// it is IPv6 traffic.
	NAT64Prefixes []netip.Prefix
	// FreeBSDFIB is the FIB of spoofdpi's own traffic on FreeBSD. Other
	// systems ignore it.
	FreeBSDFIB int
}

// ipv6OnlyCause returns why no IPv4 is routed into the TUN, or "" when
// IPv4 is: the global ip-families has no ipv4, or the host has no IPv4
// egress. TUN mode then carries IPv6 alone, so its IPv6 jobs are required,
// and ipv6OnlyError heads the errors that refuse its IPv6 with the cause.
func (o TUNOptions) ipv6OnlyCause() string {
	switch {
	case o.Egress4 != nil:
		return ""
	case o.IPv4Excluded:
		return "TUN mode captures IPv6 only (ip-families has no ipv4)"
	default:
		return "IPv6-only network"
	}
}

// ipv6OnlyError returns err, why IPv6 cannot be routed into the TUN while
// no IPv4 is, headed by ipv6OnlyCause and, when the user left out ipv4
// that the host has an egress for, ended with the hint to add it back.
func (o TUNOptions) ipv6OnlyError(err error) error {
	if o.IPv4Excluded {
		return fmt.Errorf(
			"%s: %w; add ipv4 to ip-families (--conn-ip-families ipv4,ipv6)",
			o.ipv6OnlyCause(), err,
		)
	}
	return fmt.Errorf("%s: %w", o.ipv6OnlyCause(), err)
}

// errNoCapture is the error of TUN mode when it would route nothing into
// the TUN.
var errNoCapture = errors.New(
	"TUN mode captures nothing: no family of ip-families has an egress " +
		"to route its traffic out through",
)

// checkCapture returns errNoCapture when o routes no family into the TUN.
func (o TUNOptions) checkCapture() error {
	if o.Egress4 == nil && o.Egress6 == nil {
		return errNoCapture
	}
	return nil
}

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
