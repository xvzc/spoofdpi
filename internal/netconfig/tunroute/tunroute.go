// Package tunroute routes traffic into the TUN device of a spoofdpi run in
// TUN mode, through the jobs that TUN builds, and removes the routes and
// rules that a crashed run left behind, through CleanLeftovers. It works on
// darwin, Linux and FreeBSD; on other systems it builds no jobs and cleans
// nothing. The jobs it builds and the leftovers it reports follow the
// netconfig package.
//
// Its files are grouped by role:
//   - jobs_*: the jobs that route traffic into the TUN on each system.
//   - actions_*: the network actions that the jobs run, where the system
//     has its own.
//   - leftovers_*: the search for the leftovers of crashed runs, and the
//     check for those of this run after reset.
//   - policy_*: the Linux policy routing rules and routes of TUN mode:
//     their table, their rule prefs and the leftover search over them.
//     They have no build constraint, so that they are tested on every OS.
//   - cidr.go: the choice of a free IPv4 subnet for the TUN.
//
// tunroute.go, tunroute_unix.go and ipv6.go hold what the systems share,
// and tunroute_stub.go the fallback for systems without TUN mode.
package tunroute

import (
	"context"
	"net/netip"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/netconfig"
	"github.com/xvzc/spoofdpi/internal/sysnet/egress"
)

// Options tell what the TUN network config routes into the TUN, and
// through which egresses spoofdpi's own traffic leaves. A family is routed
// into the TUN when it is in the global ip-families and the host has an
// egress for it, which TUN mode routes its own traffic out through.
type Options struct {
	// Egress4 is the IPv4 egress, or nil when no IPv4 is routed into the
	// TUN: when the global ip-families has no ipv4 (IPv4Excluded), or the
	// host has no IPv4 egress, as on an IPv6-only network.
	Egress4 *egress.Egress
	// Egress6 is the IPv6 egress, or nil when no IPv6 is routed into the
	// TUN: when the global ip-families has no ipv6, or the host has no IPv6
	// egress.
	Egress6 *egress.Egress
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

// Device is the TUN server, as the TUN network config sees it.
type Device interface {
	// DeviceName returns the name of the TUN device. It works only after
	// the server's Start, which creates the device.
	DeviceName() (string, error)
	// SetIPv6Forwarding makes the TUN netstack forward IPv6 when on, and
	// refuse it otherwise.
	SetIPv6Forwarding(on bool)
}

// BuildJobs builds the jobs that route traffic into the TUN device of the
// server, which must have started. It returns the error of
// Device.DeviceName as it is.
func (n *TUN) BuildJobs(context.Context) ([]netconfig.NetworkJob, error) {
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

// CleanupOptions holds what CleanLeftovers needs from the configuration to
// find the network configuration that an earlier run left behind.
type CleanupOptions struct {
	// FreeBSDFIB is the FIB set by freebsd-fib, or 0 when it is not set.
	// Only FreeBSD uses it.
	FreeBSDFIB int
}
