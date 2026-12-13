//go:build darwin || freebsd || linux

package netconfig

import (
	"errors"
	"fmt"
)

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

// requireJobs makes every job of jobs required, as the IPv6 jobs are when
// no IPv4 is routed into the TUN (see TUNOptions.ipv6OnlyCause): TUN mode
// carries no traffic without them. A failed one then rolls back the run,
// so the groups no longer matter.
func requireJobs(jobs []NetworkJob) []NetworkJob {
	for i := range jobs {
		jobs[i].Optional = false
	}
	return jobs
}
