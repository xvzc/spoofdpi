package netconfig

import (
	"fmt"
	"net/netip"
	"sync/atomic"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/ipv6/nat64"
)

// tunULA is the unique local address of the TUN interface, and tunULASite
// the /48 it is taken from. They give the TUN an IPv6 source address of its
// own that is not global.
var (
	tunULA     = netip.MustParsePrefix("fd53:7064::1/128")
	tunULASite = netip.MustParsePrefix("fd53:7064::/48")
)

const (
	// ipv6CaptureGroup is the NetworkJob group of the jobs that route
	// IPv6 into the TUN.
	ipv6CaptureGroup = "ipv6-capture"
	// ipv6EgressGroup is the NetworkJob group of the jobs that let
	// the TUN netstack forward IPv6.
	ipv6EgressGroup = "ipv6-egress"
)

// ipv6RejectWarning is logged once the IPv6 capture route or rule has been
// added.
const ipv6RejectWarning = "IPv6 traffic is routed into the TUN and refused so " +
	"applications fall back to IPv4; IPv6-only destinations are unreachable " +
	"in TUN mode"

// ipv6ForwardNotice is logged once the IPv6 capture route or rule has been
// added and the TUN netstack forwards IPv6.
const ipv6ForwardNotice = "IPv6 is routed into the TUN interface and forwarded"

// ipv6Switch turns IPv6 forwarding in the netstack of dev on and off, and
// tells which of the two it set last. It starts off, as the TUN netstack
// refuses IPv6 until told otherwise. It must be the only writer of the
// IPv6 forwarding of dev: ipv6CaptureStartAction reads on instead of
// asking dev.
type ipv6Switch struct {
	dev TUNDevice
	on  atomic.Bool
}

// set makes the netstack of sw.dev forward IPv6 when on, and refuse it
// otherwise.
func (sw *ipv6Switch) set(on bool) {
	sw.dev.SetIPv6Forwarding(on)
	sw.on.Store(on)
}

// ipv6ForwardAction turns an ipv6Switch on or off. It never fails.
type ipv6ForwardAction struct {
	sw *ipv6Switch
	on bool
}

func (a ipv6ForwardAction) Run() error {
	a.sw.set(a.on)
	return nil
}

func (a ipv6ForwardAction) String() string {
	if a.on {
		return "forward IPv6 in the TUN netstack"
	}
	return "refuse IPv6 in the TUN netstack"
}

// ipv6ForwardJob returns the optional job that makes the TUN netstack
// forward IPv6 and, on reset, refuse it again. It must come before the
// capture-route job: the capture action reads the switch when it runs, and
// the LIFO reset removes the route before the switch turns off.
func ipv6ForwardJob(sw *ipv6Switch) NetworkJob {
	return NetworkJob{
		Description: "forward IPv6 in the TUN netstack",
		Apply:       ipv6ForwardAction{sw: sw, on: true},
		Reset:       ipv6ForwardAction{sw: sw, on: false},
		Optional:    true,
		Group:       ipv6EgressGroup,
	}
}

// requireJobs makes every job of jobs required, as the IPv6 jobs are when
// no IPv4 is routed into the TUN (see TUNOptions.ipv6OnlyCause): TUN mode
// carries no traffic without them. A failed one then rolls back the run, so the groups no
// longer matter.
func requireJobs(jobs []NetworkJob) []NetworkJob {
	for i := range jobs {
		jobs[i].Optional = false
	}
	return jobs
}

// ipv6CaptureStartAction runs add, the action that routes IPv6 into the TUN,
// and logs what the TUN netstack does with the IPv6 that arrives: it
// forwards it when sw is on and refuses it otherwise.
type ipv6CaptureStartAction struct {
	add    NetworkAction
	sw     *ipv6Switch
	logger zerolog.Logger
}

func (a ipv6CaptureStartAction) Run() error {
	if err := a.add.Run(); err != nil {
		return err
	}
	if a.sw.on.Load() {
		a.logger.Info().Msg(ipv6ForwardNotice)
	} else {
		a.logger.Warn().Msg(ipv6RejectWarning)
	}
	return nil
}

func (a ipv6CaptureStartAction) String() string {
	return a.add.String()
}

// ulaConflict reports the lowest-indexed interface other than tunIndex that
// has an address inside tunULASite, which would make the TUN's unique local
// address ambiguous. addrs maps interface indexes to their addresses; zones
// and IPv4-mapped forms are ignored when matching.
func ulaConflict(addrs map[int][]netip.Addr, tunIndex int) (iface int, found bool) {
	for index, list := range addrs {
		if index == tunIndex || (found && index >= iface) {
			continue
		}
		for _, addr := range list {
			if tunULASite.Contains(addr.WithZone("").Unmap()) {
				iface, found = index, true
				break
			}
		}
	}
	return iface, found
}

// SelectNAT64Prefixes returns the prefixes of found, the NAT64 prefixes
// found through dns64.DiscoveryHost, that the IPv6 capture may route into
// the TUN. It leaves out, with a debug log, a prefix that
// nat64.CheckUsable refuses or that overlaps tunULASite, whose addresses
// would then lead into the TUN from both sides. It does not log the
// prefixes it returns: the caller logs the prefixes it found.
func SelectNAT64Prefixes(logger zerolog.Logger, found []nat64.Prefix) []netip.Prefix {
	var prefixes []netip.Prefix
	for _, p := range found {
		err := nat64.CheckUsable(p)
		if err == nil && p.Prefix().Overlaps(tunULASite) {
			err = fmt.Errorf("NAT64 prefix %s overlaps %s, which the TUN uses",
				p.Prefix(), tunULASite)
		}
		if err != nil {
			logger.Debug().Err(err).Msg("nat64 prefix ignored")
			continue
		}
		prefixes = append(prefixes, p.Prefix())
	}
	return prefixes
}
