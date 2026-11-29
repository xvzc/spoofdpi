package tun

import (
	"net/netip"
	"sync/atomic"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/server"
)

// tunULA is the unique local address of the TUN interface, and tunULASite
// the /48 it is taken from. They give the TUN an IPv6 source address of its
// own that is not global.
var (
	tunULA     = netip.MustParsePrefix("fd53:7064::1/128")
	tunULASite = netip.MustParsePrefix("fd53:7064::/48")
)

const (
	// ipv6CaptureGroup is the server.NetworkJob group of the jobs that route
	// IPv6 into the TUN.
	ipv6CaptureGroup = "ipv6-capture"
	// ipv6EgressGroup is the server.NetworkJob group of the jobs that let
	// the TUN netstack forward IPv6.
	ipv6EgressGroup = "ipv6-egress"
)

// ipv6ForwardNotice is logged once the IPv6 capture route or rule has been
// added and the TUN netstack forwards IPv6.
const ipv6ForwardNotice = "IPv6 is routed into the TUN interface and forwarded"

// ipv6Switch tells whether the TUN netstack forwards IPv6 or refuses it. The
// zero value refuses.
type ipv6Switch struct{ on atomic.Bool }

// ipv6ForwardAction turns an ipv6Switch on or off. It never fails.
type ipv6ForwardAction struct {
	sw *ipv6Switch
	on bool
}

func (a ipv6ForwardAction) Run() error {
	a.sw.on.Store(a.on)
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
func ipv6ForwardJob(sw *ipv6Switch) server.NetworkJob {
	return server.NetworkJob{
		Description: "forward IPv6 in the TUN netstack",
		Apply:       ipv6ForwardAction{sw: sw, on: true},
		Reset:       ipv6ForwardAction{sw: sw, on: false},
		Optional:    true,
		Group:       ipv6EgressGroup,
	}
}

// ipv6CaptureStartAction runs add, the action that routes IPv6 into the TUN,
// and logs what the TUN netstack does with the IPv6 that arrives: it
// forwards it when sw is on and refuses it otherwise.
type ipv6CaptureStartAction struct {
	add    server.NetworkAction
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
