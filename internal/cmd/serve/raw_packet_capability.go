package serve

import (
	"errors"
	"fmt"
	"net"

	"github.com/xvzc/spoofdpi/internal/desync"
	"github.com/xvzc/spoofdpi/internal/netutil"
)

var _ desync.FakeCapability = rawPacketCapability{}

// rawPacketCapability tells the desyncers which destinations fake packets
// can be sent to. It holds, for each address family, why fake packets are
// off for it, or nil when they are on.
//
// A family is on only when both its sender can send raw packets and its
// capture can read them: a capture that failed turns the family off as
// well, because without it the hop counts, and for TCP the sequence
// numbers, of the servers cannot be learned, and a fake packet without
// them would reach the server or carry numbers it rejects. Whoever builds
// the value merges both causes into the one error of the family; the first
// cause wins.
type rawPacketCapability struct {
	// v4 and v6 are why fake packets are off for the family, or nil.
	v4, v6 error
}

// newRawPacketCapability returns a capability that answers v4 for IPv4
// destinations and v6 for IPv6 ones. A nil error allows fake packets to
// that family.
func newRawPacketCapability(v4, v6 error) rawPacketCapability {
	return rawPacketCapability{v4: v4, v6: v6}
}

// Check returns nil when fake packets can be sent to dst, and why they
// cannot otherwise. The family of dst picks the answer, and an IPv4-mapped
// IPv6 address is an IPv4 destination, as the kernel sends it over IPv4. A
// nil or invalid dst has no family, so it is an error; it never gets a
// fake packet by default.
func (c rawPacketCapability) Check(dst net.IP) error {
	fam := netutil.FamilyOfIP(dst)
	var off error
	switch fam {
	case netutil.FamilyV4:
		off = c.v4
	case netutil.FamilyV6:
		off = c.v6
	default:
		return errors.New("fake packets need a valid destination address")
	}
	if off == nil {
		return nil
	}
	// Wrapping keeps the cause reachable with errors.Is and As, and names
	// the family, as the cause may not.
	return fmt.Errorf("fake packets are off for %s: %w", fam, off)
}
