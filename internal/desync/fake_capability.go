package desync

import (
	"errors"
	"fmt"
	"net"

	"github.com/xvzc/spoofdpi/internal/netutil"
)

// Kinds of FakesOffError. Each names one cause, whatever destination or
// interface it is reported for.
const (
	// FakesOffIPv6Disabled: IPv6 is off for the run, so it has no egress.
	FakesOffIPv6Disabled = "ipv6-disabled"
	// FakesOffIPv6NoSender: the sender of IPv6 fake packets did not open.
	FakesOffIPv6NoSender = "ipv6-no-sender"
	// FakesOffIPv4Unavailable: the network is IPv6-only, so IPv4 has no
	// egress.
	FakesOffIPv4Unavailable = "ipv4-unavailable"
)

// FakesOffError says that fake packets are off for an address family, or
// for a destination of it, and why.
type FakesOffError struct {
	Family netutil.Family
	// Kind names the cause, such as FakesOffIPv6Disabled. Unlike
	// Reason, it does not depend on the destination, so it is, with
	// Family, a key for logging each cause once.
	Kind   string
	Reason string
}

func (e *FakesOffError) Error() string {
	return fmt.Sprintf("fake packets are off for %s: %s", e.Family, e.Reason)
}

// FakeCapability says which destinations fake packets can be sent to: it
// holds why fake packets are off for each address family, if they are. The
// zero value lets them be sent anywhere.
type FakeCapability struct {
	v4, v6 error
	// set tells a capability from NewFakeCapability, which rejects a
	// destination without an address family, from the zero value, which
	// does not look at the destination.
	set bool
}

// NewFakeCapability returns a capability that answers v4 for IPv4
// destinations and v6 for IPv6 ones. A nil error allows fake packets to that
// family.
func NewFakeCapability(v4, v6 error) FakeCapability {
	return FakeCapability{v4: v4, v6: v6, set: true}
}

// CanFake returns nil when fake packets can be sent to dst, and why they
// cannot otherwise. An IPv4-mapped IPv6 address is an IPv4 destination. With
// NewFakeCapability, a nil or invalid dst is an error; the zero value allows
// every dst.
func (c FakeCapability) CanFake(dst net.IP) error {
	if !c.set {
		return nil
	}
	switch netutil.FamilyOfIP(dst) {
	case netutil.FamilyV4:
		return c.v4
	case netutil.FamilyV6:
		return c.v6
	default:
		return errors.New("fake packets need a valid destination address")
	}
}
