package desync

import (
	"errors"
	"fmt"
	"net"
	"sync"

	"github.com/rs/zerolog"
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
	// FakesOffCaptureFailed: the packets of the family could not be
	// captured on its egress interface, so neither its hop counts nor, for
	// TCP, its sequence numbers can be learned.
	FakesOffCaptureFailed = "capture-failed"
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

// onLocalLink reports whether est puts the server on the local link (a
// learned 0 hops). No TTL can stop a fake packet before such a server, and
// no DPI can sit in between, so fakes are pointless and only risk the
// connection.
func onLocalLink(est HopEstimate) bool {
	return est.Learned() && est.Hops == 0
}

// linkScoped reports whether ip is a link-local unicast or a multicast
// address, of either family. Such a destination is on the local link, or
// reached without a router in between, so no DPI can sit before it and
// fakes are pointless, whatever hop count is learned.
func linkScoped(ip net.IP) bool {
	return ip.IsLinkLocalUnicast() || ip.IsMulticast()
}

// logLinkScoped logs, at debug level only as such destinations are
// expected, that the fake packets to ip are skipped because it is
// link-scoped.
func logLinkScoped(logger zerolog.Logger, ip net.IP) {
	logger.Debug().
		Str("dst", ip.String()).
		Msg("link-local or multicast destination, skipping fake packets")
}

// logLocalLink logs that the fake packets to the server at ip are skipped
// because it is on the local link, which also reveals a wrong hop count
// when the server is not meant to be local. It warns when first is set,
// which desyncers set once per destination, and logs at the repeat level
// otherwise.
func logLocalLink(logger zerolog.Logger, ip net.IP, first bool, repeat zerolog.Level) {
	var event *zerolog.Event
	if first {
		event = logger.Warn()
	} else {
		event = logger.WithLevel(repeat)
	}
	event.Str("dst", ip.String()).
		Msg("server is on the local link, skipping fake packets")
}

// cannotFakeWarned holds the keys of the causes desyncers have already
// warned about when skipping fake packets. See cannotFakeKey.
var cannotFakeWarned sync.Map

// logCannotFake logs that the fake packets to the server at ip are skipped
// for the reason in err. Desyncers warn the first time per cause in the
// process, and log at debug level after that.
func logCannotFake(logger zerolog.Logger, ip net.IP, err error) {
	event := logger.Debug()
	if _, seen := cannotFakeWarned.LoadOrStore(cannotFakeKey(err), struct{}{}); !seen {
		event = logger.Warn()
	}
	event = event.Str("dst", ip.String())

	reason := err.Error()
	var off *FakesOffError
	if errors.As(err, &off) {
		reason = off.Reason
		event = event.Str("family", off.Family.String())
	}
	event.Str("reason", reason).Msg("skipping fake packets")
}

// cannotFakeKey returns the key of the cause of err for warning once per
// cause. The reason of a FakesOffError may name the destination, so its
// key is its family and kind instead, and the keys stay few. Other errors
// are fixed texts.
func cannotFakeKey(err error) string {
	var off *FakesOffError
	if errors.As(err, &off) {
		return off.Family.String() + "/" + off.Kind
	}
	return err.Error()
}
