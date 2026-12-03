package desync

import (
	"net"

	"github.com/rs/zerolog"
)

// FakeCapability says which destinations fake packets can be sent to. A
// desyncer with a nil FakeCapability sends them to every destination.
type FakeCapability interface {
	// Check returns nil when fake packets can be sent to dst, and why not
	// otherwise.
	Check(dst net.IP) error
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

// logCannotFake logs, at debug level, that the fake packets to the server
// at ip are skipped for the reason in err. The reason is already on the
// startup log of the fake packets, so a skip is not worth a warning.
func logCannotFake(logger zerolog.Logger, ip net.IP, err error) {
	logger.Debug().
		Str("dst", ip.String()).
		Err(err).
		Msg("skipping fake packets")
}
