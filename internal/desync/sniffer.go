package desync

import (
	"errors"
	"fmt"
	"net"
	"strconv"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/packetio/capture"
)

// joinAddrPort formats ip and port as ip:port, or [ip]:port for IPv6.
func joinAddrPort(ip net.IP, port uint16) string {
	return net.JoinHostPort(ip.String(), strconv.Itoa(int(port)))
}

// Sniffer learns from the packets a capture of type C hands it in the
// background, and records the hop counts they reveal in a HopEstimator.
type Sniffer[C any] interface {
	// StartCapturing starts on live the capture of the sniffer's packets,
	// which the sniffer then learns from. It fails, without capturing, as
	// live's start does: live then stays open and can be started again.
	StartCapturing(live C) error
}

// captureWarnings are the warnings startSniffer logs when it captures
// less than asked.
type captureWarnings struct {
	// none says that nothing is learned on the interface.
	none string
	// ipv6 says that nothing is learned for IPv6 on the interface.
	ipv6 string
}

// startSniffer starts on live, the capture opened on e, the sniffer that
// newSniffer makes for e's families. It returns the sniffer, or a nil
// sniffer when nothing is captured on e, after logging warn.none. Only the
// failures that cost required, the family that must be captured, are
// errors, which name the interface:
//
//   - A link type the filter does not support costs every family of e,
//     and is a warning.
//   - Any other failure of an interface without required is a warning.
//   - If the sniffer of both families does not start while IPv4 is
//     required, the sniffer of IPv4 is tried on the same live capture,
//     after logging warn.ipv6.
//
// The live capture is closed unless the sniffer starts.
func startSniffer[C interface{ Close() }, S Sniffer[C]](
	logger zerolog.Logger,
	e EgressIface,
	required netutil.Family,
	live C,
	newSniffer func(netutil.FamilySet) S,
	warn captureWarnings,
) (sniffer S, err error) {
	var none S
	logger = ifaceLogger(logger, e)
	ipv4 := netutil.NewFamilySet(netutil.FamilyV4)

	fams := e.Fams
	for {
		sniffer = newSniffer(fams)
		err = sniffer.StartCapturing(live)
		switch {
		case err == nil:
			return sniffer, nil
		case errors.Is(err, capture.ErrUnsupportedLinkType),
			!fams.Has(required):
			live.Close()
			logger.Warn().Err(err).Msg(warn.none)
			return none, nil
		case required == netutil.FamilyV4 && fams != ipv4:
			logger.Warn().Err(err).Msg(warn.ipv6)
			fams = ipv4
		default:
			live.Close()
			return none, fmt.Errorf("on %s: %w", e.Iface.Name, err)
		}
	}
}

// ifaceLogger returns logger with the name of e's interface, which the
// capture warnings of e log under.
func ifaceLogger(logger zerolog.Logger, e EgressIface) zerolog.Logger {
	return logger.With().Str("interface", e.Iface.Name).Logger()
}
