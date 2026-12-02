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

// liveCapture is a capture handle that runs one capture in the
// background, as capture.Live does; tests fake it.
type liveCapture interface {
	StartSynAcks(fams netutil.FamilySet, fn func(capture.SynAck)) error
	StartUDP(fams netutil.FamilySet, fn func(capture.UDPPacket)) error
	Close()
}

// openLiveCapture opens the capture handles of the stacks; tests replace
// it.
var openLiveCapture = func(iface *net.Interface) (liveCapture, error) {
	l, err := capture.OpenLive(iface)
	if err != nil {
		// A nil *capture.Live in the interface would not be nil.
		return nil, err
	}
	return l, nil
}

// Sniffer learns from the packets a capture hands it in the background,
// and records the hop counts they reveal in a HopEstimator.
type Sniffer interface {
	// StartCapturing starts on live the capture of the sniffer's packets,
	// which the sniffer then learns from. It fails, without capturing, as
	// live's start does: live then stays open and can be started again.
	StartCapturing(live liveCapture) error
}

// captureWarnings are the warnings startSniffer logs when it captures
// less than asked.
type captureWarnings struct {
	// none says that nothing is learned on the interface.
	none string
	// ipv6 says that nothing is learned for IPv6 on the interface.
	ipv6 string
}

// startSniffer opens a live capture on e and starts on it the sniffer
// that newSniffer makes for e's families. It returns the sniffer, or a nil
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
func startSniffer[S Sniffer](
	logger zerolog.Logger,
	e EgressIface,
	required netutil.Family,
	newSniffer func(netutil.FamilySet) S,
	warn captureWarnings,
) (sniffer S, err error) {
	var none S
	logger = logger.With().Str("interface", e.Iface.Name).Logger()
	ipv4 := netutil.NewFamilySet(netutil.FamilyV4)

	live, err := openLiveCapture(&e.Iface)
	if err != nil {
		if e.Fams.Has(required) {
			return none, fmt.Errorf("on %s: %w", e.Iface.Name, err)
		}
		logger.Warn().Err(err).Msg(warn.none)
		return none, nil
	}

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
