package desync

import (
	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/packetio/capture"
	"github.com/xvzc/spoofdpi/internal/packetio/inject"
)

// UDPCapture is a capture handle that runs one capture of UDP packets in
// the background, as capture.Live does.
type UDPCapture interface {
	StartUDP(fams netutil.FamilySet, fn func(capture.UDPPacket)) error
	Close()
}

// UDPStack is what fake UDP packets are sent with: sniffers that learn hop
// counts, and a writer that sends crafted packets through its senders.
type UDPStack struct {
	// Sniffers are the sniffers of the interfaces whose capture handles
	// work, one per interface.
	Sniffers []*UDPSniffer
	Writer   inject.Senders
	// Hops is the hop estimator the sniffers learn into. spoofdpi gives
	// both stacks the same one, so that each protocol can fall back on the
	// hop counts the other learned.
	Hops *HopEstimator

	runID  string
	logger zerolog.Logger
}

// NewUDPStack returns a stack without sniffers, whose writer sends packets
// through senders. The sniffers that Capture starts log under the trace ID
// runID, and record hop counts in hops.
func NewUDPStack(
	runID string,
	logger zerolog.Logger,
	senders inject.Senders,
	hops *HopEstimator,
) *UDPStack {
	return &UDPStack{Writer: senders, Hops: hops, runID: runID, logger: logger}
}

// Capture starts on live, the capture handle opened on e, the sniffer of
// e's families. Each interface must be captured once. A handle that
// starts stays open for the life of the process: its sniffer reads it
// until then.
//
// A family whose packets cannot be captured is not learned: its fake
// packets use the default hop count. Only required, the family of the
// network's own egress (IPv4, or IPv6 on an IPv6-only network), must be
// captured:
//
//   - On a link type the capture filter does not support, the handle is
//     closed with a warning, whatever its families.
//   - Any other failure to start the handle of an interface without
//     required is a warning; the handle is closed.
//   - If the sniffer of an interface of both families does not start
//     while IPv4 is required, the sniffer of IPv4 alone is started on it,
//     with a warning.
//
// Capture fails if the sniffer of required cannot start, with an error
// that names the interface; the handle is then closed, and the sniffers
// already started keep theirs, as the error is meant to end the process.
func (s *UDPStack) Capture(
	e EgressIface,
	required netutil.Family,
	live UDPCapture,
) error {
	newSniffer := func(fams netutil.FamilySet) *UDPSniffer {
		return NewUDPSniffer(s.runID, s.logger, fams, s.Hops)
	}
	sniffer, err := startSniffer(
		s.logger,
		e,
		required,
		live,
		newSniffer,
		udpCaptureWarnings,
	)
	if err != nil {
		return err
	}
	if sniffer != nil {
		s.Sniffers = append(s.Sniffers, sniffer)
	}
	return nil
}

// SkipCapture logs, as a warning, that the packets of e are not learned,
// as err kept their capture handle from opening.
func (s *UDPStack) SkipCapture(e EgressIface, err error) {
	logger := ifaceLogger(s.logger, e)
	logger.Warn().Err(err).Msg(udpCaptureWarnings.none)
}

// udpCaptureWarnings are the warnings of the families that a UDP stack
// does not capture.
var udpCaptureWarnings = captureWarnings{
	none: "hop counts are not learned on this interface; " +
		"fake packets use hop-count-default",
	ipv6: "hop counts are not learned for IPv6 on this interface; " +
		"IPv6 fake packets use hop-count-default",
}
