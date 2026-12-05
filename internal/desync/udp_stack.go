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
// e's families, as startCapture does, and returns the families it
// captures, with why the others are not, if any. Each interface must be
// captured once. A handle that starts stays open for the life of the
// process: its sniffer reads it until then.
func (s *UDPStack) Capture(
	e EgressIface,
	required netutil.Family,
	live UDPCapture,
) (captured netutil.FamilySet, err error) {
	var sniffer *UDPSniffer
	captured, err = startCapture(e, required, live, func(fams netutil.FamilySet) error {
		sniffer = NewUDPSniffer(s.runID, s.logger, fams, s.Hops)
		return sniffer.StartCapturing(live)
	})
	if captured != 0 {
		s.Sniffers = append(s.Sniffers, sniffer)
	}
	return captured, err
}
