package desync

import (
	"context"
	"net"
	"slices"
	"time"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/packetio/capture"
	"github.com/xvzc/spoofdpi/internal/packetio/inject"
)

// cursorEntryTTL is how long a learned cursor is kept when no connection
// asks for it.
const cursorEntryTTL = 5 * time.Second

// EgressIface is an interface that the traffic of the address families in
// Fams leaves the host through.
type EgressIface struct {
	Iface net.Interface
	Fams  netutil.FamilySet
}

var _ TCPFlowCursorSource = (*TCPStack)(nil)

// SynAckCapture is a capture handle that runs one capture of SYN/ACKs in
// the background, as capture.Live does.
type SynAckCapture interface {
	StartSynAcks(fams netutil.FamilySet, fn func(capture.SynAck)) error
	Close()
}

// TCPStack is what fake TCP packets are sent with: SYN/ACK sniffers that
// learn hop counts and sequence numbers, and a writer that sends crafted
// packets through its senders.
type TCPStack struct {
	// Sniffers are the sniffers of the interfaces whose capture handles
	// work, one per interface.
	Sniffers []*TCPSniffer
	Writer   inject.Senders
	// Hops is the hop estimator the sniffers learn into. spoofdpi gives
	// both stacks the same one, so that each protocol can fall back on the
	// hop counts the other learned.
	Hops *HopEstimator
	// Cursors holds the cursors the sniffers learn from the SYN/ACKs they
	// capture.
	Cursors *TCPFlowCursorStore

	runID  string
	logger zerolog.Logger
}

// NewTCPStack returns a stack without sniffers, whose writer sends packets
// through senders. The sniffers that Capture starts log under the trace ID
// runID, and record hop counts in hops and cursors in Cursors.
func NewTCPStack(
	runID string,
	logger zerolog.Logger,
	senders inject.Senders,
	hops *HopEstimator,
) *TCPStack {
	return &TCPStack{
		Writer:  senders,
		Hops:    hops,
		Cursors: NewTCPFlowCursorStore(cursorEntryTTL),
		runID:   runID,
		logger:  logger,
	}
}

// Capture starts on live, the capture handle opened on e, the SYN/ACK
// sniffer of e's families, as startCapture does, and returns the families
// it captures, with why the others are not, if any. Each interface must be
// captured once. A handle that starts stays open for the life of the
// process: its sniffer reads it until then.
func (s *TCPStack) Capture(
	e EgressIface,
	required netutil.Family,
	live SynAckCapture,
) (captured netutil.FamilySet, err error) {
	var sniffer *TCPSniffer
	captured, err = startCapture(e, required, live, func(fams netutil.FamilySet) error {
		sniffer = NewTCPSniffer(s.runID, s.logger, fams, s.Hops, s.Cursors)
		return sniffer.StartCapturing(live)
	})
	if captured != 0 {
		s.Sniffers = append(s.Sniffers, sniffer)
	}
	return captured, err
}

// Wait returns the cursor the sniffers learned for key, as
// TCPFlowCursorStore.Wait does. ok is false at once when no sniffer captures the
// SYN/ACKs of the address family of key's destination, as waiting would
// always time out.
func (s *TCPStack) Wait(
	ctx context.Context,
	key netutil.NATKey,
	timeout time.Duration,
) (TCPFlowCursor, bool) {
	dst := net.IP(key.DstIP[:])
	captured := slices.ContainsFunc(s.Sniffers, func(sn *TCPSniffer) bool {
		return sn.Captures(dst)
	})
	if !captured {
		return TCPFlowCursor{}, false
	}
	return s.Cursors.Wait(ctx, key, timeout)
}
