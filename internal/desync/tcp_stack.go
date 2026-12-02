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

// seqAckEntryTTL is how long the sequence numbers learned from a SYN/ACK are
// kept when no connection asks for them.
const seqAckEntryTTL = 5 * time.Second

// EgressIface is an interface that the traffic of the address families in
// Fams leaves the host through.
type EgressIface struct {
	Iface net.Interface
	Fams  netutil.FamilySet
}

var _ SeqAckSource = (*TCPStack)(nil)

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
	// SeqAcks holds the sequence numbers the sniffers learn, or is nil when
	// no sniffer runs.
	SeqAcks *TCPSeqAckStore

	runID  string
	logger zerolog.Logger
	// seqAcks is the store the sniffers learn into, which becomes SeqAcks
	// once a sniffer runs.
	seqAcks *TCPSeqAckStore
}

// NewTCPStack returns a stack without sniffers, whose writer sends packets
// through senders. The sniffers that Capture starts log under the trace ID
// runID, and record hop counts in hops and sequence numbers in SeqAcks.
func NewTCPStack(
	runID string,
	logger zerolog.Logger,
	senders inject.Senders,
	hops *HopEstimator,
) *TCPStack {
	return &TCPStack{
		Writer:  senders,
		Hops:    hops,
		runID:   runID,
		logger:  logger,
		seqAcks: NewTCPSeqAckStore(seqAckEntryTTL),
	}
}

// Capture starts on live, the capture handle opened on e, the SYN/ACK
// sniffer of e's families. Each interface must be captured once. A handle
// that starts stays open for the life of the process: its sniffer reads
// it until then.
//
// A family whose packets cannot be captured is not learned: its fake
// packets use the default hop count and random sequence numbers. Only
// required, the family of the network's own egress (IPv4, or IPv6 on an
// IPv6-only network), must be captured:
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
func (s *TCPStack) Capture(
	e EgressIface,
	required netutil.Family,
	live SynAckCapture,
) error {
	newSniffer := func(fams netutil.FamilySet) *TCPSniffer {
		return NewTCPSniffer(s.runID, s.logger, fams, s.Hops, s.seqAcks)
	}
	sniffer, err := startSniffer(
		s.logger,
		e,
		required,
		live,
		newSniffer,
		tcpCaptureWarnings,
	)
	if err != nil {
		return err
	}
	if sniffer != nil {
		s.Sniffers = append(s.Sniffers, sniffer)
		s.SeqAcks = s.seqAcks
	}
	return nil
}

// SkipCapture logs, as a warning, that the packets of e are not learned,
// as err kept their capture handle from opening.
func (s *TCPStack) SkipCapture(e EgressIface, err error) {
	logger := ifaceLogger(s.logger, e)
	logger.Warn().Err(err).Msg(tcpCaptureWarnings.none)
}

// tcpCaptureWarnings are the warnings of the families that a TCP stack
// does not capture.
var tcpCaptureWarnings = captureWarnings{
	none: "hop counts and sequence numbers are not learned on this interface; " +
		"fake packets use hop-count-default and random sequence numbers",
	ipv6: "hop counts and sequence numbers are not learned for IPv6 on this " +
		"interface; IPv6 fake packets use hop-count-default and random " +
		"sequence numbers",
}

// Wait returns the sequence numbers the sniffers learned for key, as
// TCPSeqAckStore.Wait does. ok is false at once when no sniffer captures the
// SYN/ACKs of the address family of key's destination, as waiting would
// always time out.
func (s *TCPStack) Wait(
	ctx context.Context,
	key netutil.NATKey,
	timeout time.Duration,
) (seqAck SeqAck, ok bool) {
	dst := net.IP(key.DstIP[:])
	captured := slices.ContainsFunc(s.Sniffers, func(sn *TCPSniffer) bool {
		return sn.Captures(dst)
	})
	if s.SeqAcks == nil || !captured {
		return SeqAck{}, false
	}
	return s.SeqAcks.Wait(ctx, key, timeout)
}
