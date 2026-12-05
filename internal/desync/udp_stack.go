package desync

import (
	"net"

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

// UDPFakeWriter sends the fake UDP datagrams desyncers build.
// inject.Senders implements it in production. The interface exists so that
// tests can record the datagrams instead of sending them, as TCPFakeWriter
// lets them do for TCP.
type UDPFakeWriter interface {
	WriteUDP(d inject.UDPDatagram) error
}

var _ UDPFakeWriter = inject.Senders{}

// udpFakeSender only sends: it writes fake datagrams on a flow through a
// UDPFakeWriter, with the hop limit it is given. UDPDesyncer decides
// whether to send fakes, what they carry and which hop limit they get.
type udpFakeSender struct {
	writer UDPFakeWriter
}

// sendCopies sends count copies of payload as fake datagrams with hop
// limit ttl on the flow of rConn, and returns the number of bytes sent. A
// datagram that fails to send is logged and skipped.
func (s udpFakeSender) sendCopies(
	logger zerolog.Logger,
	rConn net.Conn,
	ttl uint8,
	est HopEstimate,
	count uint8,
	payload []byte,
) int {
	var totalSent int
	for range count {
		if err := s.write(rConn, ttl, payload); err != nil {
			logger.Warn().Err(err).Msg("failed to send fake packet")
			continue
		}
		totalSent += len(payload)
	}

	if totalSent > 0 {
		logger.Debug().
			Uint8("count", count).
			Int("bytes", totalSent).
			EmbedObject(est).
			Uint8("ttl", ttl).
			Msg("sent fake packets")
	}

	return totalSent
}

// write sends payload as a fake datagram with hop limit ttl on the
// flow of rConn.
func (s udpFakeSender) write(rConn net.Conn, ttl uint8, payload []byte) error {
	// Same 5-tuple as the real flow, so DPI tracks the fakes with it.
	src, dst, err := udpEndpoints(rConn.LocalAddr(), rConn.RemoteAddr())
	if err != nil {
		return err
	}
	return s.writer.WriteUDP(inject.UDPDatagram{
		Src:      src,
		Dst:      dst,
		HopLimit: ttl,
		Payload:  payload,
	})
}
