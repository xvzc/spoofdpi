package desync

import (
	"context"
	"net"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/logging"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/packetio/capture"
)

type TCPSniffer struct {
	logger zerolog.Logger
	// runID is the trace ID of the logs of the capture goroutine.
	runID string

	hops    *HopEstimator
	cursors *TCPFlowCursorStore

	// fams is the set of the address families whose SYN/ACKs are captured.
	fams netutil.FamilySet
}

func NewTCPSniffer(
	runID string,
	logger zerolog.Logger,
	fams netutil.FamilySet,
	hops *HopEstimator,
	cursors *TCPFlowCursorStore,
) *TCPSniffer {
	return &TCPSniffer{
		runID:   runID,
		logger:  logger,
		fams:    fams,
		hops:    hops,
		cursors: cursors,
	}
}

// Captures reports whether ts captures the SYN/ACKs of ip's address
// family. An IPv4-mapped IPv6 address is IPv4.
func (ts *TCPSniffer) Captures(ip net.IP) bool {
	return ts.fams.Has(netutil.FamilyOfIP(ip))
}

// StartCapturing starts on live the capture of the SYN/ACKs of the
// sniffer's address families, which handleSynAck learns from. It fails as
// live.StartSynAcks does: it wraps capture.ErrUnsupportedLinkType for a
// link type the filter does not support.
func (ts *TCPSniffer) StartCapturing(live SynAckCapture) error {
	// Every captured packet logs under the run's trace ID: a packet belongs
	// to no connection of its own.
	ctx := logging.ContextWithTraceID(context.Background(), ts.runID)
	return live.StartSynAcks(ts.fams, func(sa capture.SynAck) {
		ts.handleSynAck(ctx, sa)
	})
}

// nextCursor returns the cursor of the client's next segment after the
// handshake that the SYN/ACK sa belongs to: the SYN/ACK's Ack is the number
// the client sends next, and the client acknowledges the server's SYN, which
// takes one sequence number, with sa.Seq+1.
func nextCursor(sa capture.SynAck) TCPFlowCursor {
	return TCPFlowCursor{Seq: sa.Ack, Ack: sa.Seq + 1}
}

// handleSynAck stores the hop count that the SYN/ACK sa reveals and the
// cursor it yields. It runs on the capture goroutine.
func (ts *TCPSniffer) handleSynAck(ctx context.Context, sa capture.SynAck) {
	logger := logging.WithLocalScope(ctx, ts.logger, "sniff")

	// Only connections to registered servers are tracked: Learn decides
	// that, without re-inserting a server evicted meanwhile.
	prev, cur, registered := ts.hops.Learn(ProtoTCP, sa.Src, sa.TTLLeft)
	if !registered {
		logger.Trace().
			Str("src", joinAddrPort(sa.Src, sa.SrcPort)).
			Str("dst", joinAddrPort(sa.Dst, sa.DstPort)).
			Uint8("ttlLeft", sa.TTLLeft).
			Msgf("ttl(tcp) ignored, destination not registered")
		return
	}

	if ts.cursors != nil {
		// The local host is the SYN/ACK's destination, so the key is built
		// from its view, as TCPFlowCursorKey does for the desyncer.
		key := netutil.NewNATKey(sa.Dst, int(sa.DstPort), sa.Src, int(sa.SrcPort))
		ts.cursors.Put(key, nextCursor(sa))
	}

	// The ports tie the line to a connection: to is the local address of
	// the socket spoofdpi dialed, which its "new remote conn" log shows.
	event := logger.Trace().
		Str("src", joinAddrPort(sa.Src, sa.SrcPort)).
		Str("dst", joinAddrPort(sa.Dst, sa.DstPort)).
		Uint8("nhops", cur.Latest()).
		Uint8("ttlLeft", sa.TTLLeft).
		Uint8("minHops", cur.Hops)
	// Learned is not checked: a registered entry starts at hopsUnknown (255),
	// which no sample equals, so the first sample is an update too.
	if cur.Hops != prev.Hops {
		event.Msgf("ttl(tcp) update")
		return
	}
	event.Msgf("ttl(tcp) unchanged")
}
