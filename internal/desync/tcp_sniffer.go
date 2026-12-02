package desync

import (
	"context"
	"net"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/logging"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/packetio/capture"
)

var _ Sniffer[SynAckCapture] = (*TCPSniffer)(nil)

type TCPSniffer struct {
	logger zerolog.Logger
	// runID is the trace ID of the logs of the capture goroutine.
	runID string

	hops    *HopEstimator
	seqAcks *TCPSeqAckStore

	// fams is the set of the address families whose SYN/ACKs are captured.
	fams netutil.FamilySet
}

func NewTCPSniffer(
	runID string,
	logger zerolog.Logger,
	fams netutil.FamilySet,
	hops *HopEstimator,
	seqAcks *TCPSeqAckStore,
) *TCPSniffer {
	return &TCPSniffer{
		runID:   runID,
		logger:  logger,
		fams:    fams,
		hops:    hops,
		seqAcks: seqAcks,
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

// handleSynAck stores the hop count and the connection's sequence numbers
// that the SYN/ACK sa reveals. It runs on the capture goroutine.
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

	// The SYN/ACK's Ack is the client's next sequence number, and the
	// client acknowledges the server's SYN with Seq+1.
	if ts.seqAcks != nil {
		ts.seqAcks.Put(
			netutil.NewNATKey(sa.Dst, int(sa.DstPort), sa.Src, int(sa.SrcPort)),
			SeqAck{Seq: sa.Ack, Ack: sa.Seq + 1},
		)
	}

	// The ports tie the line to a connection: to is the local address of
	// the socket spoofdpi dialed, which its "new remote conn" log shows.
	event := logger.Trace().
		Str("src", joinAddrPort(sa.Src, sa.SrcPort)).
		Str("dst", joinAddrPort(sa.Dst, sa.DstPort)).
		Uint8("nhops", cur.Latest()).
		Uint8("ttlLeft", sa.TTLLeft).
		Uint8("minHops", cur.Hops)
	if !prev.Learned || cur.Hops != prev.Hops {
		event.Msgf("ttl(tcp) update")
		return
	}
	event.Msgf("ttl(tcp) unchanged")
}
