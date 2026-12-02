package desync

import (
	"context"
	"fmt"
	"net"

	"github.com/google/gopacket"
	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/logging"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/packetio/capture"
)

var _ Sniffer = (*TCPSniffer)(nil)

type TCPSniffer struct {
	logger zerolog.Logger
	// runID is the trace ID of the logs of the capture goroutine.
	runID string

	hops    *HopEstimator
	seqAcks *TCPSeqAckStore

	handle capture.Handle
	// fams is the set of the address families whose SYN/ACKs are captured.
	fams netutil.FamilySet
}

func NewTCPSniffer(
	runID string,
	logger zerolog.Logger,
	handle capture.Handle,
	fams netutil.FamilySet,
	hops *HopEstimator,
	seqAcks *TCPSeqAckStore,
) *TCPSniffer {
	return &TCPSniffer{
		runID:   runID,
		logger:  logger,
		handle:  handle,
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

// StartCapturing begins monitoring for the SYN/ACK packets of the
// sniffer's address families in a background goroutine. It returns an
// error if the SYN/ACK filter cannot be built, in which case it wraps
// capture.ErrUnsupportedLinkType for a link type the filter does not
// support, or installed.
func (ts *TCPSniffer) StartCapturing() error {
	// Detaching fails on a Linux socket that has no filter yet (ENOENT),
	// and attaching a filter replaces any previous one, so a failed clear
	// is harmless.
	_ = ts.handle.ClearBPF()
	filter, err := capture.SynAckFilter(ts.handle.LinkType(), ts.fams)
	if err != nil {
		return fmt.Errorf("build SYN/ACK capture filter: %w", err)
	}
	if err := ts.handle.SetBPFRawInstructionFilter(filter); err != nil {
		return fmt.Errorf("set SYN/ACK capture filter: %w", err)
	}

	packetSource := gopacket.NewPacketSource(ts.handle, ts.handle.LinkType())
	packets := packetSource.Packets()

	// Every captured packet logs under the run's trace ID: a packet belongs
	// to no connection of its own.
	ctx := logging.ContextWithTraceID(context.Background(), ts.runID)
	go func() {
		for packet := range packets {
			ts.processPacket(ctx, packet)
		}
	}()

	return nil
}

// processPacket analyzes a single packet to find SYN/ACKs and store hop
// counts and the connection's sequence numbers.
func (ts *TCPSniffer) processPacket(ctx context.Context, p gopacket.Packet) {
	logger := logging.WithLocalScope(ctx, ts.logger, "sniff")

	sa, ok := capture.ParseSynAck(p)
	if !ok {
		return
	}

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
