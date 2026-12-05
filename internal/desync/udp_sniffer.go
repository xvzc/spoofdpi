package desync

import (
	"context"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/logging"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/packetio/capture"
)

type UDPSniffer struct {
	logger zerolog.Logger
	// runID is the trace ID of the logs of the capture goroutine.
	runID string

	hops *HopEstimator

	// fams is the set of the address families whose UDP packets are
	// captured.
	fams netutil.FamilySet
}

func NewUDPSniffer(
	runID string,
	logger zerolog.Logger,
	fams netutil.FamilySet,
	hops *HopEstimator,
) *UDPSniffer {
	return &UDPSniffer{
		runID:  runID,
		logger: logger,
		fams:   fams,
		hops:   hops,
	}
}

// StartCapturing starts on live the capture of the UDP packets of the
// sniffer's address families, which handleUDP learns from. It fails as
// live.StartUDP does: it wraps capture.ErrUnsupportedLinkType for a link
// type the filter does not support.
func (us *UDPSniffer) StartCapturing(live UDPCapture) error {
	// Every captured packet logs under the run's trace ID: a packet belongs
	// to no connection of its own.
	ctx := logging.ContextWithTraceID(context.Background(), us.runID)
	return live.StartUDP(us.fams, func(u capture.UDPPacket) {
		us.handleUDP(ctx, u)
	})
}

// handleUDP stores the hop count that the UDP packet u reveals. It runs
// on the capture goroutine.
func (us *UDPSniffer) handleUDP(ctx context.Context, u capture.UDPPacket) {
	logger := logging.WithLocalScope(ctx, us.logger, "sniff")

	prev, cur, registered := us.hops.Learn(ProtoUDP, u.Src, u.TTLLeft)
	if !registered {
		return
	}
	// Learned is not checked: a registered entry starts at hopsUnknown (255),
	// which no sample equals, so the first sample is an update too.
	if cur.Hops != prev.Hops {
		logger.Trace().
			Str("src", joinAddrPort(u.Src, u.SrcPort)).
			Str("dst", joinAddrPort(u.Dst, u.DstPort)).
			Uint8("nhops", cur.Latest()).
			Uint8("ttlLeft", u.TTLLeft).
			Uint8("minHops", cur.Hops).
			Msgf("ttl(udp) update")
	}
}
