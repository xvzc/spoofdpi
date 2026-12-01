package desync

import (
	"context"
	"net"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/packetio/inject"
)

var _ Writer = (*UDPWriter)(nil)

type UDPWriter struct {
	logger zerolog.Logger

	senders Senders
}

func NewUDPWriter(logger zerolog.Logger, senders Senders) *UDPWriter {
	return &UDPWriter{
		logger:  logger,
		senders: senders,
	}
}

// --- Injector Methods ---

// WriteCraftedPacket crafts a UDP datagram from a payload and sends it
// with TTL ttl through the sender of dst's family.
func (uw *UDPWriter) WriteCraftedPacket(
	ctx context.Context,
	src net.Addr,
	dst net.Addr,
	ttl uint8,
	payload []byte,
) (int, error) {
	srcAddr, dstAddr, err := udpEndpoints(src, dst, ttl)
	if err != nil {
		return 0, err
	}

	err = uw.senders.WriteUDP(inject.UDPDatagram{
		Src:      srcAddr,
		Dst:      dstAddr,
		HopLimit: ttl,
		Payload:  payload,
	})
	if err != nil {
		return 0, err
	}

	return len(payload), nil
}
