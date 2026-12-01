package desync

import (
	"context"
	"math/rand/v2"
	"net"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/packetio/inject"
)

var _ TCPSeqWriter = (*TCPWriter)(nil)

type TCPWriter struct {
	logger zerolog.Logger

	senders Senders
}

func NewTCPWriter(logger zerolog.Logger, senders Senders) *TCPWriter {
	return &TCPWriter{
		logger:  logger,
		senders: senders,
	}
}

// --- Injector Methods ---

// WriteCraftedPacket crafts a TCP segment from a payload, with random
// sequence numbers, and sends it with TTL ttl through the sender of dst's
// family.
func (tw *TCPWriter) WriteCraftedPacket(
	ctx context.Context,
	src net.Addr,
	dst net.Addr,
	ttl uint8,
	payload []byte,
) (int, error) {
	return tw.writeCrafted(src, dst, ttl, payload, TCPFake{
		SeqAck: SeqAck{Seq: rand.Uint32(), Ack: rand.Uint32()},
	})
}

// WriteCraftedPacketWithSeq is like WriteCraftedPacket, but the packet
// carries the sequence numbers and options in fake.
func (tw *TCPWriter) WriteCraftedPacketWithSeq(
	ctx context.Context,
	src net.Addr,
	dst net.Addr,
	ttl uint8,
	payload []byte,
	fake TCPFake,
) (int, error) {
	return tw.writeCrafted(src, dst, ttl, payload, fake)
}

func (tw *TCPWriter) writeCrafted(
	src net.Addr,
	dst net.Addr,
	ttl uint8,
	payload []byte,
	fake TCPFake,
) (int, error) {
	srcAddr, dstAddr, err := tcpEndpoints(src, dst, ttl)
	if err != nil {
		return 0, err
	}

	seg := inject.TCPSegment{
		Src:      srcAddr,
		Dst:      dstAddr,
		Seq:      fake.Seq,
		Ack:      fake.Ack,
		HopLimit: ttl,
		Payload:  payload,
	}
	if fake.BadMD5Sig {
		seg.MD5Sig = md5Digest()
	}
	if err := tw.senders.WriteTCP(seg); err != nil {
		return 0, err
	}

	return len(payload), nil
}
