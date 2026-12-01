package desync

import (
	"context"
	"net"
	"net/netip"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/logging"
	"github.com/xvzc/spoofdpi/internal/packetio/inject"
)

type UDPDesyncer struct {
	logger zerolog.Logger
	writer UDPFakeWriter
	hops   HopReader
	caps   FakeCapability
}

// NewUDPDesyncer returns a desyncer that sends fake packets with writer,
// to the destinations caps allows; the zero caps allows every destination.
func NewUDPDesyncer(
	logger zerolog.Logger,
	writer UDPFakeWriter,
	hops HopReader,
	caps FakeCapability,
) *UDPDesyncer {
	return &UDPDesyncer{logger: logger, writer: writer, hops: hops, caps: caps}
}

// PrepareHopTrack registers addrs for UDP hop-count learning, guarded by
// the config so the LRU isn't touched when fakes won't be sent. It does
// nothing when d or its hop store is nil.
func (d *UDPDesyncer) PrepareHopTrack(addrs []netip.Addr, cfg *config.UDPOptions) {
	if d == nil || d.hops == nil || cfg.FakePreflight == 0 {
		return
	}
	d.hops.Register(ProtoUDP, addrs)
}

// Desync sends fake packets on the flow of rConn, the connection to the
// server. It sends none when d is nil or opts.Skip is set; the caller sends
// the real payload either way.
func (d *UDPDesyncer) Desync(
	ctx context.Context,
	rConn net.Conn,
	opts *config.UDPOptions,
	connOpts *config.ConnOptions,
) (int, error) {
	if d == nil || opts.Skip {
		return 0, nil
	}

	logger := logging.WithLocalScope(ctx, d.logger, "udp_desync")

	if opts.FakePreflight == 0 || d.hops == nil || d.writer == nil {
		return 0, nil
	}

	dstIP := rConn.RemoteAddr().(*net.UDPAddr).IP
	if linkScoped(dstIP) {
		logLinkScoped(logger, dstIP)
		return 0, nil
	}
	if err := d.caps.CanFake(dstIP); err != nil {
		logCannotFake(logger, dstIP, err)
		return 0, nil
	}
	est := d.hops.Lookup(ProtoUDP, dstIP)
	if onLocalLink(est) {
		if d.hops.MarkWarned(ProtoUDP, dstIP) {
			warnLocalLink(logger, dstIP)
		} else {
			logger.Trace().Msg("server is on the local link, skipping fake packets")
		}
		return 0, nil
	}
	policy := HopPolicy{ //exhaustruct:enforce
		Default: connOpts.HopCountDefault,
		Min:     connOpts.HopCountMin,
		Max:     connOpts.HopCountMax,
		Offset:  connOpts.HopCountOffset,
	}
	oTTL := policy.TTL(est)

	var totalSent int
	for range opts.FakePreflight {
		err := d.writeFake(rConn, oTTL, opts.FakePacket)
		if err != nil {
			logger.Warn().Err(err).Msg("failed to send fake packet")
			continue
		}
		totalSent += len(opts.FakePacket)
	}

	if totalSent > 0 {
		logger.Debug().
			Uint8("count", opts.FakePreflight).
			Int("bytes", totalSent).
			Stringer("hop_source", est.Source).
			Uint8("hops", policy.Hops(est)).
			Uint8("ttl", oTTL).
			Msg("sent fake packets")
	}

	return totalSent, nil
}

// writeFake sends payload as a fake datagram with hop limit ttl on the
// flow of rConn.
func (d *UDPDesyncer) writeFake(rConn net.Conn, ttl uint8, payload []byte) error {
	// Same 5-tuple as the real flow, so DPI tracks the fakes with it.
	src, dst, err := udpEndpoints(rConn.LocalAddr(), rConn.RemoteAddr(), ttl)
	if err != nil {
		return err
	}
	return d.writer.WriteUDP(inject.UDPDatagram{
		Src:      src,
		Dst:      dst,
		HopLimit: ttl,
		Payload:  payload,
	})
}
