package desync

import (
	"context"
	"net"
	"net/netip"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/logging"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/packetio/inject"
)

// UDPFakeWriter sends the fake UDP datagrams desyncers build.
// inject.Senders implements it in production. The interface exists so that
// tests can record the datagrams instead of sending them, as TCPFakeWriter
// lets them do for TCP.
type UDPFakeWriter interface {
	WriteUDP(d inject.UDPDatagram) error
}

var _ UDPFakeWriter = inject.Senders{}

type UDPDesyncer struct {
	logger zerolog.Logger
	writer UDPFakeWriter
	hops   HopRegistry
	caps   FakeCapability
}

// NewUDPDesyncer returns a desyncer that sends fake packets with writer,
// to the destinations caps allows; a nil caps allows every destination.
func NewUDPDesyncer(
	logger zerolog.Logger,
	writer UDPFakeWriter,
	hops HopRegistry,
	caps FakeCapability,
) *UDPDesyncer {
	return &UDPDesyncer{logger: logger, writer: writer, hops: hops, caps: caps}
}

// PreparePassiveLearning registers addrs, the addresses a flow is about to
// send to, so that the sniffers learn their hop count from the replies;
// they learn nothing for an address that is not registered. The caller
// decides whether the flow may send fakes. It does nothing when d or its
// hop registry is nil.
func (d *UDPDesyncer) PreparePassiveLearning(addrs []netip.Addr) {
	if d == nil || d.hops == nil {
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
	fakeTTL *config.FakeTTLOptions,
) (int, error) {
	if d == nil || opts.Skip {
		return 0, nil
	}

	logger := logging.WithLocalScope(ctx, d.logger, "udp_desync")

	if opts.FakePreflight == 0 || d.hops == nil || d.writer == nil {
		return 0, nil
	}

	oTTL, est, ok := d.fakeTTLFor(logger, rConn, fakeTTL)
	if !ok {
		return 0, nil
	}

	var totalSent int
	for range opts.FakePreflight {
		err := d.writeFake(rConn, oTTL, opts.FakePreflightData)
		if err != nil {
			logger.Warn().Err(err).Msg("failed to send fake packet")
			continue
		}
		totalSent += len(opts.FakePreflightData)
	}

	if totalSent > 0 {
		logger.Debug().
			Uint8("count", opts.FakePreflight).
			Int("bytes", totalSent).
			EmbedObject(est).
			Uint8("ttl", oTTL).
			Msg("sent fake packets")
	}

	return totalSent, nil
}

// fakeTTLFor applies the gates that every UDP fake shares and returns the
// hop limit for fakes on the flow of rConn, with the hop estimate it comes
// from. ok is false, after logging why at debug level, when fakes must not
// be sent to the server.
func (d *UDPDesyncer) fakeTTLFor(
	logger zerolog.Logger,
	rConn net.Conn,
	fakeTTL *config.FakeTTLOptions,
) (ttl uint8, est HopEstimate, ok bool) {
	dstIP := rConn.RemoteAddr().(*net.UDPAddr).IP
	// A link-scoped destination is reached without a router, so no DPI can
	// sit before it and fakes are pointless.
	if netutil.IsLinkScoped(dstIP) {
		logger.Debug().
			Str("dst", dstIP.String()).
			Msg("link-local or multicast destination, skipping fake packets")
		return 0, HopEstimate{}, false
	}
	if d.caps != nil {
		if err := d.caps.Check(dstIP); err != nil {
			logger.Debug().
				Str("dst", dstIP.String()).
				Err(err).
				Msg("skipping fake packets")
			return 0, HopEstimate{}, false
		}
	}
	est = d.hops.Lookup(ProtoUDP, dstIP)
	// No TTL can stop a fake packet before a server on the local link, and
	// no DPI can sit in between, so fakes are pointless and only risk the
	// connection. It also reveals a wrong hop count when the server is not
	// meant to be local.
	if est.OnLocalLink() {
		logger.Debug().
			Str("dst", dstIP.String()).
			Msg("server is on the local link, skipping fake packets")
		return 0, HopEstimate{}, false
	}
	policy := FakeTTLPolicy{ //exhaustruct:enforce
		Default: fakeTTL.Default,
		Offset:  fakeTTL.Offset,
		Min:     fakeTTL.Min,
		Max:     fakeTTL.Max,
	}
	return policy.TTL(est), est, true
}

// writeFake sends payload as a fake datagram with hop limit ttl on the
// flow of rConn.
func (d *UDPDesyncer) writeFake(rConn net.Conn, ttl uint8, payload []byte) error {
	// Same 5-tuple as the real flow, so DPI tracks the fakes with it.
	src, dst, err := udpEndpoints(rConn.LocalAddr(), rConn.RemoteAddr())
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
