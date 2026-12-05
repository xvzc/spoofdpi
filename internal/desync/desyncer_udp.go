package desync

import (
	"context"
	"net"
	"net/netip"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/logging"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/proto"
)

// UDPDesyncer sends fake datagrams before the data of a UDP flow: DesyncPlain
// for a flow that is not QUIC, DesyncQUIC for a QUIC flow. It decides whether
// a flow gets fakes, what they carry and which TTL they get; the
// udpFakeSender of the UDPStack's writer sends them. Both methods share the
// readiness check, the gates and the TTL policy, and the hop registry.
type UDPDesyncer struct {
	logger zerolog.Logger
	fakes  udpFakeSender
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
	return &UDPDesyncer{
		logger: logger,
		fakes:  udpFakeSender{writer: writer},
		hops:   hops,
		caps:   caps,
	}
}

// PreparePassiveLearning registers addrs, the addresses a flow is about to
// send to, so that the sniffers learn their hop count from the replies;
// they learn nothing for an address that is not registered. The caller
// decides whether the flow may send fakes. It does nothing when d or its
// hop registry is nil.
//
// The registration serves plain and QUIC flows alike, as they share the
// hop registry.
func (d *UDPDesyncer) PreparePassiveLearning(addrs []netip.Addr) {
	if d == nil || d.hops == nil {
		return
	}
	d.hops.Register(ProtoUDP, addrs)
}

// DesyncPlain sends fake packets on the flow of rConn, the connection to the
// server, for a flow that is not QUIC. It sends none when d is nil or
// opts.Skip is set; the caller sends the real payload either way.
func (d *UDPDesyncer) DesyncPlain(
	ctx context.Context,
	rConn net.Conn,
	opts *config.UDPOptions,
	fakeTTL *config.FakeTTLOptions,
) (int, error) {
	if d == nil || opts.Skip {
		return 0, nil
	}

	logger := logging.WithLocalScope(ctx, d.logger, "udp_desync")

	if opts.FakePreflight == 0 || !d.ready() {
		return 0, nil
	}

	oTTL, est, ok := d.fakeTTL(logger, rConn, fakeTTL)
	if !ok {
		return 0, nil
	}

	return d.fakes.sendCopies(
		logger, rConn, oTTL, est, opts.FakePreflight, opts.FakePreflightData,
	), nil
}

// DesyncQUIC sends fake client Initials on the flow of rConn, the connection
// to the server, before the caller forwards the real datagrams. It sends
// none when d is nil or opts does not use fakes, and when the destination
// fails the gates that DesyncPlain applies.
//
// spec describes the real flow: its version, connection ID lengths and first
// datagram size. The fakes match them so that DPI parses a fake like the
// real Initial and tracks them as the same kind of flow. DesyncQUIC sets
// spec.SNI to safeSNI, so a fake never names the real destination.
//
// The fake is built once and sent opts.FakePreflight times: reusing it saves
// building and sealing a fake per copy, and DPI gains nothing from copies
// that differ. It has its own random DCID, so a server that sees it, if the
// TTL does not stop it, takes it for another connection and drops or
// answers it without disturbing the real one. A fake that cannot be built
// is logged and skipped, so the flow continues without fakes.
//
// It returns the number of bytes sent. As in DesyncPlain, a datagram that
// fails to send is logged and skipped, not returned.
func (d *UDPDesyncer) DesyncQUIC(
	ctx context.Context,
	rConn net.Conn,
	spec proto.QUICFakeSpec,
	opts *config.QUICOptions,
	safeSNI string,
	fakeTTL *config.FakeTTLOptions,
) (int, error) {
	if d == nil || !opts.UsesFakes() || !d.ready() {
		return 0, nil
	}

	logger := logging.WithLocalScope(ctx, d.logger, "quic_desync")

	oTTL, est, ok := d.fakeTTL(logger, rConn, fakeTTL)
	if !ok {
		return 0, nil
	}

	spec.SNI = safeSNI
	fake, err := proto.NewQUICFakeInitial(spec)
	if err != nil {
		logger.Warn().Err(err).Msg("failed to build fake QUIC Initial")
		return 0, nil
	}

	return d.fakes.sendCopies(logger, rConn, oTTL, est, opts.FakePreflight, fake), nil
}

// ready reports whether d can send fakes at all: it needs a hop registry
// to find the hop limit and a writer to send with.
func (d *UDPDesyncer) ready() bool {
	return d.hops != nil && d.fakes.writer != nil
}

// fakeTTL applies the gates that every UDP fake shares and returns the
// hop limit for fakes on the flow of rConn, with the hop estimate it comes
// from. ok is false, after logging why at debug level, when fakes must not
// be sent to the server.
func (d *UDPDesyncer) fakeTTL(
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
	return policy.CalcFakeTTL(est), est, true
}
