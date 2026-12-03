package desync

import (
	"context"
	"net"

	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/logging"
	"github.com/xvzc/spoofdpi/internal/proto"
)

// DesyncQUIC sends fake client Initials on the flow of rConn, the connection
// to the server, before the caller forwards the real datagrams. It sends
// none when d is nil or opts does not use fakes, and when the destination
// fails the gates that Desync applies.
//
// spec describes the real flow: its version, connection ID lengths and first
// datagram size. The fakes match them so that DPI parses a fake like the
// real Initial and tracks them as the same kind of flow. DesyncQUIC sets
// spec.SNI to safeSNI, so a fake never names the real destination.
//
// The fake is built once and sent opts.FakePreflight times: reusing it saves
// building and sealing a fake per copy, and DPI gains nothing from copies
// that differ. It has
// its own random DCID, so a server that sees it, if the TTL does not stop
// it, takes it for another connection and drops or answers it without
// disturbing the real one. A fake that cannot be built is logged and
// skipped, so the flow continues without fakes.
//
// It returns the number of bytes sent. As in Desync, a datagram that fails
// to send is logged and skipped, not returned.
func (d *UDPDesyncer) DesyncQUIC(
	ctx context.Context,
	rConn net.Conn,
	spec proto.QUICFakeSpec,
	opts *config.QUICOptions,
	safeSNI string,
	fakeTTL *config.FakeTTLOptions,
) (int, error) {
	if d == nil || !opts.UsesFakes() || d.hops == nil || d.writer == nil {
		return 0, nil
	}

	logger := logging.WithLocalScope(ctx, d.logger, "quic_desync")

	oTTL, est, ok := d.fakeTTLFor(logger, rConn, fakeTTL)
	if !ok {
		return 0, nil
	}

	spec.SNI = safeSNI
	fake, err := proto.NewQUICFakeInitial(spec)
	if err != nil {
		logger.Warn().Err(err).Msg("failed to build fake QUIC Initial")
		return 0, nil
	}

	var totalSent int
	for range opts.FakePreflight {
		if err := d.writeFake(rConn, oTTL, fake); err != nil {
			logger.Warn().Err(err).Msg("failed to send fake packet")
			continue
		}
		totalSent += len(fake)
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
