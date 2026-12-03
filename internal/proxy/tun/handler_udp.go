package tun

import (
	"context"
	"net"
	"net/netip"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/desync"
	"github.com/xvzc/spoofdpi/internal/logging"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/proxy"
)

type UDPHandler struct {
	logger   zerolog.Logger
	desyncer *desync.UDPDesyncer
	selector *proxy.RuleSelector
	// bind pins each dial to the physical egress, so it does not loop
	// back into the TUN.
	bind netutil.BindFunc
}

func NewUDPHandler(
	logger zerolog.Logger,
	desyncer *desync.UDPDesyncer,
	selector *proxy.RuleSelector,
	bind netutil.BindFunc,
) *UDPHandler {
	return &UDPHandler{
		logger:   logger,
		desyncer: desyncer,
		selector: selector,
		bind:     bind,
	}
}

func (h *UDPHandler) Handle(
	ctx context.Context,
	lConn net.Conn,
	dst netip.AddrPort,
) {
	defer netutil.CloseConns(lConn)

	logger := logging.WithLocalScope(ctx, h.logger, "udp")

	// Addr-based rule matching; no name is given.
	addrs := []netip.Addr{dst.Addr()}
	cfg := h.selector.Select(logger, "", addrs).Config

	// The hop count is learned only for a destination that fakes may be sent
	// to, so that the others do not evict it from the hop estimator.
	if cfg.Desync.UDP.FakePreflight > 0 {
		h.desyncer.PreparePassiveLearning(addrs)
	}

	// Dial remote connection
	rawConn, err := netutil.DialFastest(
		ctx, "udp", addrs, int(dst.Port()), netutil.DialOptions{
			Bind:    h.bind,
			Control: netutil.NoAutoFlowLabelControl(logger),
		},
	)
	if err != nil {
		logger.Error().Msgf("error dialing to %s", dst.String())
		return
	}

	timeout := cfg.Conn.UDPIdleTimeout

	// Fakes share the flow, so the ICMP replies to them reach this socket.
	rConnWrapped := netutil.NewIdleTimeoutConn(
		netutil.NewICMPTolerantConn(rawConn),
		timeout,
	)
	lConnWrapped := netutil.NewIdleTimeoutConn(lConn, timeout)

	_, _ = h.desyncer.Desync(ctx, rConnWrapped, &cfg.Desync.UDP, &cfg.Desync.HopCount)

	logger.Debug().
		Str("local", rawConn.LocalAddr().String()).
		Msgf("new remote conn (%s -> %s)", lConn.RemoteAddr(), rConnWrapped.RemoteAddr())

	err = netutil.RelayUDPBidirectional(ctx, logger, lConnWrapped, rConnWrapped)
	if err != nil {
		logger.Error().Err(err).Msg("error handling request")
	}
}
