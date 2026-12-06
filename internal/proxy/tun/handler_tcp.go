package tun

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"time"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/desync"
	"github.com/xvzc/spoofdpi/internal/logging"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/proto"
	"github.com/xvzc/spoofdpi/internal/proxy"
)

type TCPHandler struct {
	logger   zerolog.Logger
	selector *proxy.RuleSelector
	desyncer *desync.TLSDesyncer
	alerts   *proxy.TLSAlertWatcher
	// bind pins each dial to the physical egress, so it does not loop
	// back into the TUN.
	bind netutil.BindFunc
	// firstByteWait is how long Handle waits for the first byte of the
	// client to tell TLS from other TCP.
	firstByteWait time.Duration
	// dial connects to the destination; it is netutil.DialFastest.
	dial func(
		ctx context.Context,
		network string,
		addrs []netip.Addr,
		port int,
		o netutil.DialOptions,
	) (net.Conn, error)
}

// firstByteWait is the default of TCPHandler.firstByteWait. A client on
// the TUN sends its ClientHello as soon as the local stack accepts the
// connection, so a second is ample; a client of a protocol where the
// server speaks first is relayed after it.
const firstByteWait = time.Second

func NewTCPHandler(
	logger zerolog.Logger,
	desyncer *desync.TLSDesyncer,
	alerts *proxy.TLSAlertWatcher,
	selector *proxy.RuleSelector,
	bind netutil.BindFunc,
) *TCPHandler {
	return &TCPHandler{
		logger:   logger,
		selector: selector,
		desyncer: desyncer,
		alerts:   alerts,
		bind:     bind,

		firstByteWait: firstByteWait,
		dial:          netutil.DialFastest,
	}
}

// Dial connects to dst before the client's connection is accepted, so a
// destination that cannot be reached is refused to the client. Only the
// address of dst is known then, so the rule matched by the address alone
// gives the timeout of the dial. It returns that selection, which Handle
// is given with the connection.
func (h *TCPHandler) Dial(
	ctx context.Context,
	dst netip.AddrPort,
) (net.Conn, proxy.RuleSelection, error) {
	logger := logging.WithLocalScope(ctx, h.logger, "tcp")

	addrs := []netip.Addr{dst.Addr()}
	addrSel := h.selector.Select(logger, "", addrs, proxy.RuleSelection{})

	// The sniffer learns the hop count and sequence numbers of a connection
	// from its SYN/ACK only for a registered destination, and the SNI, whose
	// rule may send fakes, comes after it: dst is registered whatever the
	// rule.
	h.desyncer.PreparePassiveLearning(addrs)

	rConn, err := h.dial(ctx, "tcp", addrs, int(dst.Port()), netutil.DialOptions{
		Timeout: addrSel.Config.Conn.TCPTimeout,
		Bind:    h.bind,
		Control: netutil.NoAutoFlowLabelControl(logger),
	})
	if err != nil {
		logger.WithLevel(dialFailureLevel(ctx, err)).Msgf("failed to dial %v", err)
		return nil, proxy.RuleSelection{}, err
	}

	return rConn, addrSel, nil
}

// dialFailureLevel returns the log level of the dial failure err: debug
// when ctx ended, as at shutdown, warn when the destination refused the
// connection, could not be reached or did not answer in time, and error
// otherwise.
func dialFailureLevel(ctx context.Context, err error) zerolog.Level {
	var netErr net.Error
	switch {
	case ctx.Err() != nil:
		return zerolog.DebugLevel
	case errors.Is(err, syscall.ECONNREFUSED),
		errors.Is(err, syscall.EHOSTUNREACH),
		errors.Is(err, syscall.ENETUNREACH),
		errors.As(err, &netErr) && netErr.Timeout():
		return zerolog.WarnLevel
	default:
		return zerolog.ErrorLevel
	}
}

// Handle relays lConn, the client's connection, to rConn, the connection
// Dial made to dst, and closes both when it returns. addrSel is the
// selection Dial returned with rConn. A TLS ClientHello is desynced with
// the rule selected by its SNI, or with addrSel if it has none. Other data
// is relayed as it is.
func (h *TCPHandler) Handle(
	ctx context.Context,
	lConn net.Conn,
	rConn net.Conn,
	dst netip.AddrPort,
	addrSel proxy.RuleSelection,
) {
	defer netutil.CloseConns(lConn, rConn)

	logger := logging.WithLocalScope(ctx, h.logger, "tcp")

	logger.Debug().
		Str("local", rConn.LocalAddr().String()).
		Str("remote", rConn.RemoteAddr().String()).
		Msg("new remote conn")

	// Wait a while for the first byte, to tell TLS from other TCP. A
	// client that sends nothing by then may be waiting for the server to
	// speak first, as in SSH, and is relayed as other TCP.
	_ = lConn.SetReadDeadline(time.Now().Add(h.firstByteWait))
	lBufferedConn := netutil.NewBufferedConn(lConn)
	buf, err := lBufferedConn.Peek(1)
	_ = lConn.SetReadDeadline(time.Time{})
	// gonet reports the deadline as a net.Error that times out, not as
	// os.ErrDeadlineExceeded.
	var netErr net.Error
	if err != nil && (!errors.As(err, &netErr) || !netErr.Timeout()) {
		return
	}

	// Check if it's a TLS Handshake (Content Type 0x16)
	if err == nil && buf[0] == 0x16 {
		logger.Debug().Msg("detected tls handshake")
		if err := h.handleTLS(
			ctx,
			logger,
			lBufferedConn,
			rConn,
			dst,
			addrSel,
		); err != nil {
			logger.Debug().Err(err).Msg("tls handler failed")
		}
		return
	}

	err = netutil.RelayBidirectional(
		ctx,
		logger,
		lBufferedConn,
		rConn,
		netutil.RelayOptions{},
	)
	if err != nil {
		logger.Error().Err(err).Msg("error handling request")
	}
}

func (h *TCPHandler) handleTLS(
	ctx context.Context,
	logger zerolog.Logger,
	lConn net.Conn,
	rConn net.Conn,
	dst netip.AddrPort,
	addrSel proxy.RuleSelection,
) error {
	// Read ClientHello
	tlsMsg, err := proto.ReadTLSMessage(lConn)
	if err != nil {
		return err
	}

	if !tlsMsg.IsClientHello() {
		logger.Debug().
			Int("len", tlsMsg.Len()).
			Msg("not a client hello. fallback to pure tcp")
		if _, err := rConn.Write(tlsMsg.Raw()); err != nil {
			return fmt.Errorf("failed to write initial bytes to remote: %w", err)
		}
		return netutil.RelayBidirectional(ctx, logger, lConn, rConn, netutil.RelayOptions{})
	}

	// The SNI is optional, and never an IP literal (RFC 6066 section 3),
	// so a client that connects to an address sends none.
	sni := proxy.SNI(tlsMsg)
	var cfg *config.RuntimeConfig
	if sni != "" {
		// The SNI is matched as the domain name. The rule of the address
		// was logged at Dial, so only another rule is logged.
		cfg = h.selector.Select(logger, sni, []netip.Addr{dst.Addr()}, addrSel).Config
	} else {
		// The rule matched by the address was selected and logged at Dial,
		// and still applies.
		logger.Debug().Msg("no sni in client hello")
		cfg = addrSel.Config
	}

	// Send ClientHello with Desync
	if _, err := h.desyncer.Desync(
		ctx,
		rConn,
		tlsMsg,
		&cfg.Desync.TLS,
		cfg.Desync.SafeSNI,
		&cfg.Desync.FakeTTL,
	); err != nil {
		return err
	}

	// Tunnel rest
	// The destination address is passed as the host, not a name, so the
	// report drops it as an IP literal when there is no SNI.
	inspectReply := h.alerts.Inspector(logger, rConn, sni, dst.Addr().String())

	return netutil.RelayBidirectional(ctx, logger, lConn, rConn, netutil.RelayOptions{
		OnFirstReply: inspectReply,
	})
}
