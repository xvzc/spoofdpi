package tun

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/desync"
	"github.com/xvzc/spoofdpi/internal/logging"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/proto"
	"github.com/xvzc/spoofdpi/internal/proxy"
)

// maxUDPDatagram is the size of the buffer a datagram of the client is read
// into, so that none is truncated.
const maxUDPDatagram = 65535

type UDPHandler struct {
	logger   zerolog.Logger
	desyncer *desync.UDPDesyncer
	selector *proxy.RuleSelector
	// bind pins each dial to the physical egress, so it does not loop
	// back into the TUN.
	bind netutil.BindFunc
	// helloWait is how long Handle holds a flow, from its start, for the
	// first datagram and, for QUIC, for the rest of the ClientHello.
	helloWait time.Duration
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

		helloWait: proxy.QUICHelloWait,
	}
}

// heldFlow is the start of a flow that Handle reads before it dials.
type heldFlow struct {
	// cfg is the config of the rule selected for the flow.
	cfg *config.RuntimeConfig
	// hello gathered the ClientHello of a QUIC flow; it is nil for other
	// UDP.
	hello *proxy.QUICHello
	// held are the datagrams read so far, in arrival order.
	held [][]byte
}

// Handle relays lConn, the client's flow, to dst, and closes lConn when it
// returns. A flow whose first datagram is a QUIC client Initial is held
// until its ClientHello is complete, so that the rule is selected by its
// SNI, and gets the QUIC options of that rule; other UDP gets the UDP
// options of the rule of dst's address.
func (h *UDPHandler) Handle(
	ctx context.Context,
	lConn net.Conn,
	dst netip.AddrPort,
) {
	defer netutil.CloseConns(lConn)

	logger := logging.WithLocalScope(ctx, h.logger, "udp")

	// Addr-based rule matching; no name is given.
	addrs := []netip.Addr{dst.Addr()}
	addrSel := h.selector.Select(logger, "", addrs)

	// The flow is held before the dial: the rule, which decides whether the
	// flow is dropped and which fakes go before it, may come from the SNI.
	flow, ok := h.readFlow(logger, lConn, addrs, addrSel)
	if !ok {
		return
	}
	cfg := flow.cfg
	isQUIC := flow.hello != nil

	// Skip wins over the mode: a skipped QUIC flow is relayed as it is.
	if isQUIC && !cfg.Desync.QUIC.Skip && cfg.Desync.QUIC.Mode == config.QUICModeDrop {
		logger.Debug().Int("datagrams", len(flow.held)).Msg("dropping quic flow")
		discardUDP(ctx, lConn, cfg.Conn.UDPIdleTimeout)
		return
	}

	sendsFakes := !cfg.Desync.UDP.Skip && cfg.Desync.UDP.FakePreflight > 0
	if isQUIC {
		sendsFakes = cfg.Desync.QUIC.UsesFakes()
	}
	// The hop count is learned only for a destination that fakes may be sent
	// to, so that the others do not evict it from the hop estimator.
	if sendsFakes {
		h.desyncer.PreparePassiveLearning(addrs)
	}

	// Dial remote connection. The dial takes nothing from the rule, so it
	// waits for the hold, which may select another rule, at no cost.
	rawConn, err := netutil.DialFastest(
		ctx, "udp", addrs, int(dst.Port()), netutil.DialOptions{
			Bind:    h.bind,
			Control: netutil.NoAutoFlowLabelControl(logger),
		},
	)
	if err != nil {
		logger.WithLevel(dialFailureLevel(ctx, err)).
			Err(err).
			Msgf("error dialing to %s", dst.String())
		return
	}

	logger.Debug().
		Str("local", rawConn.LocalAddr().String()).
		Msgf("new remote conn (%s -> %s)", lConn.RemoteAddr(), rawConn.RemoteAddr())

	timeout := cfg.Conn.UDPIdleTimeout

	// Fakes share the flow, so the ICMP replies to them reach this socket.
	rConnWrapped := netutil.NewIdleTimeoutConn(
		netutil.NewICMPTolerantConn(rawConn),
		timeout,
	)
	lConnWrapped := netutil.NewIdleTimeoutConn(lConn, timeout)

	// The fakes go before the held datagrams, so DPI sees a fake first.
	if isQUIC {
		_, _ = h.desyncer.DesyncQUIC(
			ctx,
			rConnWrapped,
			flow.hello.FakeSpec(""),
			&cfg.Desync.QUIC,
			cfg.Desync.SafeSNI,
			&cfg.Desync.FakeTTL,
		)
	} else {
		_, _ = h.desyncer.DesyncPlain(
			ctx,
			rConnWrapped,
			&cfg.Desync.UDP,
			&cfg.Desync.FakeTTL,
		)
	}

	// The held datagrams go in arrival order, before the relay forwards the
	// ones that came after them.
	for _, d := range flow.held {
		if _, err := rConnWrapped.Write(d); err != nil {
			logger.Debug().
				Str("dir", "out").
				Int("size", len(d)).
				Err(err).
				Msg("dropped a datagram")
		}
	}

	err = netutil.RelayUDPBidirectional(ctx, logger, lConnWrapped, rConnWrapped)
	if err != nil {
		logger.Error().Err(err).Msg("error handling request")
	}
}

// readFlow reads the start of the flow lConn within h.helloWait, and
// selects its rule: by the SNI of a QUIC ClientHello, else addrSel, the
// rule of addrs. It reports false when the flow ended or sent nothing in
// time.
func (h *UDPHandler) readFlow(
	logger zerolog.Logger,
	lConn net.Conn,
	addrs []netip.Addr,
	addrSel proxy.RuleSelection,
) (heldFlow, bool) {
	_ = lConn.SetReadDeadline(time.Now().Add(h.helloWait))
	defer func() { _ = lConn.SetReadDeadline(time.Time{}) }()

	buf := make([]byte, maxUDPDatagram)
	n, err := lConn.Read(buf)
	if err != nil {
		logger.Debug().Err(err).Msg("no first datagram")
		return heldFlow{}, false
	}
	first := buf[:n]

	hdr, isQUIC := proto.IsQUICClientInitial(first)
	if !isQUIC {
		return heldFlow{cfg: addrSel.Config, held: [][]byte{bytes.Clone(first)}}, true
	}
	logger.Debug().
		Str("version", fmt.Sprintf("%#x", hdr.Version)).
		Msg("detected quic initial")

	hello, state := proxy.NewQUICHello(first, hdr)
	for state == proxy.QUICHelloMore {
		n, err := lConn.Read(buf)
		if err != nil {
			// gonet reports the deadline as a net.Error that times out, not
			// as os.ErrDeadlineExceeded.
			var netErr net.Error
			if !errors.As(err, &netErr) || !netErr.Timeout() {
				logger.Debug().Err(err).Msg("quic flow ended during the hold")
				return heldFlow{}, false
			}
			hello.Expire()
			state = proxy.QUICHelloFailed
			break
		}
		state = hello.Add(buf[:n])
	}

	flow := heldFlow{cfg: addrSel.Config, hello: hello, held: hello.Held()}
	switch {
	case state == proxy.QUICHelloFailed:
		logger.Debug().
			Err(hello.Err()).
			Int("datagrams", len(flow.held)).
			Msg("quic client hello not read; using the address rule")
	case hello.SNI() == "":
		logger.Debug().Msg("no sni in quic client hello")
	default:
		// The rule of the address was logged by Select, so only another
		// rule is logged.
		flow.cfg = h.selector.Reselect(logger, hello.SNI(), addrs, addrSel).Config
	}
	return flow, true
}

// discardUDP reads and discards the datagrams of lConn until it is idle for
// timeout, ends, or ctx is done. Reading them, rather than closing lConn at
// once, keeps the client's retransmissions on this flow instead of starting
// new ones.
func discardUDP(ctx context.Context, lConn net.Conn, timeout time.Duration) {
	stop := context.AfterFunc(ctx, func() { _ = lConn.Close() })
	defer stop()

	conn := netutil.NewIdleTimeoutConn(lConn, timeout)
	// The datagrams are thrown away, so a small buffer that truncates them
	// does: a read still takes one whole datagram off the flow.
	buf := make([]byte, 2<<10)
	for {
		if _, err := conn.Read(buf); err != nil {
			return
		}
	}
}
