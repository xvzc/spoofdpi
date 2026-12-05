package socks5

import (
	"container/list"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/desync"
	"github.com/xvzc/spoofdpi/internal/ipv6"
	"github.com/xvzc/spoofdpi/internal/logging"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/proto"
	"github.com/xvzc/spoofdpi/internal/proxy"
)

// maxUDPFlows is how many remote flows one UDP association keeps open.
// Opening another closes the one used least recently.
const maxUDPFlows = 256

type UdpAssociateHandler struct {
	logger   zerolog.Logger
	desyncer *desync.UDPDesyncer
	hosts    *proxy.HostResolver

	// maxFlows is how many remote flows one association keeps open.
	maxFlows int
	// quicHelloWait is the longest a QUIC flow to an IP literal holds its
	// datagrams for its ClientHello.
	quicHelloWait time.Duration
}

func NewUdpAssociateHandler(
	logger zerolog.Logger,
	desyncer *desync.UDPDesyncer,
	hosts *proxy.HostResolver,
) *UdpAssociateHandler {
	return &UdpAssociateHandler{
		logger:        logger,
		desyncer:      desyncer,
		hosts:         hosts,
		maxFlows:      maxUDPFlows,
		quicHelloWait: proxy.QUICHelloWait,
	}
}

func (h *UdpAssociateHandler) Handle(
	ctx context.Context,
	lConn net.Conn,
	req *proto.SOCKS5Request,
) error {
	c := newUdpAssociateConn(h, lConn, req)
	return c.serve(ctx)
}

// udpAssociateConn is one UDP association. It owns the relay socket and the
// remote flows it opens, and closes them all when serve returns: "A UDP
// association terminates when the TCP connection that the UDP ASSOCIATE
// request arrived on terminates" (RFC 1928, section 6).
type udpAssociateConn struct {
	h      *UdpAssociateHandler
	conn   net.Conn
	req    *proto.SOCKS5Request
	logger zerolog.Logger

	relay *net.UDPConn
	// controlDone is closed when the control connection ends.
	controlDone chan struct{}
	// wg tracks the goroutines serve starts.
	wg sync.WaitGroup

	mu sync.Mutex
	// flows holds the open flows by client address and destination.
	flows map[netutil.NATKey]*udpFlow
	// lru orders the flows from the most to the least recently used.
	lru *list.List
}

func newUdpAssociateConn(
	h *UdpAssociateHandler,
	conn net.Conn,
	req *proto.SOCKS5Request,
) *udpAssociateConn {
	return &udpAssociateConn{
		h:     h,
		conn:  conn,
		req:   req,
		flows: make(map[netutil.NATKey]*udpFlow),
		lru:   list.New(),
	}
}

// udpFlow is a connected socket to one destination, for one client address.
type udpFlow struct {
	key  netutil.NATKey
	conn *netutil.IdleTimeoutConn
	elem *list.Element

	// mu guards the fields below, and is held across every write to conn,
	// so that the datagrams of a hold reach the destination before later
	// ones, whether the relay loop or the hold's timer ends it. It is never
	// taken under udpAssociateConn.mu, so that closing a flow does not wait
	// for a hold that is writing, and nothing holding it takes that lock.
	mu sync.Mutex
	// closed is set once the flow is closed; a closed flow gets no hold.
	closed bool
	// hold holds the datagrams of a QUIC flow until its rule is chosen;
	// nil when the flow holds none.
	hold *quicHold
	// drop discards the flow's datagrams: its QUIC rule drops QUIC.
	drop bool
	// quicCfg is the config that the hold of a QUIC flow chose; nil until
	// the hold ends, and for other flows.
	quicCfg *config.RuntimeConfig
}

// quicHold is a QUIC flow that holds its datagrams for its ClientHello.
type quicHold struct {
	hello *proxy.QUICHello
	// timer ends the hold after quicHelloWait; nil when the hold does not
	// wait for the SNI.
	timer *time.Timer
	// addrSel is the selection of the flow's first datagram.
	addrSel proxy.RuleSelection
	// addrs are the addresses the flow is dialed at.
	addrs []netip.Addr
	// bySNI reselects the rule with the SNI, for a flow to an IP literal.
	bySNI bool
}

// closeConn closes f's socket. The caller holds udpAssociateConn.mu and
// unlinks f, so that a flow no longer tracked always has its socket
// closed; the caller then calls stopHold without that lock.
func (f *udpFlow) closeConn() {
	_ = f.conn.Close()
}

// stopHold marks f closed, and stops its hold, discarding the datagrams it
// holds. A hold that ends at the same time, on its timer, either finds no
// hold to end, or ends first: its fakes may still go out, but its writes
// fail on the closed socket.
func (f *udpFlow) stopHold() {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.closed = true
	if f.hold != nil && f.hold.timer != nil {
		f.hold.timer.Stop()
	}
	f.hold = nil
}

func (c *udpAssociateConn) serve(ctx context.Context) error {
	c.logger = logging.WithLocalScope(ctx, c.h.logger, "udp_associate")

	if err := c.listen(); err != nil {
		return err
	}
	defer c.release()

	// Reply with the bound address
	lUDPAddr := c.relay.LocalAddr().(*net.UDPAddr)
	err := proto.SOCKS5SuccessResponse().
		Bind(lUDPAddr.IP).
		Port(lUDPAddr.Port).
		Write(c.conn)
	if err != nil {
		c.logger.Error().Err(err).Msg("failed to write socks5 success reply")
		return err
	}

	c.watchControl()

	return c.relayOutbound(ctx)
}

// listen opens the relay socket on a random port, and writes the failure
// reply when it can't.
func (c *udpAssociateConn) listen() error {
	lTCPAddr := c.conn.LocalAddr().(*net.TCPAddr) // SOCKS5 listens on TCP
	relay, err := net.ListenUDP("udp", &net.UDPAddr{IP: lTCPAddr.IP, Port: 0})
	if err != nil {
		c.logger.Error().Err(err).Msg("failed to create udp listener")
		_ = proto.SOCKS5FailureResponse().Write(c.conn)
		return err
	}
	c.relay = relay

	c.logger.Debug().
		Str("addr", relay.LocalAddr().String()).
		Str("network", relay.LocalAddr().Network()).
		Msg("new conn")

	c.logger.Debug().
		Str("bind_addr", relay.LocalAddr().String()).
		Msg("socks5 udp associate established")

	return nil
}

// watchControl closes the relay socket when the control connection ends,
// which ends relayOutbound.
func (c *udpAssociateConn) watchControl() {
	c.controlDone = make(chan struct{})
	c.wg.Go(func() {
		_, _ = io.Copy(io.Discard, c.conn) // Block until TCP closes
		close(c.controlDone)
		_ = c.relay.Close()
	})
}

// release closes the relay socket and every flow, and waits for the
// goroutines serve started to return.
func (c *udpAssociateConn) release() {
	_ = c.relay.Close()

	c.mu.Lock()
	closed := make([]*udpFlow, 0, len(c.flows))
	for key, f := range c.flows {
		f.closeConn()
		delete(c.flows, key)
		closed = append(closed, f)
	}
	c.lru.Init()
	c.mu.Unlock()

	for _, f := range closed {
		f.stopHold()
	}

	// Unblock watchControl if the control connection is still open.
	_ = c.conn.SetReadDeadline(time.Now())
	c.wg.Wait()
	_ = c.conn.SetReadDeadline(time.Time{})
}

// relayOutbound relays the client's datagrams to their destinations until
// the relay socket is closed.
func (c *udpAssociateConn) relayOutbound(ctx context.Context) error {
	buf := make([]byte, 65535)
	clientIP := c.conn.RemoteAddr().(*net.TCPAddr).IP

	for {
		// Wait for data
		n, srcAddr, err := c.relay.ReadFromUDP(buf)
		if err != nil {
			// Normal closure check
			select {
			case <-c.controlDone:
				return nil
			default:
				if err != io.EOF {
					c.logger.Debug().Err(err).Msg("error reading from udp")
				}
				return err
			}
		}

		// Security: Only accept UDP packets from the same IP that established the TCP connection
		if !srcAddr.IP.Equal(clientIP) {
			c.logger.Debug().
				Str("expected", clientIP.String()).
				Str("actual", srcAddr.IP.String()).
				Msg("dropped udp packet from unexpected ip")
			continue
		}

		c.handleDatagram(ctx, srcAddr, buf[:n])
	}
}

// handleDatagram relays one datagram from the client at srcAddr to the
// destination in its header, with the rule that destination selects.
func (c *udpAssociateConn) handleDatagram(
	ctx context.Context,
	srcAddr *net.UDPAddr,
	datagram []byte,
) {
	// Outbound: Client -> Proxy -> Target
	dstAddrStr, payload, err := parseUDPHeader(datagram)
	if err != nil {
		c.logger.Warn().Err(err).Msg("failed to parse socks5 udp header")
		return
	}

	dstAddr, peerAddr, resolved, ok := c.selectRule(ctx, dstAddrStr)
	if !ok {
		return
	}
	cfg := resolved.Config

	// Key: Client Addr -> Target Addr (Zero Allocation Struct). Names
	// that resolve to the same address share the flow, whichever rule
	// each selects.
	key := netutil.NewNATKey(srcAddr.IP, srcAddr.Port, peerAddr.IP, peerAddr.Port)

	if f, ok := c.fetchFlow(key); ok {
		c.logger.Debug().
			Str("key", fmt.Sprintf("%s > %s", srcAddr.String(), peerAddr.String())).
			Msg("session cache hit")

		c.forward(ctx, f, payload, cfg)
		return
	}

	c.logger.Debug().
		Str("key", fmt.Sprintf("%s > %s", srcAddr.String(), peerAddr.String())).
		Msg("session cache miss")

	hdr, isQUIC := proto.IsQUICClientInitial(payload)
	f, err := c.openFlow(ctx, key, srcAddr, dstAddr, peerAddr, cfg, isQUIC)
	if err != nil {
		c.logger.Warn().Err(err).Str("addr", dstAddrStr).Msg("failed to dial udp target")
		return
	}

	if isQUIC {
		c.startQUICHold(ctx, f, payload, hdr, dstAddr, resolved)
		return
	}

	// Write payload to target
	c.write(f, payload)
}

// write writes payload to f's destination. The caller holds f.mu, or f is
// not a QUIC flow.
func (c *udpAssociateConn) write(f *udpFlow, payload []byte) {
	if _, err := f.conn.Write(payload); err != nil {
		c.logger.Warn().Err(err).Msg("failed to write udp to target")
	}
}

// forward writes payload, a datagram on f that selected cfg, to f's
// destination, unless f holds its datagrams, which adds payload to the
// hold, or drops them.
func (c *udpAssociateConn) forward(
	ctx context.Context,
	f *udpFlow,
	payload []byte,
	cfg *config.RuntimeConfig,
) {
	// Under f.mu, so that payload follows the datagrams that a hold ending
	// at the same time, on its timer, writes.
	f.mu.Lock()
	defer f.mu.Unlock()

	// The flow idles out after the timeout of the rule its latest datagram
	// selected, except a QUIC flow, which keeps the rule its hold chose.
	if f.quicCfg != nil {
		cfg = f.quicCfg
	}
	f.conn.SetTimeout(cfg.Conn.UDPIdleTimeout)

	switch {
	case f.hold != nil:
		if f.hold.hello.Add(payload) != proxy.QUICHelloMore {
			c.finishQUICHold(ctx, f)
		}
	case f.drop:
	default:
		c.write(f, payload)
	}
}

// startQUICHold starts the hold of f, the QUIC flow to dstAddr whose first
// datagram, first, is a client Initial with the long header hdr and
// selected the rule of resolved.
//
// A flow to an IP literal holds its datagrams until its ClientHello is read,
// for at most quicHelloWait, so that the rule of its SNI applies. A flow to a
// name keeps the rule of the name, as CONNECT does, and ends the hold at
// once: the hold then only gives the fakes the shape of first.
func (c *udpAssociateConn) startQUICHold(
	ctx context.Context,
	f *udpFlow,
	first []byte,
	hdr proto.QUICLongHeader,
	dstAddr *net.UDPAddr,
	resolved proxy.ResolvedHost,
) {
	c.logger.Debug().Msg("detected quic initial")

	hello, state := proxy.NewQUICHello(first, hdr)

	// The timer's function takes f.mu, so it sees the hold set here.
	f.mu.Lock()
	defer f.mu.Unlock()

	// relayInbound may have closed the flow already; stopHold has then run,
	// and would not stop a hold or a timer set now.
	if f.closed {
		return
	}
	f.hold = &quicHold{
		hello:   hello,
		addrSel: proxy.RuleSelection{Rule: resolved.Rule, Config: resolved.Config},
		addrs:   []netip.Addr{dstAddr.AddrPort().Addr().Unmap()},
		bySNI:   !resolved.IsName,
	}
	if f.hold.bySNI && state == proxy.QUICHelloMore {
		f.hold.timer = time.AfterFunc(c.h.quicHelloWait, func() {
			c.expireQUICHold(ctx, f)
		})
		return
	}
	c.finishQUICHold(ctx, f)
}

// expireQUICHold ends the hold of f when its wait ends, with the address
// rule if the ClientHello is not complete.
func (c *udpAssociateConn) expireQUICHold(ctx context.Context, f *udpFlow) {
	f.mu.Lock()
	defer f.mu.Unlock()

	// The hold may have ended, or the flow been closed, since the timer
	// fired.
	if f.hold == nil {
		return
	}
	f.hold.hello.Expire()
	c.finishQUICHold(ctx, f)
}

// finishQUICHold ends the hold of f: it chooses the flow's rule, then
// drops the flow when the rule drops QUIC, or sends the rule's fakes and
// writes the held datagrams in arrival order. The caller holds f.mu, so the
// held datagrams are written before any later one. It does nothing once
// the hold has ended.
func (c *udpAssociateConn) finishQUICHold(ctx context.Context, f *udpFlow) {
	hold := f.hold
	if hold == nil {
		return
	}
	f.hold = nil
	if hold.timer != nil {
		hold.timer.Stop()
	}

	cfg := c.quicHoldConfig(hold)
	f.quicCfg = cfg
	f.conn.SetTimeout(cfg.Conn.UDPIdleTimeout)
	quic := &cfg.Desync.QUIC

	// The flow is not closed: it idles out like any other, after the
	// timeout of its rule, and its later datagrams are discarded until then.
	if !quic.Skip && quic.Mode == config.QUICModeDrop {
		c.logger.Debug().Msg("dropping quic flow")
		f.drop = true
		return
	}

	// The hop count is learned only for a destination that fakes may be sent
	// to, so that the others do not evict it from the hop estimator.
	if quic.UsesFakes() {
		c.h.desyncer.PreparePassiveLearning(hold.addrs)
	}
	_, _ = c.h.desyncer.DesyncQUIC(
		ctx,
		f.conn.Conn,
		hold.hello.FakeSpec(""),
		quic,
		cfg.Desync.SafeSNI,
		&cfg.Desync.FakeTTL,
	)
	for _, datagram := range hold.hello.Held() {
		c.write(f, datagram)
	}
}

// quicHoldConfig returns the config of the flow of hold: the rule of its
// SNI, when the flow is to an IP literal and its ClientHello has one, else
// the rule of its first datagram.
func (c *udpAssociateConn) quicHoldConfig(hold *quicHold) *config.RuntimeConfig {
	if !hold.bySNI {
		return hold.addrSel.Config
	}

	hello := hold.hello
	if err := hello.Err(); err != nil {
		c.logger.Debug().
			Err(err).
			Int("datagrams", len(hello.Held())).
			Msg("quic client hello not read; using the address rule")
		return hold.addrSel.Config
	}
	if hello.SNI() == "" {
		// The rule of the address was selected and logged with the first
		// datagram, and still applies.
		c.logger.Debug().Msg("no sni in quic client hello")
		return hold.addrSel.Config
	}

	// The SNI is matched as the domain name. The rule of the address was
	// logged with the first datagram, so only another rule is logged.
	return c.h.hosts.Selector.Reselect(
		c.logger,
		hello.SNI(),
		hold.addrs,
		hold.addrSel,
	).Config
}

// selectRule resolves a datagram's destination and selects its rule. It
// returns the address to send the datagram to; the address the client
// knows it by, which keys the flow and heads the replies: the IP literal
// the client sent, when it did, as an IPv4 literal is sent to its NAT64
// address on an IPv6-only network, else the address sent to; and the
// destination as resolved, with the selected rule and its config. It
// reports false when the datagram is to be dropped.
func (c *udpAssociateConn) selectRule(
	ctx context.Context,
	dstAddrStr string,
) (dstAddr, peerAddr *net.UDPAddr, resolved proxy.ResolvedHost, ok bool) {
	// parseUDPHeader writes the host and a numeric port.
	dstHost, dstPortStr, _ := net.SplitHostPort(dstAddrStr)
	if dstHost == "" {
		c.logger.Debug().Msg("dropped udp packet with an empty domain name")
		return nil, nil, proxy.ResolvedHost{}, false
	}
	port, _ := strconv.ParseUint(dstPortStr, 10, 16)
	dstPort := int(port)

	// Flows are dialed and keyed without a zone, so a zoned literal sent as
	// a name, and a link-local address, which is reachable only with a zone,
	// are dropped instead of being looked up or dialed.
	if addr, err := netip.ParseAddr(dstHost); err == nil &&
		(addr.Zone() != "" || ipv6.NeedsZone(addr)) {
		c.logger.Debug().
			Str("addr", dstAddrStr).
			Msg("dropped udp packet to a link-local or zoned address")
		return nil, nil, proxy.ResolvedHost{}, false
	}

	// A domain name is resolved first, then the rule is selected the way
	// it is for CONNECT: with the whole answer and the rule the name
	// matches. A datagram goes to one address: the first one that the rule
	// lets it be sent to, from the answer in the order of RFC 6724, or
	// from its NAT64 form on an IPv6-only network.
	resolved, err := c.h.hosts.Resolve(ctx, c.logger, dstHost)
	if err != nil {
		c.logger.Warn().
			Err(err).
			Str("addr", dstAddrStr).
			Msg("failed to resolve udp target")
		return nil, nil, proxy.ResolvedHost{}, false
	}
	allowed, err := c.h.hosts.FilterIPv6Destinations(resolved)
	if err != nil {
		c.logger.Debug().Err(err).Str("addr", dstAddrStr).Msg("dropped udp packet")
		return nil, nil, proxy.ResolvedHost{}, false
	}
	if len(allowed) == 0 || allowed[0].IsUnspecified() {
		c.logger.Debug().
			Str("addr", dstAddrStr).
			Msg("dropped udp packet to an unspecified address")
		return nil, nil, proxy.ResolvedHost{}, false
	}
	// TODO: set Zone: allowed[0].Zone() once DNS answers keep link-local
	// zones; see the TODO in dns/system.go.
	dstAddr = &net.UDPAddr{IP: allowed[0].AsSlice(), Port: dstPort}

	peerAddr = dstAddr
	if !resolved.IsName {
		peerAddr = &net.UDPAddr{IP: net.ParseIP(dstHost), Port: dstPort}
	}
	return dstAddr, peerAddr, resolved, true
}

// fetchFlow returns the open flow for key and marks it the most recently
// used.
func (c *udpAssociateConn) fetchFlow(key netutil.NATKey) (*udpFlow, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	f, ok := c.flows[key]
	if ok {
		c.lru.MoveToFront(f.elem)
	}
	return f, ok
}

// openFlow dials dstAddr for the client at srcAddr, sends the UDP fakes of
// cfg unless the flow is a QUIC one, whose fakes startQUICHold sends, and
// starts relaying the replies to the client, headed with peerAddr, the
// address the client sent the datagram to. When the association already
// has its maximum of flows, it closes the least recently used one.
func (c *udpAssociateConn) openFlow(
	ctx context.Context,
	key netutil.NATKey,
	srcAddr *net.UDPAddr,
	dstAddr *net.UDPAddr,
	peerAddr *net.UDPAddr,
	cfg *config.RuntimeConfig,
	isQUIC bool,
) (*udpFlow, error) {
	dstAddrs := []netip.Addr{dstAddr.AddrPort().Addr().Unmap()}

	// The hop count is learned only for a destination that fakes may be sent
	// to, so that the others do not evict it from the hop estimator.
	if !isQUIC && cfg.Desync.UDP.FakePreflight > 0 {
		c.h.desyncer.PreparePassiveLearning(dstAddrs)
	}

	rRawConn, err := netutil.DialFastest(
		ctx,
		"udp",
		dstAddrs,
		dstAddr.Port,
		netutil.DialOptions{
			Control: netutil.NoAutoFlowLabelControl(c.logger),
		},
	)
	if err != nil {
		return nil, err
	}

	c.logger.Debug().
		Str("local", rRawConn.LocalAddr().String()).
		Str("remote", rRawConn.RemoteAddr().String()).
		Msg("new remote conn")

	// Fakes share the flow, so the ICMP replies to them reach this socket.
	f := &udpFlow{
		key: key,
		conn: netutil.NewIdleTimeoutConn(
			netutil.NewICMPTolerantConn(rRawConn),
			cfg.Conn.UDPIdleTimeout,
		),
	}
	c.addFlow(f)

	// Send fake packets before real payload (UDP desync)
	if !isQUIC {
		_, _ = c.h.desyncer.DesyncPlain(
			ctx,
			f.conn.Conn,
			&cfg.Desync.UDP,
			&cfg.Desync.FakeTTL,
		)
	}

	// f.conn is a connected UDP socket, so all responses come from the
	// single remote, dstAddr.
	c.wg.Go(func() { c.relayInbound(f, srcAddr, peerAddr) })

	return f, nil
}

// addFlow adds f as the most recently used flow, closing the least recently
// used one if the association has its maximum of flows.
func (c *udpAssociateConn) addFlow(f *udpFlow) {
	c.mu.Lock()
	var evicted *udpFlow
	if c.h.maxFlows > 0 && c.lru.Len() >= c.h.maxFlows {
		evicted = c.lru.Remove(c.lru.Back()).(*udpFlow)
		delete(c.flows, evicted.key)
		evicted.closeConn()
	}
	f.elem = c.lru.PushFront(f)
	c.flows[f.key] = f
	c.mu.Unlock()

	if evicted != nil {
		evicted.stopHold()
	}
}

// removeFlow closes f and stops tracking it. A newer flow under the same
// key is left alone.
func (c *udpAssociateConn) removeFlow(f *udpFlow) {
	c.mu.Lock()
	if c.flows[f.key] == f {
		delete(c.flows, f.key)
		c.lru.Remove(f.elem)
	}
	// Closed under mu, so a flow no longer tracked always has its socket
	// closed.
	f.closeConn()
	c.mu.Unlock()

	f.stopHold()
}

// relayInbound relays the replies on f to the client at clientAddr until f
// is closed or idles out.
func (c *udpAssociateConn) relayInbound(
	f *udpFlow,
	clientAddr *net.UDPAddr,
	targetAddr *net.UDPAddr,
) {
	defer c.removeFlow(f)

	respBuf := make([]byte, 65535)
	for {
		// Read via IdleTimeoutConn so each inbound packet extends the deadline.
		n, err := f.conn.Read(respBuf)
		if err != nil {
			// Connection closed, idled out, or network issues
			return
		}

		c.mu.Lock()
		if c.flows[f.key] == f {
			c.lru.MoveToFront(f.elem)
		}
		c.mu.Unlock()

		// Inbound: Target -> Proxy -> Client
		// Wrap with SOCKS5 Header
		header := createUDPHeaderFromAddr(targetAddr)
		response := append(header, respBuf[:n]...)

		if _, err := c.relay.WriteToUDP(response, clientAddr); err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			// A datagram may be lost: drop this one, such as a reply too
			// large to send once the header is added, and keep the flow.
			c.logger.Debug().
				Int("size", len(response)).
				Err(err).
				Msg("dropped a datagram to the client")
		}
	}
}

func parseUDPHeader(b []byte) (string, []byte, error) {
	if len(b) < 4 {
		return "", nil, fmt.Errorf("header too short")
	}
	// RSV(2) FRAG(1) ATYP(1)
	if b[0] != 0 || b[1] != 0 {
		return "", nil, fmt.Errorf("invalid rsv")
	}
	frag := b[2]
	if frag != 0 {
		return "", nil, fmt.Errorf("fragmentation not supported")
	}

	atyp := b[3]
	var host string
	var pos int

	switch atyp {
	case proto.SOCKS5AddrTypeIPv4:
		if len(b) < 10 {
			return "", nil, fmt.Errorf("header too short for ipv4")
		}
		host = net.IP(b[4:8]).String()
		pos = 8
	case proto.SOCKS5AddrTypeIPv6:
		if len(b) < 22 {
			return "", nil, fmt.Errorf("header too short for ipv6")
		}
		host = net.IP(b[4:20]).String()
		pos = 20
	case proto.SOCKS5AddrTypeFQDN:
		if len(b) < 5 {
			return "", nil, fmt.Errorf("header too short for fqdn")
		}
		l := int(b[4])
		if len(b) < 5+l+2 {
			return "", nil, fmt.Errorf("header too short for fqdn data")
		}
		host = string(b[5 : 5+l])
		pos = 5 + l
	default:
		return "", nil, fmt.Errorf("unsupported atyp: %d", atyp)
	}

	port := binary.BigEndian.Uint16(b[pos : pos+2])
	pos += 2

	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	return addr, b[pos:], nil
}

func createUDPHeaderFromAddr(addr *net.UDPAddr) []byte {
	// RSV(2) FRAG(1) ATYP(1) ...
	buf := make([]byte, 0, 24)
	buf = append(buf, 0, 0, 0) // RSV, FRAG

	ip4 := addr.IP.To4()
	if ip4 != nil {
		buf = append(buf, proto.SOCKS5AddrTypeIPv4)
		buf = append(buf, ip4...)
	} else {
		buf = append(buf, proto.SOCKS5AddrTypeIPv6)
		buf = append(buf, addr.IP.To16()...)
	}

	portBuf := make([]byte, 2)
	binary.BigEndian.PutUint16(portBuf, uint16(addr.Port))
	buf = append(buf, portBuf...)

	return buf
}
