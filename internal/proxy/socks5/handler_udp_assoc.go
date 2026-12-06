package socks5

import (
	"bytes"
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

// udpFlowQueueBytes is how many bytes of datagrams a flow queues for its
// destination; a datagram that would exceed it is dropped. Any datagram,
// at most 65535 bytes, fits an empty queue.
const udpFlowQueueBytes = 256 << 10

// udpQueuedDatagramOverhead is what each queued datagram counts toward
// udpFlowQueueBytes besides its own bytes, about what it costs to keep, so
// that empty datagrams are bounded too.
const udpQueuedDatagramOverhead = 64

type UdpAssociateHandler struct {
	logger   zerolog.Logger
	desyncer *desync.UDPDesyncer
	hosts    *proxy.HostResolver

	// maxFlows is how many remote flows one association keeps open.
	maxFlows int
	// flowQueueBytes is how many bytes of datagrams a flow queues.
	flowQueueBytes int
	// quicHelloWait is the longest a QUIC flow holds its datagrams for its
	// ClientHello.
	quicHelloWait time.Duration
}

func NewUdpAssociateHandler(
	logger zerolog.Logger,
	desyncer *desync.UDPDesyncer,
	hosts *proxy.HostResolver,
) *UdpAssociateHandler {
	return &UdpAssociateHandler{
		logger:         logger,
		desyncer:       desyncer,
		hosts:          hosts,
		maxFlows:       maxUDPFlows,
		flowQueueBytes: udpFlowQueueBytes,
		quicHelloWait:  proxy.QUICHelloWait,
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

// udpFlow is one remote flow: the datagrams of one client address to one
// destination, which serveFlow relays.
type udpFlow struct {
	key  netutil.NATKey
	elem *list.Element
	// ready is signaled when a datagram is queued; serveFlow waits on it
	// when the queue is empty. Its buffer of one keeps a signal sent while
	// serveFlow is not waiting. It is never closed.
	ready chan struct{}
	// queueMu guards queue and queueBytes.
	queueMu sync.Mutex
	// queue holds the datagrams after the first, in arrival order, until
	// serveFlow takes them. A datagram queued on a flow that has ended is
	// lost.
	queue [][]byte
	// queueBytes is what queue counts toward the flow's limit.
	queueBytes int
	// cancel ends the flow.
	cancel context.CancelFunc
	// conn is the flow's socket once it is dialed; nil before. It is
	// guarded by udpAssociateConn.mu.
	conn net.Conn
}

func newUdpFlow(key netutil.NATKey, cancel context.CancelFunc) *udpFlow {
	return &udpFlow{key: key, ready: make(chan struct{}, 1), cancel: cancel}
}

// enqueue queues datagram for serveFlow, unless the queue would then count
// more than limit bytes; it reports whether it did.
func (f *udpFlow) enqueue(datagram []byte, limit int) bool {
	size := len(datagram) + udpQueuedDatagramOverhead

	f.queueMu.Lock()
	if f.queueBytes+size > limit {
		f.queueMu.Unlock()
		return false
	}
	f.queue = append(f.queue, datagram)
	f.queueBytes += size
	f.queueMu.Unlock()

	select {
	case f.ready <- struct{}{}:
	default: // A signal is pending already.
	}
	return true
}

// dequeue takes the oldest queued datagram, and reports false when none is
// queued.
func (f *udpFlow) dequeue() ([]byte, bool) {
	f.queueMu.Lock()
	defer f.queueMu.Unlock()

	if len(f.queue) == 0 {
		return nil, false
	}
	datagram := f.queue[0]
	f.queue[0] = nil
	f.queue = f.queue[1:]
	if len(f.queue) == 0 {
		// Drop the backing array, so it does not grow with the flow's life.
		f.queue = nil
	}
	f.queueBytes -= len(datagram) + udpQueuedDatagramOverhead
	return datagram, true
}

// end ends f and closes its socket, so that f sends nothing more to its
// destination once end returns. The caller holds udpAssociateConn.mu.
func (f *udpFlow) end() {
	f.cancel()
	if f.conn != nil {
		_ = f.conn.Close()
	}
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

// release closes the relay socket, ends every flow, and waits for the
// goroutines serve started to return.
func (c *udpAssociateConn) release() {
	_ = c.relay.Close()

	c.mu.Lock()
	for key, f := range c.flows {
		f.end()
		delete(c.flows, key)
	}
	c.lru.Init()
	c.mu.Unlock()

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
// destination in its header: it queues the datagram on the flow to that
// destination, or opens the flow with it.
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

	// Key: Client Addr -> Target Addr (Zero Allocation Struct). Names
	// that resolve to the same address share the flow, which keeps the rule
	// it was opened with.
	key := netutil.NewNATKey(srcAddr.IP, srcAddr.Port, peerAddr.IP, peerAddr.Port)
	keyStr := fmt.Sprintf("%s > %s", srcAddr.String(), peerAddr.String())

	// The read buffer is reused for the next datagram, so the flow gets a
	// copy.
	payload = bytes.Clone(payload)

	if f, ok := c.fetchFlow(key); ok {
		c.logger.Debug().Str("key", keyStr).Msg("session cache hit")

		if !f.enqueue(payload, c.h.flowQueueBytes) {
			c.logger.Debug().
				Str("key", keyStr).
				Int("size", len(payload)).
				Msg("dropped a datagram; flow queue full")
		}
		return
	}

	c.logger.Debug().Str("key", keyStr).Msg("session cache miss")

	fctx, cancel := context.WithCancel(ctx)
	f := newUdpFlow(key, cancel)
	c.addFlow(f)
	c.wg.Go(
		func() { c.serveFlow(fctx, f, payload, srcAddr, dstAddr, peerAddr, resolved) },
	)
}

// serveFlow relays f, the flow whose first datagram, first, goes from the
// client at clientAddr to dstAddr, and its replies back, headed with
// peerAddr, the address the client sent the datagram to, until f idles out
// or ctx is done. resolved is the destination as selectRule resolved it,
// with its rule.
//
// A QUIC flow holds its datagrams until its ClientHello is read, for at most
// quicHelloWait, so that the rule of its SNI applies, and is dialed once its
// rule is chosen; a flow whose rule drops QUIC is never dialed.
func (c *udpAssociateConn) serveFlow(
	ctx context.Context,
	f *udpFlow,
	first []byte,
	clientAddr, dstAddr, peerAddr *net.UDPAddr,
	resolved proxy.ResolvedHost,
) {
	defer c.removeFlow(f)
	defer f.cancel()

	addrs := []netip.Addr{dstAddr.AddrPort().Addr().Unmap()}
	cfg := resolved.Config
	held := [][]byte{first}
	sendsFakes := cfg.Desync.UDP.FakePreflight > 0

	hdr, isQUIC := proto.IsQUICClientInitial(first)
	var hello *proxy.QUICHelloAssembler
	if isQUIC {
		var ok bool
		hello, cfg, ok = c.awaitQUICHello(ctx, f, first, hdr, addrs, resolved)
		if !ok {
			return
		}
		held = hello.Held()
		sendsFakes = cfg.Desync.QUIC.UsesFakes()

		if proxy.QUICDropped(cfg) {
			c.logger.Debug().Int("datagrams", len(held)).Msg("dropping quic flow")
			discardFlow(ctx, f, cfg.Conn.UDPIdleTimeout)
			return
		}
	}

	// The hop count is learned only for a destination that fakes may be sent
	// to, so that the others do not evict it from the hop estimator.
	if sendsFakes {
		c.h.desyncer.PreparePassiveLearning(addrs)
	}

	rRawConn, err := netutil.DialFastest(
		ctx,
		"udp",
		addrs,
		dstAddr.Port,
		netutil.DialOptions{
			Control: netutil.NoAutoFlowLabelControl(c.logger),
		},
	)
	if err != nil {
		// A dial that fails because the flow has ended is not worth a
		// warning.
		level := zerolog.WarnLevel
		if ctx.Err() != nil {
			level = zerolog.DebugLevel
		}
		c.logger.WithLevel(level).
			Err(err).
			Str("addr", dstAddr.String()).
			Msg("failed to dial udp target")
		return
	}

	c.logger.Debug().
		Str("local", rRawConn.LocalAddr().String()).
		Str("remote", rRawConn.RemoteAddr().String()).
		Msg("new remote conn")

	// Fakes share the flow, so the ICMP replies to them reach this socket.
	rConn := netutil.NewIdleTimeoutConn(
		netutil.NewICMPTolerantConn(rRawConn),
		cfg.Conn.UDPIdleTimeout,
	)
	// Closing rConn ends relayInbound.
	defer func() { _ = rConn.Close() }()
	// From here, ending the flow closes rConn, so that nothing is written to
	// the destination once the flow is evicted or the association ends.
	if !c.attachConn(ctx, f, rConn) {
		return
	}

	// The fakes go before the held datagrams, so DPI sees a fake first.
	// They do not go through rConn: a flow that ends while its fakes are
	// sent still sends them, but none of its datagrams.
	if isQUIC {
		_, _ = c.h.desyncer.DesyncQUIC(
			ctx,
			rConn.Conn,
			hello.FakeSpec(""),
			&cfg.Desync.QUIC,
			cfg.Desync.SafeSNI,
			&cfg.Desync.FakeTTL,
		)
	} else {
		_, _ = c.h.desyncer.DesyncPlain(
			ctx,
			rConn.Conn,
			&cfg.Desync.UDP,
			&cfg.Desync.FakeTTL,
		)
	}

	// rConn is a connected UDP socket, so all responses come from the
	// single remote, dstAddr. The flow ends when they idle out.
	c.wg.Go(func() {
		defer f.cancel()
		c.relayInbound(f, rConn, clientAddr, peerAddr)
	})

	// write writes datagram to the destination, and reports false once the
	// flow has ended.
	write := func(datagram []byte) bool {
		if ctx.Err() != nil {
			return false
		}
		if _, err := rConn.Write(datagram); err != nil {
			if errors.Is(err, net.ErrClosed) {
				return false
			}
			c.logger.Warn().Err(err).Msg("failed to write udp to target")
		}
		return true
	}
	// The held datagrams go in arrival order, before the queued ones.
	for _, d := range held {
		if !write(d) {
			return
		}
	}
	for {
		d, ok := f.dequeue()
		if !ok {
			select {
			case <-f.ready:
				continue
			case <-ctx.Done():
				return
			}
		}
		if !write(d) {
			return
		}
	}
}

// attachConn sets conn as the socket of f, which ending f closes. It
// reports false, and sets nothing, when f has already ended.
func (c *udpAssociateConn) attachConn(
	ctx context.Context,
	f *udpFlow,
	conn net.Conn,
) bool {
	c.mu.Lock()
	defer c.mu.Unlock()

	// f.end cancels ctx under c.mu, so a ctx that is not done here means
	// that f.end has not run, and that it closes conn when it does.
	if ctx.Err() != nil {
		return false
	}
	f.conn = conn
	return true
}

// awaitQUICHello reads the ClientHello of f, the QUIC flow whose first
// datagram, first, is a client Initial with the long header hdr, from the
// datagrams queued after it, for at most quicHelloWait. It returns the hello
// and the config of the flow: that of the rule of the SNI, matched with
// addrs, the addresses the flow is dialed at, when that rule has a higher
// priority than the rule of resolved, else that of resolved. It reports
// false when ctx is done first.
func (c *udpAssociateConn) awaitQUICHello(
	ctx context.Context,
	f *udpFlow,
	first []byte,
	hdr proto.QUICLongHeader,
	addrs []netip.Addr,
	resolved proxy.ResolvedHost,
) (*proxy.QUICHelloAssembler, *config.RuntimeConfig, bool) {
	c.logger.Debug().
		Str("version", fmt.Sprintf("%#x", hdr.Version)).
		Msg("detected quic initial")

	hello, state := proxy.NewQUICHelloAssembler(first, hdr)
	if state == proxy.QUICHelloMore {
		wait := time.NewTimer(c.h.quicHelloWait)
		defer wait.Stop()

		for state == proxy.QUICHelloMore {
			if ctx.Err() != nil {
				return nil, nil, false
			}
			if d, ok := f.dequeue(); ok {
				state = hello.Add(d)
				continue
			}
			select {
			case <-f.ready:
			case <-wait.C:
				hello.Expire()
				state = proxy.QUICHelloFailed
			case <-ctx.Done():
				return nil, nil, false
			}
		}
	}

	sel := proxy.RuleSelection{Rule: resolved.Rule, Config: resolved.Config}
	switch {
	case state == proxy.QUICHelloFailed:
		c.logger.Debug().
			Err(hello.Err()).
			Int("datagrams", len(hello.Held())).
			Msg("quic client hello not read; using the destination rule")
	case hello.SNI() == "":
		c.logger.Debug().Msg("no sni in quic client hello")
	default:
		// The SNI is matched as a domain name. The rule of the destination
		// keeps the flow on a tie, so that the rule of a requested name is
		// not lost. selectRule logged that rule, so only another is logged.
		sel = c.h.hosts.Selector.Select(c.logger, hello.SNI(), addrs, sel)
	}
	return hello, sel.Config, true
}

// discardFlow discards the datagrams queued on f until none arrives for
// timeout, or ctx is done. Taking them, rather than ending f at once, keeps
// the client's retransmissions on this flow instead of opening new ones. A
// timeout of 0 never idles out, as for a flow that is relayed.
func discardFlow(ctx context.Context, f *udpFlow, timeout time.Duration) {
	var idle <-chan time.Time
	var timer *time.Timer
	if timeout > 0 {
		timer = time.NewTimer(timeout)
		defer timer.Stop()
		idle = timer.C
	}

	for {
		if ctx.Err() != nil {
			return
		}
		if _, ok := f.dequeue(); ok {
			if timer != nil {
				timer.Reset(timeout)
			}
			continue
		}
		select {
		case <-f.ready:
		case <-idle:
			return
		case <-ctx.Done():
			return
		}
	}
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

// addFlow adds f as the most recently used flow, ending the least recently
// used one if the association has its maximum of flows.
func (c *udpAssociateConn) addFlow(f *udpFlow) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.h.maxFlows > 0 && c.lru.Len() >= c.h.maxFlows {
		evicted := c.lru.Remove(c.lru.Back()).(*udpFlow)
		delete(c.flows, evicted.key)
		evicted.end()
	}
	f.elem = c.lru.PushFront(f)
	c.flows[f.key] = f
}

// removeFlow stops tracking f. A newer flow under the same key is left
// alone.
func (c *udpAssociateConn) removeFlow(f *udpFlow) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.flows[f.key] == f {
		delete(c.flows, f.key)
		c.lru.Remove(f.elem)
	}
}

// relayInbound relays the replies on rConn, the socket of f, to the client
// at clientAddr, headed with targetAddr, until rConn is closed or idles out.
func (c *udpAssociateConn) relayInbound(
	f *udpFlow,
	rConn *netutil.IdleTimeoutConn,
	clientAddr *net.UDPAddr,
	targetAddr *net.UDPAddr,
) {
	respBuf := make([]byte, 65535)
	for {
		// Read via IdleTimeoutConn so each inbound packet extends the deadline.
		n, err := rConn.Read(respBuf)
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
