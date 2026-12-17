// Package tun implements the TUN proxy. It reads the packets that the system
// routes into a TUN device, terminates their TCP connections and UDP flows
// in a user-space network stack, and relays each to its destination with the
// desync of its rules. It does not route traffic into the device; that is
// netconfig/tunroute.
package tun

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog"
	spoofipv6 "github.com/xvzc/spoofdpi/internal/ipv6"
	"github.com/xvzc/spoofdpi/internal/logging"
	"github.com/xvzc/spoofdpi/internal/proxy"
	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// Ensure tcpip is used to avoid "imported and not used" error
var _ tcpip.NetworkProtocolNumber = ipv4.ProtocolNumber

// Proxy forwards the TCP connections and UDP flows of the packets routed
// into its TUN device. It owns the device: Start creates it, and it is
// closed when the server shuts down.
type Proxy struct {
	logger zerolog.Logger

	tcpHandler *TCPHandler
	udpHandler *UDPHandler

	// nat64 are the NAT64 prefixes of the network that IPv6 capture routes
	// into the TUN besides global unicast, or none.
	nat64 []netip.Prefix
	// ipv6Forwarding tells whether the netstack forwards IPv6 instead of
	// refusing it.
	ipv6Forwarding atomic.Bool
	// openDevice creates the TUN device in Start.
	openDevice func() (tun.Device, error)

	device   tun.Device
	netStack *stack.Stack
	ep       *channel.Endpoint
	conns    proxy.ConnTracker

	// serveCtx is the context Start runs with. Start sets it before it starts
	// the packet pump, and the forwarders only see connections once packets
	// flow, so the forwarder callbacks always read it after it is set.
	serveCtx context.Context
	// done is closed once the server started by Start has shut down. It is
	// nil before Start succeeds.
	done chan struct{}
}

// NewProxy returns a Proxy whose TUN device is named deviceName.
// nat64Prefixes are the NAT64 prefixes of the network that IPv6 capture
// routes into the TUN besides global unicast, or none. The server refuses
// IPv6 until SetIPv6Forwarding turns it on. It does not touch the system:
// Start creates the TUN device.
func NewProxy(
	logger zerolog.Logger,
	deviceName string,
	tcpHandler *TCPHandler,
	udpHandler *UDPHandler,
	nat64Prefixes []netip.Prefix,
) *Proxy {
	return &Proxy{
		logger:     logger,
		tcpHandler: tcpHandler,
		udpHandler: udpHandler,
		nat64:      nat64Prefixes,
		openDevice: func() (tun.Device, error) { return createTunDevice(deviceName) },
	}
}

// SetIPv6Forwarding makes the netstack forward IPv6 when on, and refuse it
// otherwise. It is safe to call while the server runs.
func (s *Proxy) SetIPv6Forwarding(on bool) {
	s.ipv6Forwarding.Store(on)
}

// Start creates the TUN device and the network stack, and pumps packets
// between them in the background until ctx is cancelled. It returns without
// blocking, and closes the device again if it fails. Once ctx is cancelled
// the server closes the device, waits for open connections to end, and
// destroys the network stack, waiting at most proxy.ShutdownSafetyTimeout
// for each of the last two steps; Wait returns after that.
func (s *Proxy) Start(ctx context.Context) error {
	logger := logging.WithLocalScope(ctx, s.logger, "tun")

	tunDevice, err := s.openDevice()
	if err != nil {
		return fmt.Errorf("failed to create tun device: %w", err)
	}
	if tunDevice == nil {
		return fmt.Errorf("tun device not available")
	}

	stk, ep, err := s.newNetStack(logger)
	if err != nil {
		_ = tunDevice.Close()
		return err
	}

	s.device = tunDevice
	s.netStack = stk
	s.ep = ep
	s.serveCtx = ctx
	s.done = make(chan struct{})

	go func() {
		defer close(s.done)
		s.serve(ctx, logger)
	}()

	return nil
}

// Wait blocks until the server started by Start has shut down, and returns
// nil on a normal stop. It returns at once if Start was not called or
// failed.
func (s *Proxy) Wait() error {
	if s.done == nil {
		return nil
	}
	<-s.done

	return nil
}

// newNetStack builds the gVisor network stack and its channel endpoint, with
// the forwarders that hand the stack's connections to the handlers.
func (s *Proxy) newNetStack(
	logger zerolog.Logger,
) (*stack.Stack, *channel.Endpoint, error) {
	// 1. Create gVisor stack
	stk := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocol,
			// The stack must not speak IPv6 on its own: the TUN carries
			// only the connections it forwards, and messages such as MLD
			// reports, router solicitations or DAD probes would leak onto
			// the host's links. These are gVisor's defaults, set on purpose
			// so that a change of them in gVisor cannot start such
			// messages.
			ipv6.NewProtocolWithOptions(ipv6.Options{
				NDPConfigs:       ipv6.NDPConfigurations{MaxRtrSolicitations: 0},
				AutoGenLinkLocal: false,
				MLD:              ipv6.MLDOptions{Enabled: false},
				DADConfigs:       stack.DADConfigurations{DupAddrDetectTransmits: 0},
			}),
		},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol,
			udp.NewProtocol,
		},
	})

	// 2. Create channel endpoint
	ep := channel.New(256, 1500, "")

	const nicID = 1
	if err := stk.CreateNIC(nicID, ep); err != nil {
		stk.Destroy()
		return nil, nil, fmt.Errorf("failed to create NIC: %v", err)
	}
	stk.EnableNIC(nicID)

	// 3. Enable Promiscuous mode & Spoofing
	stk.SetPromiscuousMode(nicID, true)
	stk.SetSpoofing(nicID, true)
	stk.SetForwardingDefaultAndAllNICs(ipv4.ProtocolNumber, true)
	stk.SetForwardingDefaultAndAllNICs(ipv6.ProtocolNumber, true)

	// 3.5. Add default route to the stack
	// Define a subnet that matches all IPv4 addresses (0.0.0.0/0)
	defaultSubnet4, _ := tcpip.NewSubnet(
		tcpip.AddrFrom4([4]byte{0, 0, 0, 0}),
		tcpip.MaskFrom("\x00\x00\x00\x00"),
	)

	defaultSubnet6, _ := tcpip.NewSubnet(
		tcpip.AddrFrom16([16]byte{}),
		tcpip.MaskFrom(strings.Repeat("\x00", 16)),
	)

	stk.SetRouteTable([]tcpip.Route{
		{Destination: defaultSubnet4, NIC: nicID},
		{Destination: defaultSubnet6, NIC: nicID},
	})

	// 4. Register TCP Forwarder
	tcpFwd := tcp.NewForwarder(stk, 0, 65535, func(r *tcp.ForwarderRequest) {
		s.forwardTCP(logger, r)
	})
	stk.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	// 5. Register UDP Forwarder
	udpFwd := udp.NewForwarder(stk, func(r *udp.ForwarderRequest) bool {
		if s.refuses(r.ID()) {
			logger.Debug().
				Str("dst", r.ID().LocalAddress.String()).
				Msg("refusing udp flow to ipv6 destination")
			// An unhandled datagram makes the stack answer with an ICMP port
			// unreachable.
			return false
		}

		var wq waiter.Queue
		ep, err := r.CreateEndpoint(&wq)
		if err != nil {
			logger.Error().Str("type", fmt.Sprintf("%T", err)).
				Msgf("failed to create udp endpoint: %v", err)

			return true
		}

		conn := gonet.NewUDPConn(&wq, ep)

		dst, dstErr := connToDst(conn)
		if dstErr != nil {
			logger.Error().Err(dstErr).Msg("failed to resolve udp destination")
			_ = conn.Close()
			return true
		}
		s.conns.Go(s.serveCtx, conn, func(ctx context.Context) {
			s.udpHandler.Handle(ctx, conn, dst)
		})
		return true
	})
	stk.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	return stk, ep, nil
}

// serve pumps packets between the TUN device and the network stack until ctx
// is cancelled, then shuts the server down as Start describes.
func (s *Proxy) serve(ctx context.Context, logger zerolog.Logger) {
	// 6. Start packet pump
	go func() {
		go s.tunToStack(ctx, logger, s.ep, s.device)
		s.stackToTun(ctx, logger, s.ep, s.device)
	}()

	<-ctx.Done()
	_ = s.device.Close()

	if !s.conns.Wait(proxy.ShutdownSafetyTimeout) {
		s.logger.Warn().
			Int64("count", s.conns.Active()).
			Msg("connections still open at shutdown")
	}

	// The connections' gonet conns belong to the stack, so it goes last.
	destroyed := make(chan struct{})
	go func() {
		s.netStack.Destroy()
		close(destroyed)
	}()
	select {
	case <-destroyed:
	case <-time.After(proxy.ShutdownSafetyTimeout):
		s.logger.Warn().Msg("network stack still stopping at shutdown")
	}
}

// forwardTCP handles the connection request r. It connects to the
// destination first and accepts the client's connection only once that
// succeeds: a destination that cannot be reached gets a RST
// and never a SYN/ACK, so the client sees a refused connection and, if it
// can, tries another address. The forwarder ignores the client's SYN
// retransmits while r is pending, so each request dials once.
func (s *Proxy) forwardTCP(logger zerolog.Logger, r *tcp.ForwarderRequest) {
	id := r.ID()
	if s.refuses(id) {
		logger.Debug().
			Str("dst", id.LocalAddress.String()).
			Msg("refusing tcp connection to ipv6 destination")
		r.Complete(true)
		return
	}

	// The connection's trace ID is chosen before the dial, so the logs of
	// the dial and of the handler share it.
	traceID := logging.NewTraceID()
	dst := endpointDst(id)
	rConn, err := s.tcpHandler.Dial(
		logging.ContextWithTraceID(s.serveCtx, traceID),
		dst,
	)
	if err != nil {
		r.Complete(true)
		return
	}
	// A dial that ends as the server shuts down must not start a handshake on
	// the stack being destroyed.
	if s.serveCtx.Err() != nil {
		_ = rConn.Close()
		r.Complete(true)
		return
	}

	// The handshake waits for the client, so the upstream is closed at once
	// if the server shuts down meanwhile.
	closeOnShutdown := context.AfterFunc(s.serveCtx, func() { _ = rConn.Close() })
	var wq waiter.Queue
	ep, tcpErr := r.CreateEndpoint(&wq)
	if tcpErr != nil {
		closeOnShutdown()
		// The server is dialed before the handshake, so an application that
		// gave up on this connection meanwhile, as Happy Eyeballs does with
		// the attempts it does not use, answers the SYN/ACK with a RST.
		level := zerolog.ErrorLevel
		if _, ok := tcpErr.(*tcpip.ErrConnectionRefused); ok {
			level = zerolog.DebugLevel
		}
		logger.WithLevel(level).
			Str("type", fmt.Sprintf("%T", tcpErr)).
			Str("local", id.LocalAddress.String()).
			Str("remote", id.RemoteAddress.String()).
			Msgf("failed to create tcp endpoint: %v", tcpErr)

		_ = rConn.Close()
		r.Complete(true)
		return
	}
	r.Complete(false)
	if !closeOnShutdown() {
		ep.Close()
		return
	}

	lConn := gonet.NewTCPConn(&wq, ep)
	s.conns.Go(
		s.serveCtx,
		connPair{Conn: lConn, upstream: rConn},
		func(ctx context.Context) {
			s.tcpHandler.Handle(
				logging.ContextWithTraceID(ctx, traceID),
				lConn,
				rConn,
				dst,
			)
		},
	)
}

// connPair is the client's connection of a forwarded TCP connection, and
// closes the upstream connection with it, so neither stays open when the
// connection tracker closes it.
type connPair struct {
	net.Conn
	upstream net.Conn
}

func (p connPair) Close() error {
	return errors.Join(p.Conn.Close(), p.upstream.Close())
}

// endpointDst builds the destination from the local address of id, the
// original packet destination.
func endpointDst(id stack.TransportEndpointID) netip.AddrPort {
	// The stack gives the address as 4 or 16 bytes, always valid.
	a, _ := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	a = a.Unmap()
	return netip.AddrPortFrom(a, id.LocalPort)
}

// refuses reports whether the server refuses the connection id, whose local
// address is the original packet destination. It refuses IPv6 unless
// SetIPv6Forwarding turned it on: TCP then gets a RST and UDP an ICMPv6 port
// unreachable, so dual-stack clients fall back to IPv4, which goes through
// the desync path.
func (s *Proxy) refuses(id stack.TransportEndpointID) bool {
	return id.LocalAddress.Len() == header.IPv6AddressSize &&
		!s.ipv6Forwarding.Load()
}

// dropsIPv6 reports whether the IPv6 packet read from the TUN is dropped
// before it reaches the stack: one too short for an IPv6 header, or one
// whose destination is neither global unicast nor inside one of nat64, the
// NAT64 prefixes the TUN captures. Such packets are the host's own link
// traffic, such as MLD reports, router solicitations or link-local and
// unique local traffic, and the stack must not answer them.
func dropsIPv6(packet []byte, nat64 []netip.Prefix) bool {
	if len(packet) < header.IPv6MinimumSize {
		return true
	}
	dst := netip.AddrFrom16(header.IPv6(packet).DestinationAddress().As16())
	if spoofipv6.GlobalUnicast.Contains(dst) {
		return false
	}
	for _, p := range nat64 {
		if p.Contains(dst) {
			return false
		}
	}
	return true
}

// networkProtocol returns the network protocol of the IP packet from its
// version nibble, and false for a version the stack does not handle.
func networkProtocol(packet []byte) (tcpip.NetworkProtocolNumber, bool) {
	switch packet[0] >> 4 {
	case 4:
		return ipv4.ProtocolNumber, true
	case 6:
		return ipv6.ProtocolNumber, true
	default:
		return 0, false
	}
}

// connToDst builds the destination from the connection's local address.
// In TUN mode, LocalAddr is always the original packet destination IP.
func connToDst(conn net.Conn) (netip.AddrPort, error) {
	host, portStr, err := net.SplitHostPort(conn.LocalAddr().String())
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf(
			"invalid local addr %q: %w",
			conn.LocalAddr(),
			err,
		)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("non-ip destination %q", host)
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf(
			"non-numeric port %q in local addr %q",
			portStr,
			conn.LocalAddr(),
		)
	}
	return netip.AddrPortFrom(ip.Unmap(), uint16(port)), nil
}

func (s *Proxy) Addr() string {
	if dev := s.device; dev != nil {
		if name, err := dev.Name(); err == nil {
			return name
		}
	}
	return "tun"
}

// StartedConns returns how many TCP connections and UDP flows the proxy has
// started handling. It only grows.
func (s *Proxy) StartedConns() uint64 {
	return s.conns.Started()
}

func (s *Proxy) tunToStack(
	appctx context.Context,
	logger zerolog.Logger,
	ep *channel.Endpoint,
	tunDevice tun.Device,
) {
	const (
		// readOffset is the headroom before each IP packet in the read buffer.
		// wireguard-go on Linux (IFF_VNET_HDR) writes the virtio-net header into
		// buf[offset-virtioNetHdrLen:offset], so offset must be >= 10.
		// On macOS the value just acts as padding; >= 4 is sufficient.
		// We use 10 so a single constant works on all platforms.
		readOffset = 10
		mtu        = 1500
	)

	// Batch size: on Linux with IFF_VNET_HDR, BatchSize() returns
	// conn.IdealBatchSize (typically 128). handleVirtioRead → gsoSplit writes
	// each GRO sub-segment into a separate bufs[i] slot. If len(bufs) < number
	// of segments, gsoSplit returns ErrTooManySegments. We must therefore
	// pre-allocate exactly BatchSize() buffers.
	batchSize := tunDevice.BatchSize()

	// Allocate all per-packet buffers from a single contiguous backing array to
	// keep allocations low.
	const bufSize = readOffset + mtu
	backing := make([]byte, batchSize*bufSize)
	bufs := make([][]byte, batchSize)
	sizes := make([]int, batchSize)
	for i := range bufs {
		bufs[i] = backing[i*bufSize : (i+1)*bufSize]
	}
	nat64 := s.nat64

	for {
		// Reset sizes before each Read; wireguard-go overwrites them with actual
		// packet lengths.
		for i := range sizes {
			sizes[i] = mtu
		}

		n, err := tunDevice.Read(bufs, sizes, readOffset)
		if err != nil {
			if errors.Is(err, fs.ErrClosed) || errors.Is(err, os.ErrClosed) {
				return
			}
			select {
			case <-appctx.Done():
				return
			default:
				if err != io.EOF {
					logger.Error().Err(err).Msg("failed to read from tun")
				}
				return
			}
		}

		// Process each packet returned by this Read call (n >= 1 on success).
		for i := range n {
			if sizes[i] < 1 {
				continue
			}

			packet := bufs[i][readOffset : readOffset+sizes[i]]

			proto, ok := networkProtocol(packet)
			if !ok {
				logger.Trace().Int("version", int(packet[0]>>4)).Msg("skipping non-ip packet")
				continue
			}
			if proto == ipv6.ProtocolNumber && dropsIPv6(packet, nat64) {
				logger.Trace().Int("len", len(packet)).Msg("dropping non-global ipv6 packet")
				continue
			}

			payload := buffer.MakeWithData(append([]byte(nil), packet...))
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: payload})
			ep.InjectInbound(proto, pkt)
			pkt.DecRef()
		}
	}
}

type notifier struct {
	ch chan<- struct{}
}

func (n *notifier) WriteNotify() {
	select {
	case n.ch <- struct{}{}:
	default:
	}
}

func (s *Proxy) stackToTun(
	appctx context.Context,
	logger zerolog.Logger,
	ep *channel.Endpoint,
	tunDevice tun.Device,
) {
	ch := make(chan struct{}, 1)
	n := &notifier{ch: ch}
	ep.AddNotify(n)

	// Pool of []byte slices to avoid per-packet allocation.
	// Each buffer holds a headroom prefix followed by the IP packet.
	//
	// The offset must be >= 10 (virtioNetHdrLen) on Linux because wireguard-go
	// enables IFF_VNET_HDR, and its Write() implementation does:
	//   offset -= virtioNetHdrLen  (i.e. offset -= 10)
	// to place the virtio-net header in buf[offset-10:offset] before writing.
	// With offset=4 this would compute a negative index, silently dropping every
	// packet written back to the TUN device (no response ever reaches the client).
	// On macOS the TUN device only needs offset >= 4 (AF-family header), so 10 is
	// safe on all platforms.
	const writeOffset = 10
	pool := &sync.Pool{
		New: func() any {
			b := make([]byte, writeOffset+1500)
			return &b
		},
	}

	for {
		select {
		case <-appctx.Done():
			return
		default:
		}

		pkt := ep.Read()
		if pkt == nil {
			select {
			case <-ch:
				continue
			case <-appctx.Done():
				return
			}
		}

		views := pkt.ToView().AsSlice()
		if len(views) > 0 {
			// wireguard-go Write(bufs, offset) writes the 4-byte AF family header into
			// buf[offset-4:offset] and reads the IP packet from buf[offset:].
			// We must therefore prepend 4 zero bytes so the IP payload starts at index 4.
			needed := writeOffset + len(views)
			bp := pool.Get().(*[]byte)
			if cap(*bp) < needed {
				*bp = make([]byte, needed)
			}
			buf := (*bp)[:needed]
			copy(buf[writeOffset:], views)
			_, _ = tunDevice.Write([][]byte{buf}, writeOffset)
			pool.Put(bp)
		}
		pkt.DecRef()
	}
}

// DeviceName returns the name of the TUN device. It works only after Start,
// which creates the device.
func (s *Proxy) DeviceName() (string, error) {
	if s.device == nil {
		return "", errors.New("tun device not created")
	}
	tunName, err := s.device.Name()
	if err != nil {
		return "", fmt.Errorf("failed to get tunName: %w", err)
	}
	return tunName, nil
}
