// Package intercept takes the outbound TCP packets of one port off their
// path, so that spoofdpi can drop them or let them pass, one at a time. It
// also hands the inbound SYN/ACKs of that port to a SYN/ACK callback, as
// capture.Live does, and always lets them pass.
//
// Each system takes packets off their path with a pump of its own: on
// Linux, an NFQUEUE queue fed by an nftables table. On other systems, Open
// fails with ErrUnsupported.
//
// A pump hands every packet it takes to the shared dispatch, which decodes
// it and decides it. The Linux pump takes only the first packets of a
// connection: those sent while conntrack has counted at most one packet
// from the server, its SYN/ACK. A pump of another system may deliver more
// outbound packets than that, all of which the handler decides. Every pump
// must keep spoofdpi's own packets out: those sent from a socket marked
// with SenderControl.
package intercept

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"syscall"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/packetio/capture"
)

const (
	// DefaultQueueNum is the NFQUEUE queue number spoofdpi uses on Linux.
	DefaultQueueNum = 12501
	// DefaultPort is the TCP port spoofdpi intercepts: HTTPS.
	DefaultPort = 443
)

var (
	// ErrNeedsRoot is returned, wrapped, when the process lacks the
	// privileges to take packets off their path.
	ErrNeedsRoot = errors.New("packet interception needs root")
	// ErrUnsupported is returned, wrapped, when the system cannot take
	// packets off their path, or lacks what the pump needs, such as a Linux
	// kernel that can bind an nftables table to its process.
	ErrUnsupported = errors.New("packet interception is not supported")
	// ErrBusy is returned, wrapped, when another process holds what the pump
	// needs, such as the NFQUEUE queue or the nftables table on Linux.
	ErrBusy = errors.New("packet interception is in use by another process")

	errNotOpen       = errors.New("interceptor is not open")
	errAlreadyOpen   = errors.New("interceptor is already open")
	errSynAckStarted = errors.New("SYN/ACK capture already started")
)

// Verdict is what becomes of an intercepted packet.
type Verdict uint8

const (
	// Accept lets the packet go on its path.
	Accept Verdict = iota
	// Drop discards the packet.
	Drop
)

// TCPPacket is one outbound TCP packet taken off its path. It is decoded
// with a copy, so the Handler may keep it.
type TCPPacket struct {
	// Src and Dst are unmapped.
	Src, Dst netip.AddrPort
	// HopLimit is the IPv4 TTL or IPv6 hop limit as the kernel sent it.
	HopLimit uint8
	// TCP is the TCP header, with its options and payload.
	TCP *layers.TCP
}

// Handler decides one outbound packet. Calls are serial, so a Handler that
// blocks holds up every intercepted packet. A Handler must not call Close:
// Close waits for the call to return.
type Handler func(p TCPPacket) Verdict

// Options configures an Interceptor.
type Options struct {
	// Port is the TCP port whose outbound packets are intercepted: their
	// destination port, and the source port of the SYN/ACKs.
	Port uint16
	// QueueNum is the NFQUEUE queue number on Linux.
	QueueNum uint16
	// Mark is the socket mark of spoofdpi's own packets: packets with
	// exactly this mark are never intercepted. See SenderControl.
	Mark uint32
	// Loopback intercepts loopback traffic too, which is left alone
	// otherwise. Only the root tests set it.
	Loopback bool
	// Logger gets what fails without stopping the interception, such as a
	// verdict the kernel did not take.
	Logger zerolog.Logger
}

// pump takes packets off their path on one system. run hands each one to
// fn, with whether it is inbound, and applies the verdict fn returns. It
// returns nil when ctx is done or the pump is closed, and, once the pump
// has failed, its error, in this and every later run. Packets that arrive
// while no run is active are accepted.
type pump interface {
	run(ctx context.Context, fn func(data []byte, inbound bool) Verdict) error
	close() error
	String() string
}

// Interceptor takes packets off their path with the pump of the system,
// and hands them to a Handler and a SYN/ACK callback. Its methods are safe
// for concurrent use.
type Interceptor struct {
	opts Options

	mu         sync.Mutex
	pump       pump
	synAckFams netutil.FamilySet
	onSynAck   func(capture.SynAck)
}

// New returns a closed Interceptor configured with opts.
func New(opts Options) *Interceptor {
	return &Interceptor{opts: opts}
}

// StartSynAcks makes the Interceptor hand the SYN/ACKs of the address
// families in fams to fn, as capture.Live.StartSynAcks does: fn gets every
// inbound packet that capture.ParseSynAck accepts, one at a time, and must
// not block, nor call Close, which waits for it to return. It only stores
// fams and fn, so it may be called before Open.
// It fails if it was called before.
func (i *Interceptor) StartSynAcks(
	fams netutil.FamilySet,
	fn func(capture.SynAck),
) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.onSynAck != nil {
		return errSynAckStarted
	}
	i.synAckFams = fams
	i.onSynAck = fn
	return nil
}

// Open acquires the pump of the system: on Linux, binds the NFQUEUE queue
// and installs the nftables table. It fails with ErrNeedsRoot,
// ErrUnsupported or ErrBusy, wrapped, when one of them says why, and when
// the Interceptor is already open.
func (i *Interceptor) Open() error {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.pump != nil {
		return errAlreadyOpen
	}
	p, err := openPump(i.opts)
	if err != nil {
		return err
	}
	i.pump = p
	return nil
}

// Close releases the pump if the Interceptor is open, which makes a Run
// return. Packets the pump holds without a verdict are left to the kernel,
// which drops them, and TCP sends them again. It may be called more than
// once.
func (i *Interceptor) Close() {
	i.mu.Lock()
	p := i.pump
	i.pump = nil
	i.mu.Unlock()
	if p == nil {
		return
	}
	if err := p.close(); err != nil {
		i.opts.Logger.Warn().Err(err).Msgf("failed to close %s", p)
	}
}

// Run hands the packets the pump takes to h, or to the SYN/ACK callback
// for the inbound ones, until ctx is done or the Interceptor is closed,
// and then returns nil. Once the pump has failed, it returns the pump's
// error, as does every later Run. It fails at once when the Interceptor is
// not open. A nil h accepts every outbound packet. Only one Run may be
// active at a time.
func (i *Interceptor) Run(ctx context.Context, h Handler) error {
	i.mu.Lock()
	p := i.pump
	i.mu.Unlock()
	if p == nil {
		return errNotOpen
	}
	return p.run(ctx, func(data []byte, inbound bool) Verdict {
		return i.dispatch(data, inbound, h)
	})
}

// String names the pump of an open Interceptor, such as "nfqueue 12501".
func (i *Interceptor) String() string {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.pump == nil {
		return "interceptor (closed)"
	}
	return i.pump.String()
}

// SenderControl returns the socket control that marks a socket with mark,
// like net.Dialer.Control, so that the packets spoofdpi sends from it pass
// an Interceptor whose Options.Mark is mark. On Linux, it sets SO_MARK. On
// other systems, it returns nil.
func SenderControl(mark uint32) func(network, address string, c syscall.RawConn) error {
	return senderControl(mark)
}

// dispatch decides the IP packet data. It accepts a packet without a TCP
// layer, such as a fragment or one behind an IPv6 extension header gopacket
// cannot decode, and every inbound packet, after handing a SYN/ACK of the
// stored families to the SYN/ACK callback. It hands the other outbound
// packets to h.
func (i *Interceptor) dispatch(data []byte, inbound bool, h Handler) Verdict {
	p := decodeIP(data)
	if p == nil {
		return Accept
	}
	tcp, ok := p.Layer(layers.LayerTypeTCP).(*layers.TCP)
	if !ok {
		return Accept
	}
	if inbound {
		i.handleSynAck(p)
		return Accept
	}
	if h == nil {
		return Accept
	}
	return h(tcpPacketOf(p, tcp))
}

// handleSynAck hands p to the SYN/ACK callback if it is a SYN/ACK of the
// stored families.
func (i *Interceptor) handleSynAck(p gopacket.Packet) {
	i.mu.Lock()
	fams, fn := i.synAckFams, i.onSynAck
	i.mu.Unlock()
	if fn == nil {
		return
	}
	sa, ok := capture.ParseSynAck(p)
	if !ok || !fams.Has(netutil.FamilyOfIP(sa.Src)) {
		return
	}
	fn(sa)
}

// decodeIP decodes data, with a copy, as an IPv4 or IPv6 packet by its
// version nibble. It returns nil for any other version.
func decodeIP(data []byte) gopacket.Packet {
	if len(data) == 0 {
		return nil
	}
	var first gopacket.LayerType
	switch data[0] >> 4 {
	case 4:
		first = layers.LayerTypeIPv4
	case 6:
		first = layers.LayerTypeIPv6
	default:
		return nil
	}
	return gopacket.NewPacket(data, first, gopacket.Default)
}

// tcpPacketOf returns the TCPPacket of p, an IPv4 or IPv6 packet whose TCP
// layer is tcp.
func tcpPacketOf(p gopacket.Packet, tcp *layers.TCP) TCPPacket {
	var src, dst netip.Addr
	var hopLimit uint8
	switch ip := p.NetworkLayer().(type) {
	case *layers.IPv4:
		src, _ = netip.AddrFromSlice(ip.SrcIP)
		dst, _ = netip.AddrFromSlice(ip.DstIP)
		hopLimit = ip.TTL
	case *layers.IPv6:
		src, _ = netip.AddrFromSlice(ip.SrcIP)
		dst, _ = netip.AddrFromSlice(ip.DstIP)
		hopLimit = ip.HopLimit
	}
	return TCPPacket{
		Src:      netip.AddrPortFrom(src.Unmap(), uint16(tcp.SrcPort)),
		Dst:      netip.AddrPortFrom(dst.Unmap(), uint16(tcp.DstPort)),
		HopLimit: hopLimit,
		TCP:      tcp,
	}
}
