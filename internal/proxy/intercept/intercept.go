// Package intercept implements the intercept mode: it takes the first
// outbound packets of each TLS connection off their path, collects the
// Client Hello from them and sends it desynchronized, in packets it builds
// from the connection's own. The kernel keeps the connection: spoofdpi
// never terminates it, and lets every packet it does not need pass.
//
// Its roles:
//   - intercept.go: the Proxy, its flow table and the state of each flow.
//   - conn.go: flowConn, which sends what the desyncer writes as the
//     packets of a flow.
package intercept

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/gopacket/layers"
	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/desync"
	"github.com/xvzc/spoofdpi/internal/logging"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/packetio/inject"
	pktintercept "github.com/xvzc/spoofdpi/internal/packetio/intercept"
	"github.com/xvzc/spoofdpi/internal/proto"
	"github.com/xvzc/spoofdpi/internal/proxy"
)

// The Interceptor hands its SYN/ACKs to the sniffers of a desync.TCPStack.
var _ desync.SynAckCapture = (*pktintercept.Interceptor)(nil)

const (
	// maxFlows bounds the flow table: the SYN of a new connection is let
	// pass untracked while it is full.
	maxFlows = 65536
	// handshakeRetention is how long a flow whose handshake has not sent
	// data yet is kept without a packet, as a client may wait long for a
	// SYN/ACK.
	handshakeRetention = 60 * time.Second
	// flowRetention is how long a flow past its handshake is kept without
	// a packet.
	flowRetention = 10 * time.Second
	// helloAssemblyTimeout is how long the segments of a Client Hello are
	// held, from the first, before they are let pass as they came.
	helloAssemblyTimeout = 500 * time.Millisecond
	// maxRedesyncs is how many retransmissions of a Client Hello are sent
	// desynchronized again, before the next one is let pass.
	maxRedesyncs = 2
	// sweepInterval is how often the flow table is swept.
	sweepInterval = 100 * time.Millisecond
)

// queue takes packets off their path; *pktintercept.Interceptor in
// production. Tests replace it.
type queue interface {
	Open() error
	Run(ctx context.Context, h pktintercept.Handler) error
	Close()
	String() string
}

// flowState is where a flow is in its life.
type flowState uint8

const (
	// stateHandshake waits for the first data packet.
	stateHandshake flowState = iota
	// stateCollecting holds the segments of the Client Hello.
	stateCollecting
	// stateDone has sent the Client Hello desynchronized, and watches for
	// its retransmissions.
	stateDone
	// statePassthrough lets every packet pass.
	statePassthrough
)

// flow is one TCP connection the Proxy tracks, from the local host's view.
type flow struct {
	key      netutil.NATKey
	src, dst netip.AddrPort
	state    flowState
	// isn is the sequence number of the first data byte: the SYN's plus 1.
	isn uint32
	// ack is the acknowledgment number of the first data packet.
	ack uint32
	// tmpl is the TCP header of the first data packet, which the packets
	// the Proxy sends copy, and hopLimit is that packet's hop limit.
	tmpl     *layers.TCP
	hopLimit uint8
	// buf holds the data from isn on, as collected.
	buf []byte
	// mss is the largest payload of the packets collected.
	mss int
	// hello, opts and recLen are the Client Hello at the start of buf, the
	// desync options it is sent with, and the length of its record, once
	// it is complete.
	hello  *proto.TLSClientHello
	opts   *config.DesyncOptions
	recLen int
	// redesyncs counts the retransmissions of the Client Hello sent
	// desynchronized again.
	redesyncs int
	// collectingSince is when the first data packet came, and touched when
	// the last packet did.
	collectingSince time.Time
	touched         time.Time
	// ctx carries the flow's own trace ID.
	ctx context.Context
}

// Proxy desynchronizes the Client Hellos of the TLS connections whose
// packets its queue takes off their path. Its packet handler and its sweeper
// share the flow table, under mu.
type Proxy struct {
	logger   zerolog.Logger
	q        queue
	desyncer *desync.TLSDesyncer
	policy   *proxy.Policy
	senders  inject.Senders
	// cursors, if not nil, gets the sequence numbers of each Client Hello
	// before it is desynchronized, so that the desyncer finds them at once:
	// it is the store the desyncer's cursor source reads.
	cursors *desync.TCPFlowCursorStore
	now     func() time.Time

	// ctx is the parent of the flows' contexts: the one of Start.
	ctx context.Context

	mu    sync.Mutex
	flows map[netutil.NATKey]*flow

	started atomic.Uint64
	// done is closed once the run started by Start has ended, and err is
	// then what ended it. done is nil before Start succeeds.
	done chan struct{}
	err  error
}

// NewProxy returns a Proxy that takes packets off their path with q, sends
// the Client Hellos with desyncer and the packets it builds with senders,
// with the tls options policy selects. cursors must be the store that the
// cursor source of desyncer reads, in production the Cursors of the
// desync.TCPStack whose sniffer the Interceptor feeds, so that the desyncer
// finds the cursor of each Client Hello without waiting for a SYN/ACK. It
// may be nil only when no rule sends fakes. It does not touch the system:
// Start opens q.
func NewProxy(
	logger zerolog.Logger,
	q queue,
	desyncer *desync.TLSDesyncer,
	policy *proxy.Policy,
	senders inject.Senders,
	cursors *desync.TCPFlowCursorStore,
) *Proxy {
	return &Proxy{
		logger:   logger,
		q:        q,
		desyncer: desyncer,
		policy:   policy,
		senders:  senders,
		cursors:  cursors,
		now:      time.Now,
		ctx:      context.Background(),
		flows:    make(map[netutil.NATKey]*flow),
	}
}

// Start opens the queue and handles its packets in the background until
// ctx is cancelled, or the queue fails. It then closes the queue, which
// lets the packets of every connection pass; Wait returns after that.
func (p *Proxy) Start(ctx context.Context) error {
	if err := p.q.Open(); err != nil {
		return fmt.Errorf("failed to open packet interception: %w", err)
	}
	p.ctx = ctx
	p.done = make(chan struct{})

	sweepCtx, stopSweep := context.WithCancel(ctx)
	swept := make(chan struct{})
	go func() {
		defer close(swept)
		p.sweepLoop(sweepCtx)
	}()
	go func() {
		defer close(p.done)
		err := p.q.Run(ctx, p.handle)
		stopSweep()
		<-swept
		p.q.Close()
		p.err = err
	}()
	return nil
}

// Wait blocks until the run started by Start has ended, and returns nil on
// a normal stop, or the error of the queue that ended it. It returns at
// once if Start was not called or failed.
func (p *Proxy) Wait() error {
	if p.done == nil {
		return nil
	}
	<-p.done
	return p.err
}

// Addr names the queue, such as "nfqueue 12501".
func (p *Proxy) Addr() string {
	return p.q.String()
}

// StartedConns returns how many Client Hellos the proxy has taken to send
// desynchronized, one per connection. It only grows.
func (p *Proxy) StartedConns() uint64 {
	return p.started.Load()
}

// flowKey returns the key of the flow from src to dst, built as
// desync.TCPFlowCursorKey builds it from the local host's view.
func flowKey(src, dst netip.AddrPort) netutil.NATKey {
	return netutil.NewNATKey(
		src.Addr().AsSlice(), int(src.Port()),
		dst.Addr().AsSlice(), int(dst.Port()),
	)
}

// handle decides the outbound packet pkt.
func (p *Proxy) handle(pkt pktintercept.TCPPacket) pktintercept.Verdict {
	tcp := pkt.TCP
	key := flowKey(pkt.Src, pkt.Dst)
	now := p.now()

	p.mu.Lock()
	defer p.mu.Unlock()

	if tcp.SYN && !tcp.ACK {
		p.track(key, pkt, now)
		return pktintercept.Accept
	}
	// A connection the queue picked up mid-stream has no flow.
	f := p.flows[key]
	if f == nil {
		return pktintercept.Accept
	}
	f.touched = now
	if tcp.FIN || tcp.RST {
		delete(p.flows, key)
		return pktintercept.Accept
	}
	if f.state == statePassthrough || len(tcp.Payload) == 0 {
		return pktintercept.Accept
	}

	switch f.state {
	case stateHandshake:
		return p.startCollecting(f, pkt, now)
	case stateCollecting:
		return p.collect(f, pkt)
	case stateDone:
		return p.redesync(f, pkt)
	}
	return pktintercept.Accept
}

// track starts the flow of the SYN pkt, in its handshake, and registers its
// destination so that the sniffers learn from its SYN/ACK. A SYN that
// carries data, as in TCP Fast Open, and one that comes while the table is
// full, are let pass untracked.
func (p *Proxy) track(key netutil.NATKey, pkt pktintercept.TCPPacket, now time.Time) {
	_, known := p.flows[key]
	if len(pkt.TCP.Payload) > 0 {
		delete(p.flows, key)
		return
	}
	if !known && len(p.flows) >= maxFlows {
		p.logger.Debug().
			Str("dst", pkt.Dst.String()).
			Msg("flow table full, letting the connection pass")
		return
	}

	p.desyncer.PreparePassiveLearning([]netip.Addr{pkt.Dst.Addr()})
	p.flows[key] = &flow{
		key:     key,
		src:     pkt.Src,
		dst:     pkt.Dst,
		state:   stateHandshake,
		isn:     pkt.TCP.Seq + 1,
		touched: now,
		ctx:     logging.ContextWithTraceID(p.ctx, logging.NewTraceID()),
	}
}

// startCollecting starts collecting the Client Hello of f from its first
// data packet pkt. A flow that cannot be desynchronized, as its first data
// is not at isn or not a TLS handshake record, or no sender sends packets
// of its family, is let pass.
func (p *Proxy) startCollecting(
	f *flow,
	pkt pktintercept.TCPPacket,
	now time.Time,
) pktintercept.Verdict {
	payload := pkt.TCP.Payload
	if pkt.TCP.Seq != f.isn || payload[0] != byte(proto.TLSHandshake) ||
		!p.canSend(f.dst.Addr()) {
		f.state = statePassthrough
		return pktintercept.Accept
	}

	f.state = stateCollecting
	f.tmpl = pkt.TCP
	f.hopLimit = pkt.HopLimit
	f.ack = pkt.TCP.Ack
	f.buf = bytes.Clone(payload)
	f.mss = len(payload)
	f.collectingSince = now
	return p.complete(f, true)
}

// canSend reports whether a sender sends the packets of dst's family.
func (p *Proxy) canSend(dst netip.Addr) bool {
	if dst.Is4() {
		return p.senders.V4 != nil
	}
	return p.senders.V6 != nil
}

// collect adds the data of pkt to the Client Hello f collects. A
// retransmission of collected data is dropped; data after a gap lets the
// flow pass, with what it collected sent as it came.
func (p *Proxy) collect(f *flow, pkt pktintercept.TCPPacket) pktintercept.Verdict {
	payload := pkt.TCP.Payload
	f.mss = max(f.mss, len(payload))

	// int32 makes the distance from isn signed, across the wrap of the
	// sequence space.
	start := int64(int32(pkt.TCP.Seq - f.isn))
	end := start + int64(len(payload))
	have := int64(len(f.buf))
	switch {
	case start < 0 || start > have:
		p.flushRaw(f, "gap in the client hello")
		return pktintercept.Accept
	case end <= have:
		return pktintercept.Drop
	}
	f.buf = append(f.buf, payload[have-start:]...)
	return p.complete(f, false)
}

// complete sends the Client Hello of f once its record is collected, and
// holds the data while it is not. only tells that the packet being decided
// carries all the data of f. It lets the flow pass when the record is not
// a Client Hello, or is too long to be one, or when only is true and the
// options skip the desync.
func (p *Proxy) complete(f *flow, only bool) pktintercept.Verdict {
	if len(f.buf) < proto.TLSHeaderLen {
		return pktintercept.Drop
	}
	payloadLen := binary.BigEndian.Uint16(f.buf[3:5])
	if payloadLen > proto.TLSMaxPayloadLen {
		return p.passRaw(f, only, "record too long for a client hello")
	}
	recLen := proto.TLSHeaderLen + int(payloadLen)
	if len(f.buf) < recLen {
		return pktintercept.Drop
	}

	msg, err := proto.ReadTLSMessage(bytes.NewReader(f.buf[:recLen]))
	var hello *proto.TLSClientHello
	if err == nil {
		hello, err = proto.ParseTLSClientHello(msg)
	}
	if err != nil {
		return p.passRaw(f, only, err.Error())
	}

	logger := f.logger(p.logger)
	opts := p.policy.TLSFor(logger, hello.SNI(), "", []netip.Addr{f.dst.Addr()})
	if only && opts.TLSSkip {
		f.state = statePassthrough
		return pktintercept.Accept
	}

	f.hello, f.opts, f.recLen = hello, opts, recLen
	p.started.Add(1)
	p.desync(f)
	return pktintercept.Drop
}

// passRaw lets f pass with the data it collected as it came: in the packet
// being decided, which is accepted, when only tells that it carries all of
// it, or else sent again, and the packet is dropped.
func (p *Proxy) passRaw(f *flow, only bool, reason string) pktintercept.Verdict {
	if only {
		logger := f.logger(p.logger)
		logger.Debug().Str("reason", reason).Msg("letting the connection pass")
		f.state = statePassthrough
		f.buf = nil
		return pktintercept.Accept
	}
	p.flushRaw(f, reason)
	return pktintercept.Drop
}

// flushRaw sends the data f collected as it came, at the original hop limit,
// and lets f pass. A failure to send it is logged: the kernel sends the
// data again, and the flow lets it pass then.
func (p *Proxy) flushRaw(f *flow, reason string) {
	logger := f.logger(p.logger)
	logger.Debug().Str("reason", reason).Msg("letting the connection pass")
	f.state = statePassthrough
	_, err := newFlowConn(p.senders, f).Write(f.buf)
	f.buf = nil
	if err != nil {
		logger.Warn().Err(err).Msg("failed to send the collected data")
	}
}

// redesync sends the Client Hello of f desynchronized again when pkt
// retransmits part of it, at most maxRedesyncs times; after that, the flow
// lets it pass. Other packets pass.
func (p *Proxy) redesync(f *flow, pkt pktintercept.TCPPacket) pktintercept.Verdict {
	start := int64(int32(pkt.TCP.Seq - f.isn))
	end := start + int64(len(pkt.TCP.Payload))
	if start >= int64(f.recLen) || end <= 0 {
		return pktintercept.Accept
	}
	if f.redesyncs >= maxRedesyncs {
		f.state = statePassthrough
		return pktintercept.Accept
	}
	f.redesyncs++
	p.desync(f)
	return pktintercept.Drop
}

// desync sends the Client Hello of f desynchronized, then the data
// collected after it, and moves f to stateDone. On a failure, f lets its
// packets pass: the kernel sends the data that did not go out again.
func (p *Proxy) desync(f *flow) {
	// The desyncer reads the sequence numbers of the fakes from the cursor
	// store, which then needs no SYN/ACK: the pump must not wait for one.
	if p.cursors != nil {
		p.cursors.Put(f.key, desync.TCPFlowCursor{Seq: f.isn, Ack: f.ack})
	}
	conn := newFlowConn(p.senders, f)
	_, err := p.desyncer.Desync(f.ctx, conn, f.hello, f.opts)
	if err == nil {
		_, err = conn.Write(f.buf[f.recLen:])
	}
	if err == nil {
		err = conn.flush()
	}
	if err != nil {
		f.state = statePassthrough
		logger := f.logger(p.logger)
		logger.Warn().
			Err(err).
			Msg("failed to send the client hello, letting the connection pass")
		return
	}
	f.state = stateDone
}

// sweepLoop sweeps the flow table every sweepInterval until ctx is done.
func (p *Proxy) sweepLoop(ctx context.Context) {
	ticker := time.NewTicker(sweepInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			p.sweep(p.now())
		}
	}
}

// sweep lets pass, as they came, the Client Hellos collected for longer than
// helloAssemblyTimeout at now, and deletes the flows idle for longer than
// their retention.
func (p *Proxy) sweep(now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for key, f := range p.flows {
		if f.state == stateCollecting &&
			now.Sub(f.collectingSince) >= helloAssemblyTimeout {
			p.flushRaw(f, "client hello incomplete")
		}
		retention := flowRetention
		if f.state == stateHandshake {
			retention = handshakeRetention
		}
		if now.Sub(f.touched) >= retention {
			delete(p.flows, key)
		}
	}
}

// logger returns the logger of f, with its trace ID.
func (f *flow) logger(base zerolog.Logger) zerolog.Logger {
	return logging.WithLocalScope(f.ctx, base, "intercept").With().
		Str("dst", f.dst.String()).
		Logger()
}
