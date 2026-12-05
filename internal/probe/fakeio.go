package probe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/desync"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/packetio/inject"
	"github.com/xvzc/spoofdpi/internal/route"
)

// errFakeCapture marks the failure to open the capture handle of the fake
// stack, or for lack of root the socket its fake packets are sent through.
var errFakeCapture = errors.New("open capture")

// fakeLog is what the fake packets of one attempt were.
type fakeLog struct {
	// sent is the number of fake packets sent.
	sent int
	// first is the header of the first one sent.
	first desync.TCPFake
	// pieces are the sequence numbers and payload lengths of those sent.
	pieces []fakePiece
	// err is the first error a fake packet failed with.
	err error
}

// fakePiece is the sequence numbers and payload length of a fake packet.
type fakePiece struct {
	desync.SeqAck
	length int
}

// fakeStack sends the fake packets of the fake and server checks; tests
// replace it.
type fakeStack interface {
	// desyncer returns spoofdpi's desyncer, sending its fake packets with
	// TTL ttl, and the log of the fake packets it sends.
	desyncer(ttl uint8) (helloSender, *fakeLog)
}

// openFakesFunc opens the fake stack, for connections to servers.
type openFakesFunc func(ctx context.Context, servers []netip.Addr) (fakeStack, error)

// desyncFakes is the fake stack of spoofdpi's desync package, and the hop
// store its sniffer learns into.
type desyncFakes struct {
	stack *desync.TCPStack
	hops  *desync.HopStore
}

func (f desyncFakes) desyncer(ttl uint8) (helloSender, *fakeLog) {
	log := &fakeLog{}
	return desync.NewTLSDesyncer(
		zerolog.Nop(),
		recordingWriter{
			TCPSeqWriter: fixedTTLWriter{TCPSeqWriter: f.stack.Writer, ttl: ttl},
			log:          log,
		},
		unlearnedHops{HopReader: f.hops},
		f.stack,
		nil,
	), log
}

// openFakeStack opens spoofdpi's packet stack on the interface of the
// default route, as spoofdpi does, and registers servers
// for TCP hop-count learning, so that its sniffer learns the sequence
// numbers of their connections. Like spoofdpi's, the stack stays open until the process
// exits.
func openFakeStack(ctx context.Context, servers []netip.Addr) (fakeStack, error) {
	iface, _, err := route.InternetInterface()
	if err != nil {
		return nil, err
	}
	sender, err := desync.OpenSender(netutil.FamilyV4, inject.Options{})
	if errors.Is(err, inject.ErrNeedsRoot) {
		return nil, fmt.Errorf("%w: %w", errFakeCapture, err)
	}
	if err != nil {
		return nil, err
	}
	hops := desync.NewHopStore()
	stack, err := desync.OpenTCPStack(
		"",
		zerolog.Nop(),
		[]desync.EgressIface{{
			Iface: *iface,
			Fams:  netutil.NewFamilySet(netutil.FamilyV4),
		}},
		netutil.FamilyV4,
		desync.Senders{V4: sender},
		hops,
	)
	if err != nil {
		_ = sender.Close()
		return nil, fmt.Errorf("%w: %w", errFakeCapture, err)
	}
	ips := make([]net.IP, len(servers))
	for i, s := range servers {
		ips[i] = s.AsSlice()
	}
	hops.Register(desync.ProtoTCP, ips)
	return desyncFakes{stack: stack, hops: hops}, nil
}

// unlearnedHops is a hop reader that reports no learned hop count for any
// server, so that the desyncer sends the fake packets to a server whatever
// hop count the sniffer learned, even one on the local link.
type unlearnedHops struct {
	desync.HopReader
}

func (unlearnedHops) Lookup(desync.Proto, net.IP) desync.HopEstimate {
	return desync.HopEstimate{Source: desync.HopSourceDefault}
}

// fixedTTLWriter is a writer whose fake packets leave with ttl, the TTL
// the probe chose from the actual hop count, rather than the one the
// desyncer computed from the sniffer's hop count.
type fixedTTLWriter struct {
	desync.TCPSeqWriter
	ttl uint8
}

func (w fixedTTLWriter) WriteCraftedPacketWithSeq(
	ctx context.Context,
	src net.Addr,
	dst net.Addr,
	_ uint8,
	payload []byte,
	fake desync.TCPFake,
) (int, error) {
	return w.TCPSeqWriter.WriteCraftedPacketWithSeq(ctx, src, dst, w.ttl, payload, fake)
}

// recordingWriter is a writer that records the fake packets it sends in
// log: the desyncer goes on with the real ClientHello when they fail.
type recordingWriter struct {
	desync.TCPSeqWriter
	log *fakeLog
}

func (w recordingWriter) WriteCraftedPacketWithSeq(
	ctx context.Context,
	src net.Addr,
	dst net.Addr,
	ttl uint8,
	payload []byte,
	fake desync.TCPFake,
) (int, error) {
	n, err := w.TCPSeqWriter.WriteCraftedPacketWithSeq(ctx, src, dst, ttl, payload, fake)
	if err != nil {
		if w.log.err == nil {
			w.log.err = err
		}
		return n, err
	}
	if w.log.sent == 0 {
		w.log.first = fake
	}
	w.log.sent++
	w.log.pieces = append(
		w.log.pieces,
		fakePiece{SeqAck: fake.SeqAck, length: len(payload)},
	)
	return n, nil
}
