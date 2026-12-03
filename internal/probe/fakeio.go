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
	"github.com/xvzc/spoofdpi/internal/packetio/capture"
	"github.com/xvzc/spoofdpi/internal/packetio/inject"
	"github.com/xvzc/spoofdpi/internal/sysnet/route"
)

// errFakeCapture marks the failure to open the capture handle of the fake
// stack, or for lack of root the socket its fake packets are sent through.
var errFakeCapture = errors.New("open capture")

// fakeLog is what the fake packets of one attempt were.
type fakeLog struct {
	// sent is the number of fake packets sent.
	sent int
	// first is the sequence numbers of the first one sent.
	first desync.TCPFlowCursor
	// pieces are the sequence numbers and payload lengths of those sent.
	pieces []fakePiece
	// err is the first error a fake packet failed with.
	err error
}

// fakePiece is the sequence numbers and payload length of a fake packet.
type fakePiece struct {
	desync.TCPFlowCursor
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

// desyncFakes is the fake stack of spoofdpi's desync package.
type desyncFakes struct {
	stack *desync.TCPStack
}

func (f desyncFakes) desyncer(ttl uint8) (helloSender, *fakeLog) {
	log := &fakeLog{}
	return desync.NewTLSDesyncer(
		zerolog.Nop(),
		recordingWriter{
			TCPFakeWriter: fixedTTLWriter{TCPFakeWriter: f.stack.Writer, ttl: ttl},
			log:           log,
		},
		unlearnedHops{HopRegistry: f.stack.Hops},
		f.stack,
		nil,
	), log
}

// openFakeStack opens spoofdpi's packet stack on the interface of the
// default route, as spoofdpi does, and registers servers for TCP hop-count
// learning, so that its sniffer learns the sequence numbers of their
// connections. Like spoofdpi's, the stack stays open until the process
// exits.
func openFakeStack(ctx context.Context, servers []netip.Addr) (fakeStack, error) {
	iface, _, err := route.InternetInterface()
	if err != nil {
		return nil, err
	}
	sender, err := inject.Open(netutil.FamilyV4, inject.Options{})
	if errors.Is(err, inject.ErrNeedsRoot) {
		return nil, fmt.Errorf("%w: %w", errFakeCapture, err)
	}
	if err != nil {
		return nil, err
	}
	live, err := capture.OpenLive(iface)
	if err != nil {
		_ = sender.Close()
		return nil, fmt.Errorf("%w: on %s: %w", errFakeCapture, iface.Name, err)
	}
	stack := desync.NewTCPStack(
		"",
		zerolog.Nop(),
		inject.Senders{V4: sender},
		desync.NewHopEstimator(),
	)
	_, err = stack.Capture(
		desync.EgressIface{
			Iface: *iface,
			Fams:  netutil.NewFamilySet(netutil.FamilyV4),
		},
		netutil.FamilyV4,
		live,
	)
	// On a link type the capture filter does not support, the probe runs
	// without learning sequence numbers rather than failing.
	if err != nil && !errors.Is(err, capture.ErrUnsupportedLinkType) {
		_ = sender.Close()
		return nil, fmt.Errorf("%w: on %s: %w", errFakeCapture, iface.Name, err)
	}
	stack.Hops.Register(desync.ProtoTCP, servers)
	return desyncFakes{stack: stack}, nil
}

// unlearnedHops is a hop registry that reports no learned hop count for any
// server, so that the desyncer sends the fake packets to a server whatever
// hop count the sniffer learned, even one on the local link.
type unlearnedHops struct {
	desync.HopRegistry
}

func (unlearnedHops) Lookup(desync.Proto, net.IP) desync.HopEstimate {
	return desync.HopEstimate{Source: desync.HopSourceDefault}
}

// fixedTTLWriter is a writer whose fake packets leave with ttl, the TTL
// the probe chose from the actual hop count, rather than the one the
// desyncer computed from the sniffer's hop count.
type fixedTTLWriter struct {
	desync.TCPFakeWriter
	ttl uint8
}

func (w fixedTTLWriter) WriteTCP(seg inject.TCPSegment) error {
	seg.HopLimit = w.ttl
	return w.TCPFakeWriter.WriteTCP(seg)
}

// recordingWriter is a writer that records the fake packets it sends in
// log: the desyncer goes on with the real ClientHello when they fail.
type recordingWriter struct {
	desync.TCPFakeWriter
	log *fakeLog
}

func (w recordingWriter) WriteTCP(seg inject.TCPSegment) error {
	if err := w.TCPFakeWriter.WriteTCP(seg); err != nil {
		if w.log.err == nil {
			w.log.err = err
		}
		return err
	}
	cursor := desync.TCPFlowCursor{Seq: seg.Seq, Ack: seg.Ack}
	if w.log.sent == 0 {
		w.log.first = cursor
	}
	w.log.sent++
	w.log.pieces = append(
		w.log.pieces,
		fakePiece{TCPFlowCursor: cursor, length: len(seg.Payload)},
	)
	return nil
}
