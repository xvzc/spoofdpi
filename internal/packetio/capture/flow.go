package capture

import (
	"context"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/gopacket"
)

// FlowKey names a TCP connection to a server.
type FlowKey struct {
	Server    netip.AddrPort
	LocalPort uint16
}

// FlowSegment is a captured segment of a watched connection.
type FlowSegment struct {
	// Out is set for a segment this host sent to the server.
	Out bool
	TCPSegment
}

// FlowWatch reads TCP segments from a capture handle and keeps those of the
// connections it is told to watch, in both directions.
type FlowWatch struct {
	src     Handle
	stopped atomic.Bool
	done    chan struct{}

	mu    sync.Mutex
	flows map[FlowKey][]FlowSegment
	// added is closed, and replaced, when a segment is kept.
	added chan struct{}
}

// NewFlowWatch starts reading from src. Close stops it and closes src.
func NewFlowWatch(src Handle) *FlowWatch {
	w := &FlowWatch{
		src:   src,
		done:  make(chan struct{}),
		flows: map[FlowKey][]FlowSegment{},
		added: make(chan struct{}),
	}
	go w.read()
	return w
}

func (w *FlowWatch) read() {
	defer close(w.done)
	linkType := w.src.LinkType()
	for !w.stopped.Load() {
		data, _, err := w.src.ReadPacketData()
		if err != nil {
			if IsReadTimeout(err) {
				continue
			}
			// The checks that need the capture then find nothing.
			return
		}
		seg, ok := ParseTCPSegment(gopacket.NewPacket(data, linkType, gopacket.Default))
		if !ok {
			continue
		}
		w.keep(seg)
	}
}

// keep keeps seg if it belongs to a watched connection.
func (w *FlowWatch) keep(seg TCPSegment) {
	src, srcOK := netip.AddrFromSlice(seg.Src.To4())
	dst, dstOK := netip.AddrFromSlice(seg.Dst.To4())
	if !srcOK || !dstOK {
		return
	}
	in := FlowKey{netip.AddrPortFrom(src, seg.SrcPort), seg.DstPort}
	out := FlowKey{netip.AddrPortFrom(dst, seg.DstPort), seg.SrcPort}

	w.mu.Lock()
	defer w.mu.Unlock()
	key, isOut := in, false
	if _, ok := w.flows[in]; !ok {
		if _, ok := w.flows[out]; !ok {
			return
		}
		key, isOut = out, true
	}
	w.flows[key] = append(w.flows[key], FlowSegment{Out: isOut, TCPSegment: seg})
	close(w.added)
	w.added = make(chan struct{})
}

// Track starts keeping the segments of flow, and returns the function that
// stops it and forgets them.
func (w *FlowWatch) Track(flow FlowKey) (untrack func()) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.flows[flow] = nil
	return func() {
		w.mu.Lock()
		defer w.mu.Unlock()
		delete(w.flows, flow)
	}
}

// Await waits up to wait until check, given the segments of flow kept so
// far, returns true, and reports whether it did. It returns false if check
// does not return true in time, or ctx ends.
func (w *FlowWatch) Await(
	ctx context.Context,
	flow FlowKey,
	wait time.Duration,
	check func(segs []FlowSegment) bool,
) bool {
	timer := time.NewTimer(wait)
	defer timer.Stop()
	for {
		w.mu.Lock()
		decided := check(w.flows[flow])
		added := w.added
		w.mu.Unlock()
		if decided {
			return true
		}

		select {
		case <-added:
		case <-timer.C:
			return false
		case <-ctx.Done():
			return false
		}
	}
}

// Close stops reading and closes the capture handle. The reader sees the
// stop within one read timeout; the handle is closed only after it has
// returned, since closing it under a blocked read is not safe.
func (w *FlowWatch) Close() {
	w.stopped.Store(true)
	<-w.done
	w.src.Close()
}
