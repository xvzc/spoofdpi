package intercept

import (
	"io"
	"net"
	"net/netip"
	"time"

	"github.com/google/gopacket/layers"
	"github.com/xvzc/spoofdpi/internal/desync"
	"github.com/xvzc/spoofdpi/internal/packetio/inject"
)

var _ desync.SegmentConn = (*flowConn)(nil)

// flowConn is a flow as the desyncer writes to it: it sends what is written
// as the TCP packets of the flow, from its first data byte on. Each packet
// copies the header of the flow's first data packet, its flags, window and
// options, with the next sequence number and PSH set, and goes out at that
// packet's hop limit. Nothing is ever read from it.
type flowConn struct {
	senders  inject.Senders
	src, dst netip.AddrPort
	tmpl     *layers.TCP
	hopLimit uint8
	// seq is the sequence number of the next byte written.
	seq uint32
	mss int

	// delaying holds the packets written, in held, until flush.
	delaying bool
	held     []inject.Packet
}

// newFlowConn returns the flowConn of f, from its first data byte on.
func newFlowConn(senders inject.Senders, f *flow) *flowConn {
	return &flowConn{
		senders:  senders,
		src:      f.src,
		dst:      f.dst,
		tmpl:     f.tmpl,
		hopLimit: f.hopLimit,
		seq:      f.isn,
		mss:      f.mss,
	}
}

// Write sends b in packets of at most the MSS, or holds them while writes
// are delayed. It returns how many bytes it sent or held before a failure.
func (c *flowConn) Write(b []byte) (int, error) {
	var n int
	for len(b) > 0 {
		chunk := b[:min(len(b), c.mss)]
		header := *c.tmpl
		header.Seq = c.seq
		// Each packet is pushed, as the kernel pushes each write. The first
		// data packet often is not, when the kernel cut a larger write, and
		// a hop on the way may merge unpushed packets (GRO); some paths then
		// lose the pieces.
		header.PSH = true
		pkt, err := inject.TCPPacketFrom(
			c.src.Addr(), c.dst.Addr(), c.hopLimit, &header, chunk,
		)
		if err != nil {
			return n, err
		}
		if c.delaying {
			c.held = append(c.held, pkt)
		} else if err := c.senders.Send(pkt); err != nil {
			return n, err
		}
		c.seq += uint32(len(chunk))
		n += len(chunk)
		b = b[len(chunk):]
	}
	return n, nil
}

// flush sends the held packets, the last held first, so that they reach
// the server after, and out of order with, the packets written before.
func (c *flowConn) flush() error {
	held := c.held
	c.held = nil
	for i := len(held) - 1; i >= 0; i-- {
		if err := c.senders.Send(held[i]); err != nil {
			return err
		}
	}
	return nil
}

// MSS returns the largest payload of the packets the flow sent.
func (c *flowConn) MSS() int { return c.mss }

// DelayWrites makes the writes that follow held until flush (on), or sent
// at once.
func (c *flowConn) DelayWrites(on bool) error {
	c.delaying = on
	return nil
}

// LocalAddr and RemoteAddr are *net.TCPAddr, as the desyncer expects.
func (c *flowConn) LocalAddr() net.Addr  { return net.TCPAddrFromAddrPort(c.src) }
func (c *flowConn) RemoteAddr() net.Addr { return net.TCPAddrFromAddrPort(c.dst) }

func (c *flowConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (c *flowConn) Close() error                     { return nil }
func (c *flowConn) SetDeadline(time.Time) error      { return nil }
func (c *flowConn) SetReadDeadline(time.Time) error  { return nil }
func (c *flowConn) SetWriteDeadline(time.Time) error { return nil }
