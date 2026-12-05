package desync

import (
	"context"
	"net"

	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/netutil"
)

// fakeSender sends the fake packets of one connection: the copies of the
// fake Client Hello sent before the real one (preflight), and the copies
// of each real segment sent around it (stutter).
//
// Every fake carries the real sequence numbers of the bytes it covers,
// plus fake-seq-offset and fake-ack-offset.
type fakeSender struct {
	writer    TCPSeqWriter
	conn      net.Conn
	ttl       uint8
	opts      *config.HTTPSOptions
	realStart SeqAck
	fakeStart SeqAck

	// mss is the largest payload of one fake packet: the connection's MSS,
	// less the room for the options fakes carry, so that no fake exceeds
	// the path MTU. Without options, fakes are split where the kernel
	// splits the real data.
	mss int
}

// fallbackMSS is used when the connection's MSS cannot be read. It is low
// enough for paths with a reduced MTU, such as VPNs and PPPoE.
const fallbackMSS = 1200

// minFakeMSS is the smallest payload of one fake packet.
const minFakeMSS = 64

// fakeMSS returns the largest payload of one fake packet on conn: its MSS,
// less the room for the TCP options fakes carry.
func fakeMSS(conn net.Conn, opts *config.HTTPSOptions) int {
	mss := connMSS(conn)
	if opts.FakeBadMD5Sig {
		mss -= MD5SigOptionLen
	}
	// Real kernels report MSS values far above this, but write must always
	// make progress.
	return max(mss, minFakeMSS)
}

// connMSS returns conn's MSS, or fallbackMSS if it cannot be read.
func connMSS(conn net.Conn) int {
	mss, err := netutil.MSS(conn)
	if err != nil || mss <= 0 {
		return fallbackMSS
	}
	return mss
}

func newFakeSender(
	writer TCPSeqWriter,
	conn net.Conn,
	ttl uint8,
	opts *config.HTTPSOptions,
	real SeqAck,
) *fakeSender {
	return &fakeSender{
		writer:    writer,
		conn:      conn,
		ttl:       ttl,
		opts:      opts,
		realStart: real,
		fakeStart: fakeSeqAck(real, opts),
		mss:       fakeMSS(conn, opts),
	}
}

// write sends payload as fake packets starting at sa, split into pieces of
// at most f.mss bytes with consecutive sequence numbers.
func (f *fakeSender) write(
	ctx context.Context,
	payload []byte,
	sa SeqAck,
) (int, error) {
	var total int
	for len(payload) > 0 {
		piece := payload[:min(len(payload), f.mss)]
		n, err := f.writer.WriteCraftedPacketWithSeq(
			ctx,
			f.conn.LocalAddr(),
			f.conn.RemoteAddr(),
			f.ttl,
			piece,
			TCPFake{SeqAck: sa, BadMD5Sig: f.opts.FakeBadMD5Sig},
		)
		total += n
		if err != nil {
			return total, err
		}
		sa.Seq += uint32(len(piece))
		payload = payload[len(piece):]
	}

	return total, nil
}

// preflight sends opts.FakePreflight copies of the fake Client Hello, each
// starting where the real one starts and cut where the real segments
// cut it. The pieces go out in order, whatever opts.Disorder says. Fakes do
// not consume the connection's sequence space.
func (f *fakeSender) preflight(
	ctx context.Context,
	real []Segment,
) (int, error) {
	var total int
	pieces := cutLike(f.opts.FakePacket, real)

	for range f.opts.FakePreflight {
		cur := f.fakeStart
		for _, piece := range pieces {
			n, err := f.write(ctx, piece, cur)
			total += n
			if err != nil {
				return total, err
			}
			cur.Seq += uint32(len(piece))
		}
	}

	return total, nil
}

// cutLike cuts fake at the offsets where segments, laid end to end, cut
// the data they hold, which fall strictly inside fake. The end of the data
// is not a cut. An empty fake has no pieces.
func cutLike(fake []byte, segments []Segment) [][]byte {
	var total int
	for _, s := range segments {
		total += len(s.Packet)
	}

	var pieces [][]byte
	start, end := 0, 0
	for _, s := range segments {
		end += len(s.Packet)
		if end >= total || end >= len(fake) {
			break
		}
		if end > start {
			pieces = append(pieces, fake[start:end])
			start = end
		}
	}
	if start < len(fake) {
		pieces = append(pieces, fake[start:])
	}

	return pieces
}

// stutter sends count fake copies of payload, the bytes of the real
// segment that starts at real, at that segment's sequence numbers plus
// fake-seq-offset and fake-ack-offset.
func (f *fakeSender) stutter(
	ctx context.Context,
	payload []byte,
	real SeqAck,
	count int,
) (int, error) {
	sa := fakeSeqAck(real, f.opts)

	var total int
	for range count {
		n, err := f.write(ctx, payload, sa)
		if err != nil {
			return total, err
		}
		total += n
	}

	return total, nil
}
