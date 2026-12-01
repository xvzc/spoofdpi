package desync

import (
	"context"
	"net"

	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/netutil"
)

// fakeSender writes the fake packets of one connection, at the sequence
// numbers it is given: with the fake TTL, split to fit the path MTU, and
// with the TCP options opts asks for.
type fakeSender struct {
	writer TCPSeqWriter
	conn   net.Conn
	ttl    uint8
	opts   *config.HTTPSOptions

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
) *fakeSender {
	return &fakeSender{
		writer: writer,
		conn:   conn,
		ttl:    ttl,
		opts:   opts,
		mss:    fakeMSS(conn, opts),
	}
}

// write sends payload as fake packets starting at seq, split into pieces of
// at most f.mss bytes with consecutive sequence numbers.
func (f *fakeSender) write(
	ctx context.Context,
	payload []byte,
	seq SeqAck,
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
			TCPFake{SeqAck: seq, BadMD5Sig: f.opts.FakeBadMD5Sig},
		)
		total += n
		if err != nil {
			return total, err
		}
		seq.Seq += uint32(len(piece))
		payload = payload[len(piece):]
	}

	return total, nil
}

// writeChunks writes chunks one after another from seq, advancing it by
// the length of each chunk. It stops at the first chunk that fails, and
// returns the bytes written until then.
func (f *fakeSender) writeChunks(
	ctx context.Context,
	chunks [][]byte,
	seq SeqAck,
) (int, error) {
	var total int
	for _, chunk := range chunks {
		n, err := f.write(ctx, chunk, seq)
		total += n
		if err != nil {
			return total, err
		}
		seq.Seq += uint32(len(chunk))
	}

	return total, nil
}
