package desync

import (
	"context"
	"math/rand/v2"
	"net"

	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/packetio/inject"
)

// fakeSender writes the fake packets of one connection, at the sequence
// numbers it is given: with the fake TTL, split to fit the path MTU, and
// with a bad MD5 signature if asked for.
type fakeSender struct {
	writer TCPFakeWriter
	conn   net.Conn
	ttl    uint8

	// mss is the largest payload of one fake packet: the connection's MSS,
	// less the room for the options fakes carry, so that no fake exceeds
	// the path MTU. Without options, fakes are split where the kernel
	// splits the real data. See fakeMSS.
	mss int

	// badMD5Sig adds a TCP MD5 signature option with a random digest to
	// every fake.
	badMD5Sig bool
}

// fallbackMSS is used when the connection's MSS cannot be read. It is low
// enough for paths with a reduced MTU, such as VPNs and PPPoE.
const fallbackMSS = 1200

// minFakeMSS is the smallest payload of one fake packet.
const minFakeMSS = 64

// fakeMSS returns the largest payload of one fake packet on conn: its MSS,
// less the room for the MD5 signature option if fakes carry one.
func fakeMSS(conn net.Conn, badMD5Sig bool) int {
	mss := connMSS(conn)
	if badMD5Sig {
		mss -= inject.MD5SigOptionLen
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

// md5Digest returns a random digest for the MD5 signature option of one
// fake packet.
func md5Digest() *[inject.MD5SigDigestLen]byte {
	var digest [inject.MD5SigDigestLen]byte
	for i := range digest {
		digest[i] = byte(rand.Uint32())
	}
	return &digest
}

func newFakeSender(
	writer TCPFakeWriter,
	conn net.Conn,
	ttl uint8,
	mss int,
	badMD5Sig bool,
) *fakeSender {
	return &fakeSender{
		writer:    writer,
		conn:      conn,
		ttl:       ttl,
		mss:       mss,
		badMD5Sig: badMD5Sig,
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
		if err := f.writePiece(piece, seq); err != nil {
			return total, err
		}
		total += len(piece)
		seq.Seq += uint32(len(piece))
		payload = payload[len(piece):]
	}

	return total, nil
}

// writePiece sends piece as one fake packet at seq.
func (f *fakeSender) writePiece(piece []byte, seq SeqAck) error {
	src, dst, err := tcpEndpoints(f.conn.LocalAddr(), f.conn.RemoteAddr(), f.ttl)
	if err != nil {
		return err
	}
	seg := inject.TCPSegment{
		Src:      src,
		Dst:      dst,
		Seq:      seq.Seq,
		Ack:      seq.Ack,
		HopLimit: f.ttl,
		Payload:  piece,
	}
	if f.badMD5Sig {
		seg.MD5Sig = md5Digest()
	}
	return f.writer.WriteTCP(seg)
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
