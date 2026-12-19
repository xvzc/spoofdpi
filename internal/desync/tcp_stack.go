package desync

import (
	"context"
	"math/rand/v2"
	"net"
	"slices"
	"time"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/packetio/capture"
	"github.com/xvzc/spoofdpi/internal/packetio/inject"
)

// cursorEntryTTL is how long a learned cursor is kept when no connection
// asks for it.
const cursorEntryTTL = 5 * time.Second

// EgressIface is an interface that the traffic of the address families in
// Fams leaves the host through. A zero Iface stands for no interface, for a
// capture that is not bound to one, such as the SYN/ACKs that an
// Interceptor takes off their path.
type EgressIface struct {
	Iface net.Interface
	Fams  netutil.FamilySet
}

var _ TCPFlowCursorSource = (*TCPStack)(nil)

// SynAckCapture is a capture handle that runs one capture of SYN/ACKs in
// the background, as capture.Live does.
type SynAckCapture interface {
	StartSynAcks(fams netutil.FamilySet, fn func(capture.SynAck)) error
	Close()
}

// TCPStack is what fake TCP packets are sent with: SYN/ACK sniffers that
// learn hop counts and sequence numbers, and a writer that sends crafted
// packets through its senders.
type TCPStack struct {
	// Sniffers are the sniffers of the interfaces whose capture handles
	// work, one per interface.
	Sniffers []*TCPSniffer
	Writer   inject.Senders
	// Hops is the hop estimator the sniffers learn into. spoofdpi gives
	// both stacks the same one, so that each protocol can fall back on the
	// hop counts the other learned.
	Hops *HopEstimator
	// Cursors holds the cursors the sniffers learn from the SYN/ACKs they
	// capture.
	Cursors *TCPFlowCursorStore

	runID  string
	logger zerolog.Logger
}

// NewTCPStack returns a stack without sniffers, whose writer sends packets
// through senders. The sniffers that Capture starts log under the trace ID
// runID, and record hop counts in hops and cursors in Cursors.
func NewTCPStack(
	runID string,
	logger zerolog.Logger,
	senders inject.Senders,
	hops *HopEstimator,
) *TCPStack {
	return &TCPStack{
		Writer:  senders,
		Hops:    hops,
		Cursors: NewTCPFlowCursorStore(cursorEntryTTL),
		runID:   runID,
		logger:  logger,
	}
}

// Capture starts on live, the capture handle opened on e, the SYN/ACK
// sniffer of e's families, as startCapture does, and returns the families
// it captures, with why the others are not, if any. Each interface must be
// captured once. A handle that starts stays open for the life of the
// process: its sniffer reads it until then.
func (s *TCPStack) Capture(
	e EgressIface,
	live SynAckCapture,
) (captured netutil.FamilySet, err error) {
	var sniffer *TCPSniffer
	captured, err = startCapture(e, live, func(fams netutil.FamilySet) error {
		sniffer = NewTCPSniffer(s.runID, s.logger, fams, s.Hops, s.Cursors)
		return sniffer.StartCapturing(live)
	})
	if captured != 0 {
		s.Sniffers = append(s.Sniffers, sniffer)
	}
	return captured, err
}

// Wait returns the cursor the sniffers learned for key, as
// TCPFlowCursorStore.Wait does. ok is false at once when no sniffer captures the
// SYN/ACKs of the address family of key's destination, as waiting would
// always time out.
func (s *TCPStack) Wait(
	ctx context.Context,
	key netutil.NATKey,
	timeout time.Duration,
) (TCPFlowCursor, bool) {
	dst := net.IP(key.DstIP[:])
	captured := slices.ContainsFunc(s.Sniffers, func(sn *TCPSniffer) bool {
		return sn.Captures(dst)
	})
	if !captured {
		return TCPFlowCursor{}, false
	}
	return s.Cursors.Wait(ctx, key, timeout)
}

// TCPFakeWriter sends the fake TCP segments desyncers build. inject.Senders
// implements it in production. The interface exists so that a caller can
// wrap the senders: the probe replaces the TTL the desyncer picks with the
// one it tries, and records the fakes sent. Tests record the segments
// instead of sending them.
type TCPFakeWriter interface {
	WriteTCP(seg inject.TCPSegment) error
}

var _ TCPFakeWriter = inject.Senders{}

// tcpFakeSender only sends: it writes the fake packets of one connection
// through a TCPFakeWriter, at the sequence numbers and the TTL it is given,
// split to fit the path MTU, and with a bad MD5 signature if asked for.
// TLSDesyncer decides whether to send fakes, what they carry and which TTL
// they get.
type tcpFakeSender struct {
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

// connMSS returns conn's MSS, the one a SegmentConn reports or else the
// socket's, or fallbackMSS if it cannot be read.
func connMSS(conn net.Conn) int {
	var mss int
	var err error
	if sc, ok := conn.(SegmentConn); ok {
		mss = sc.MSS()
	} else {
		mss, err = netutil.MSS(conn)
	}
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

func newTCPFakeSender(
	writer TCPFakeWriter,
	conn net.Conn,
	ttl uint8,
	mss int,
	badMD5Sig bool,
) *tcpFakeSender {
	return &tcpFakeSender{
		writer:    writer,
		conn:      conn,
		ttl:       ttl,
		mss:       mss,
		badMD5Sig: badMD5Sig,
	}
}

// write sends payload as fake packets starting at cursor, split into pieces
// of at most f.mss bytes with consecutive sequence numbers.
func (f *tcpFakeSender) write(
	payload []byte,
	cursor TCPFlowCursor,
) (int, error) {
	var total int
	for len(payload) > 0 {
		piece := payload[:min(len(payload), f.mss)]
		if err := f.writePiece(piece, cursor); err != nil {
			return total, err
		}
		total += len(piece)
		cursor = cursor.Advance(len(piece))
		payload = payload[len(piece):]
	}

	return total, nil
}

// writePiece sends piece as one fake packet at cursor.
func (f *tcpFakeSender) writePiece(piece []byte, cursor TCPFlowCursor) error {
	src, dst, err := tcpEndpoints(f.conn.LocalAddr(), f.conn.RemoteAddr())
	if err != nil {
		return err
	}
	seg := inject.TCPSegment{
		Src:      src,
		Dst:      dst,
		Seq:      cursor.Seq,
		Ack:      cursor.Ack,
		HopLimit: f.ttl,
		Payload:  piece,
	}
	if f.badMD5Sig {
		seg.MD5Sig = md5Digest()
	}
	return f.writer.WriteTCP(seg)
}

// writeChunks writes chunks one after another from cursor, advancing it by
// the length of each chunk. It stops at the first chunk that fails, and
// returns the bytes written until then.
func (f *tcpFakeSender) writeChunks(
	chunks [][]byte,
	cursor TCPFlowCursor,
) (int, error) {
	var total int
	for _, chunk := range chunks {
		n, err := f.write(chunk, cursor)
		total += n
		if err != nil {
			return total, err
		}
		cursor = cursor.Advance(len(chunk))
	}

	return total, nil
}
