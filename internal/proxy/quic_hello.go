package proxy

import (
	"bytes"
	"errors"
	"fmt"
	"time"

	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/proto"
)

// QUICHelloState is where a QUICHelloAssembler stands.
type QUICHelloState int

const (
	// QUICHelloMore means the ClientHello needs more datagrams.
	QUICHelloMore QUICHelloState = iota
	// QUICHelloDone means the ClientHello is complete. Its SNI may be empty.
	QUICHelloDone
	// QUICHelloFailed means the hello was given up: the handler forwards
	// what is held and uses the address rule.
	QUICHelloFailed
)

const (
	// quicHelloMaxDatagrams is how many datagrams a hello holds. Chrome
	// sends 2 to 3; the rest is room for retransmissions.
	quicHelloMaxDatagrams = 8
	// quicHelloMaxCrypto is the limit of the CRYPTO stream.
	quicHelloMaxCrypto = 16 << 10
	// quicHelloMaxHeld is how many bytes a hello holds in all, so that a
	// flow of large datagrams does not hold up to quicHelloMaxDatagrams of
	// 64 KiB each. A first flight is a few datagrams of about 1200 bytes.
	quicHelloMaxHeld = 32 << 10
	// QUICHelloWait is the longest a handler holds a flow for its hello.
	QUICHelloWait = time.Second
)

// ErrQUICHelloTimeout is the Err of a QUICHelloAssembler that expired
// before its ClientHello was complete.
var ErrQUICHelloTimeout = errors.New("QUIC ClientHello incomplete after the wait")

// QUICHelloAssembler gathers the ClientHello of one QUIC flow from the
// datagrams that carry it, and holds those datagrams so the handler can
// forward them in arrival order. It does no I/O, has no timers and makes no
// rule decisions: the handler reads the datagrams, calls Expire when its
// wait ends, selects a rule from the SNI and forwards Held.
//
// Once the state is Done or Failed it holds no more datagrams: the handler
// forwards later datagrams of the flow directly.
//
// A QUICHelloAssembler is not safe for concurrent use.
type QUICHelloAssembler struct {
	version          uint32
	dcid             []byte
	dcidLen, scidLen int
	padTo            int

	crypto *proto.QUICCryptoStream
	held   [][]byte
	// heldBytes is the size of held in all.
	heldBytes int
	state     QUICHelloState
	sni       string
	err       error
}

// NewQUICHelloAssembler starts the hello of a flow with its first datagram,
// a client Initial with the long header hdr (see proto.IsQUICClientInitial),
// and returns the state after it. It fails at once when the datagram has no
// Initial that opens, or is larger than quicHelloMaxHeld bytes.
func NewQUICHelloAssembler(
	first []byte,
	hdr proto.QUICLongHeader,
) (*QUICHelloAssembler, QUICHelloState) {
	h := &QUICHelloAssembler{
		version: hdr.Version,
		dcid:    bytes.Clone(hdr.DCID),
		dcidLen: len(hdr.DCID),
		scidLen: len(hdr.SCID),
		padTo:   len(first),
		crypto:  proto.NewQUICCryptoStream(quicHelloMaxCrypto),
	}
	if h.hold(first) {
		return h, h.state
	}
	if !h.gather(first) {
		h.fail(errors.New("first QUIC datagram has no Initial that opens"))
		return h, h.state
	}
	h.check()
	return h, h.state
}

// Add holds datagram and returns the state after it. It fails once the hello
// holds more than quicHelloMaxDatagrams datagrams or quicHelloMaxHeld bytes.
// It returns the final state, and holds nothing, once the state is Done or
// Failed.
func (h *QUICHelloAssembler) Add(datagram []byte) QUICHelloState {
	if h.state != QUICHelloMore {
		return h.state
	}
	if h.hold(datagram) {
		return h.state
	}
	// A datagram that does not open may be a 0-RTT packet or one of another
	// connection; it is held but does not fail the hello.
	h.gather(datagram)
	if h.state == QUICHelloMore {
		h.check()
	}
	return h.state
}

// SNI returns the server name of the ClientHello: empty until the state is
// Done, and when the hello has none.
func (h *QUICHelloAssembler) SNI() string { return h.sni }

// Err returns why the state is Failed, nil otherwise.
func (h *QUICHelloAssembler) Err() error { return h.err }

// Expire ends the wait of the handler: a hello that is not complete fails
// with ErrQUICHelloTimeout. It does nothing once the state is Done or Failed.
func (h *QUICHelloAssembler) Expire() {
	if h.state == QUICHelloMore {
		h.fail(ErrQUICHelloTimeout)
	}
}

// Held returns copies of every datagram given, in arrival order, up to the
// one that made the state final.
func (h *QUICHelloAssembler) Held() [][]byte {
	held := make([][]byte, len(h.held))
	for i, d := range h.held {
		held[i] = bytes.Clone(d)
	}
	return held
}

// FakeSpec returns the spec of a fake Initial for sni that looks like the
// first Initial of the flow: its version and connection ID lengths, and its
// datagram size.
func (h *QUICHelloAssembler) FakeSpec(sni string) proto.QUICFakeSpec {
	return proto.QUICFakeSpec{
		Version: h.version,
		SNI:     sni,
		DCIDLen: h.dcidLen,
		SCIDLen: h.scidLen,
		PadTo:   h.padTo,
	}
}

// hold holds a copy of datagram, and fails the hello, reporting true, when
// the hello then holds more datagrams or bytes than its limits.
func (h *QUICHelloAssembler) hold(datagram []byte) bool {
	h.held = append(h.held, bytes.Clone(datagram))
	h.heldBytes += len(datagram)
	switch {
	case len(h.held) > quicHelloMaxDatagrams:
		h.fail(fmt.Errorf("QUIC ClientHello spans more than %d datagrams",
			quicHelloMaxDatagrams))
	case h.heldBytes > quicHelloMaxHeld:
		h.fail(fmt.Errorf("QUIC ClientHello datagrams exceed %d bytes",
			quicHelloMaxHeld))
	default:
		return false
	}
	return true
}

func (h *QUICHelloAssembler) fail(err error) {
	h.state = QUICHelloFailed
	h.err = err
}

// gather adds the CRYPTO frames of the Initials of datagram to the stream,
// and reports whether the datagram has an Initial that opens. It fails the
// hello on a CONNECTION_CLOSE or when the stream exceeds its limit.
//
// Only Initials with the DCID of the first datagram count. An Initial of
// another DCID is not part of this connection's first flight (a stray or
// spoofed packet), and its CRYPTO offsets would corrupt the stream.
func (h *QUICHelloAssembler) gather(datagram []byte) bool {
	opened, err := proto.OpenQUICClientInitials(datagram)
	if err != nil {
		return false
	}
	for _, initial := range opened {
		if !bytes.Equal(initial.DCID, h.dcid) {
			continue
		}
		frames, err := proto.QUICInitialCryptoFrames(initial.Payload)
		if errors.Is(err, proto.ErrQUICConnectionClose) {
			h.fail(err)
			return true
		}
		if err != nil {
			continue
		}
		for _, frame := range frames {
			if err := h.crypto.Add(frame); err != nil {
				h.fail(err)
				return true
			}
		}
	}
	return true
}

// check moves the state to Done or Failed when the CRYPTO prefix holds a
// whole ClientHello, or to Failed when it cannot be one.
func (h *QUICHelloAssembler) check() {
	if h.state != QUICHelloMore {
		return
	}
	prefix := h.crypto.Prefix()
	if len(prefix) == 0 {
		return
	}
	if prefix[0] != 0x01 {
		h.fail(fmt.Errorf("QUIC handshake type %#x is not a ClientHello", prefix[0]))
		return
	}
	n, ok := proto.ClientHelloLen(prefix)
	if !ok {
		return
	}
	if n > quicHelloMaxCrypto {
		h.fail(fmt.Errorf("QUIC ClientHello of %d bytes: %w", n, proto.ErrQUICCryptoLimit))
		return
	}
	if len(prefix) < n {
		return
	}

	start, end, err := proto.ClientHelloSNIOffset(prefix[:n])
	switch {
	case err == nil:
		h.sni = string(prefix[start:end])
	case !errors.Is(err, proto.ErrSNINotFound):
		h.fail(fmt.Errorf("parse QUIC ClientHello: %w", err))
		return
	}
	h.state = QUICHelloDone
}

// QUICDropped reports whether cfg drops QUIC flows. Skip wins over the
// mode: a skipped QUIC flow is relayed as it is.
func QUICDropped(cfg *config.RuntimeConfig) bool {
	return !cfg.Desync.QUIC.Skip && cfg.Desync.QUIC.Mode == config.QUICModeDrop
}
