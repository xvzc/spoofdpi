package proto

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"fmt"
	"slices"
)

// QUICClientCIDLen is the length of the connection IDs of the client
// Initial of NewQUICClientInitial.
const QUICClientCIDLen = 8

// NewQUICClientInitial returns a client Initial of QUICMinInitialSize
// bytes, with fresh random connection IDs dcid and scid and packet number
// 0, that carries the ClientHello for host in one CRYPTO frame.
func NewQUICClientInitial(host string) (packet, dcid, scid []byte, err error) {
	dcid = make([]byte, QUICClientCIDLen)
	scid = make([]byte, QUICClientCIDLen)
	_, _ = rand.Read(dcid)
	_, _ = rand.Read(scid)

	// The key exchange is pinned to X25519, so that the ClientHello fits
	// one Initial packet.
	hello, err := BuildQUICClientHello(host, scid, []tls.CurveID{tls.X25519})
	if err != nil {
		return nil, nil, nil, err
	}
	keys, err := QUICInitialKeysFor(dcid, false)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("QUIC Initial keys: %w", err)
	}
	packet, err = SealQUICInitial(QUICInitialPacket{
		DCID:    dcid,
		SCID:    scid,
		PNLen:   2,
		Payload: AppendQUICCryptoFrame(nil, 0, hello),
	}, keys, QUICMinInitialSize)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("seal QUIC Initial: %w", err)
	}
	// A ClientHello that does not fit would need a second Initial, which
	// callers do not send.
	if len(packet) > QUICMinInitialSize {
		return nil, nil, nil, fmt.Errorf(
			"QUIC ClientHello of %d bytes does not fit one Initial", len(hello))
	}
	return packet, dcid, scid, nil
}

// QUICAnswer tells whether a datagram answers a QUIC v1 client Initial,
// and how.
type QUICAnswer int

const (
	// QUICAnswerNone: the datagram does not answer the Initial.
	QUICAnswerNone QUICAnswer = iota
	// QUICAnswerVersionNegotiation: a Version Negotiation packet that
	// echoes both connection IDs: the server does not speak QUIC v1.
	QUICAnswerVersionNegotiation
	// QUICAnswerReply: a QUIC v1 Initial, Handshake or Retry packet to
	// the client's source connection ID.
	QUICAnswerReply
)

// ClassifyQUICAnswer returns how the datagram payload answers a client
// Initial with the connection IDs dcid and scid: a QUIC v1 Initial,
// Handshake or Retry packet to scid, or a Version Negotiation packet that
// echoes both IDs. A Version Negotiation packet that lists version 1, the
// version of the Initial, is ignored, as RFC 9000, section 6.2, requires:
// it cannot answer it.
func ClassifyQUICAnswer(payload, dcid, scid []byte) QUICAnswer {
	h, err := ParseQUICLongHeader(payload)
	if err != nil {
		return QUICAnswerNone
	}
	switch {
	case h.Type == QUICVersionNegotiation:
		if bytes.Equal(h.DCID, scid) && bytes.Equal(h.SCID, dcid) &&
			!slices.Contains(h.SupportedVersions, QUICVersion1) {
			return QUICAnswerVersionNegotiation
		}
	case h.Version == QUICVersion1 && bytes.Equal(h.DCID, scid):
		switch h.Type {
		case QUICInitial, QUICHandshake, QUICRetry:
			return QUICAnswerReply
		}
	}
	return QUICAnswerNone
}
