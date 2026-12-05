package proto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	QUICVersion1 uint32 = 0x00000001
	// QUICVersion2 is QUIC version 2 (RFC 9369).
	QUICVersion2 uint32 = 0x6b3343cf
	// QUICMinInitialSize is the smallest datagram a client Initial may be
	// sent in (RFC 9000, section 14.1).
	QUICMinInitialSize = 1200
	// QUICMaxCIDLen is the longest connection ID of QUIC v1 and v2 (RFC
	// 9000, section 17.2; RFC 9369 keeps it).
	QUICMaxCIDLen = 20
)

// Transport parameter IDs (RFC 9000, section 18.2).
const (
	QUICTPMaxIdleTimeout                 = 0x01
	QUICTPMaxUDPPayloadSize              = 0x03
	QUICTPInitialMaxData                 = 0x04
	QUICTPInitialMaxStreamDataBidiLocal  = 0x05
	QUICTPInitialMaxStreamDataBidiRemote = 0x06
	QUICTPInitialMaxStreamDataUni        = 0x07
	QUICTPInitialMaxStreamsBidi          = 0x08
	QUICTPInitialMaxStreamsUni           = 0x09
	QUICTPInitialSourceConnectionID      = 0x0f
)

// quicV1InitialSalt is the salt the Initial secrets of QUIC v1 are
// extracted with (RFC 9001, section 5.2).
var quicV1InitialSalt = []byte{
	0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
	0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
}

// quicV2InitialSalt is the salt the Initial secrets of QUIC v2 are
// extracted with (RFC 9369, section 3.3.1).
var quicV2InitialSalt = []byte{
	0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93,
	0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
}

// quicMinClientDCIDLen is the shortest Destination Connection ID a client
// picks for its first Initial (RFC 9000, section 7.2).
const quicMinClientDCIDLen = 8

// QUICPacketType is the type of a QUIC long-header packet.
type QUICPacketType uint8

const (
	// QUICInitial to QUICRetry are the packet types of a long header. The
	// values are the v1 type bits 0b00 to 0b11; v2 uses other bits for
	// the same types (see quicPacketTypeOf).
	QUICInitial QUICPacketType = iota
	QUIC0RTT
	QUICHandshake
	QUICRetry
	// QUICVersionNegotiation is a packet whose version field is 0; it has
	// no type bits.
	QUICVersionNegotiation
)

const (
	quicLongHeaderBit = 0x80
	quicFixedBit      = 0x40
	quicTagLen        = 16
	quicSampleLen     = 16
	// quicLengthLen is the size of the Length field SealQUICInitial
	// writes: always a 2-byte varint.
	quicLengthLen = 2
	quicMaxLength = 1<<14 - 1
)

// QUICInitialKeys are the AES-128-GCM keys of one direction of the
// Initial packet number space.
type QUICInitialKeys struct {
	Key, IV, HP []byte
}

// QUICInitialKeysFor derives the QUIC v1 Initial keys; see
// QUICInitialKeysForVersion.
func QUICInitialKeysFor(dcid []byte, server bool) (QUICInitialKeys, error) {
	return QUICInitialKeysForVersion(QUICVersion1, dcid, server)
}

// QUICInitialKeysForVersion derives the Initial keys of the client, or of
// the server when server is set, from the Destination Connection ID of the
// client's first Initial (RFC 9001, section 5.2). Version 2 changes the
// salt and the "key", "iv" and "hp" labels (RFC 9369, section 3.3); the
// "client in" and "server in" labels are the same. It fails for a version
// other than v1 and v2.
func QUICInitialKeysForVersion(
	version uint32,
	dcid []byte,
	server bool,
) (QUICInitialKeys, error) {
	var salt []byte
	var keyLabel, ivLabel, hpLabel string
	switch version {
	case QUICVersion1:
		salt = quicV1InitialSalt
		keyLabel, ivLabel, hpLabel = "quic key", "quic iv", "quic hp"
	case QUICVersion2:
		salt = quicV2InitialSalt
		keyLabel, ivLabel, hpLabel = "quicv2 key", "quicv2 iv", "quicv2 hp"
	default:
		return QUICInitialKeys{}, fmt.Errorf(
			"no Initial keys for QUIC version %#x",
			version,
		)
	}
	initial, err := hkdf.Extract(sha256.New, dcid, salt)
	if err != nil {
		return QUICInitialKeys{}, err
	}
	label := "client in"
	if server {
		label = "server in"
	}
	secret, err := hkdfExpandLabel(initial, label, sha256.Size)
	if err != nil {
		return QUICInitialKeys{}, err
	}
	var keys QUICInitialKeys
	if keys.Key, err = hkdfExpandLabel(secret, keyLabel, 16); err != nil {
		return QUICInitialKeys{}, err
	}
	if keys.IV, err = hkdfExpandLabel(secret, ivLabel, 12); err != nil {
		return QUICInitialKeys{}, err
	}
	if keys.HP, err = hkdfExpandLabel(secret, hpLabel, 16); err != nil {
		return QUICInitialKeys{}, err
	}
	return keys, nil
}

// hkdfExpandLabel is the HKDF-Expand-Label of TLS 1.3 (RFC 8446, section
// 7.1) with SHA-256 and an empty context.
func hkdfExpandLabel(secret []byte, label string, n int) ([]byte, error) {
	full := "tls13 " + label
	info := make([]byte, 0, 4+len(full))
	info = binary.BigEndian.AppendUint16(info, uint16(n))
	info = append(info, byte(len(full)))
	info = append(info, full...)
	info = append(info, 0)
	return hkdf.Expand(sha256.New, secret, string(info), n)
}

// quicPacketTypeOf maps the type bits of a long header to a packet type.
// QUIC v1 uses the bits as they are (RFC 9000, section 17.2); v2 rotates
// them: Initial is 0b01, 0-RTT 0b10, Handshake 0b11 and Retry 0b00 (RFC
// 9369, section 3.2). version must be v1 or v2.
func quicPacketTypeOf(version uint32, bits byte) QUICPacketType {
	if version == QUICVersion2 {
		return QUICPacketType((bits + 3) % 4)
	}
	return QUICPacketType(bits)
}

// quicTypeBitsOf is the inverse of quicPacketTypeOf.
func quicTypeBitsOf(version uint32, t QUICPacketType) byte {
	if version == QUICVersion2 {
		return (byte(t) + 1) % 4
	}
	return byte(t)
}

// QUICInitialPacket is the content of a QUIC v1 or v2 Initial packet.
type QUICInitialPacket struct {
	// Version is QUICVersion1 or QUICVersion2; 0 means QUICVersion1.
	Version           uint32
	DCID, SCID, Token []byte
	// PacketNumber is the full packet number; it is encoded in its PNLen
	// low bytes.
	PacketNumber uint64
	// PNLen is the length of the encoded packet number, 1 to 4.
	PNLen int
	// Payload is the plaintext frames.
	Payload []byte
}

// SealQUICInitial returns p as a protected QUIC v1 or v2 Initial packet
// (RFC 9001, section 5), sealed with keys, which must be the keys of the
// version of p. Its Length field is always a 2-byte varint. If padTo is
// positive, PADDING frames are added to the payload so that the packet is
// padTo bytes, unless it is already longer. The payload is always padded
// enough for the header protection sample.
func SealQUICInitial(
	p QUICInitialPacket,
	keys QUICInitialKeys,
	padTo int,
) ([]byte, error) {
	version := p.Version
	if version == 0 {
		version = QUICVersion1
	}
	if version != QUICVersion1 && version != QUICVersion2 {
		return nil, fmt.Errorf("cannot seal an Initial of QUIC version %#x", version)
	}
	if p.PNLen < 1 || p.PNLen > 4 {
		return nil, fmt.Errorf("packet number length %d is not 1 to 4", p.PNLen)
	}
	if len(p.DCID) > QUICMaxCIDLen || len(p.SCID) > QUICMaxCIDLen {
		return nil, errors.New("connection ID longer than 20 bytes")
	}

	hdr := []byte{
		quicLongHeaderBit | quicFixedBit |
			quicTypeBitsOf(version, QUICInitial)<<4 | byte(p.PNLen-1),
	}
	hdr = binary.BigEndian.AppendUint32(hdr, version)
	hdr = append(hdr, byte(len(p.DCID)))
	hdr = append(hdr, p.DCID...)
	hdr = append(hdr, byte(len(p.SCID)))
	hdr = append(hdr, p.SCID...)
	hdr = AppendQUICVarint(hdr, uint64(len(p.Token)))
	hdr = append(hdr, p.Token...)
	pnOffset := len(hdr) + quicLengthLen

	payloadLen := len(p.Payload)
	if padTo > 0 {
		payloadLen = max(payloadLen, padTo-pnOffset-p.PNLen-quicTagLen)
	}
	// The sample starts 4 bytes after the packet number begins.
	payloadLen = max(payloadLen, 4+quicSampleLen-p.PNLen-quicTagLen)
	length := p.PNLen + payloadLen + quicTagLen
	if length > quicMaxLength {
		return nil, fmt.Errorf("packet length %d does not fit 2 bytes", length)
	}
	hdr = binary.BigEndian.AppendUint16(hdr, 0x4000|uint16(length))
	for i := p.PNLen - 1; i >= 0; i-- {
		hdr = append(hdr, byte(p.PacketNumber>>(8*i)))
	}

	block, err := aes.NewCipher(keys.Key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(keys.IV) != aead.NonceSize() {
		return nil, fmt.Errorf("IV is %d bytes, not %d", len(keys.IV), aead.NonceSize())
	}
	nonce := make([]byte, len(keys.IV))
	copy(nonce, keys.IV)
	for i := range 8 {
		nonce[len(nonce)-1-i] ^= byte(p.PacketNumber >> (8 * i))
	}
	plain := make([]byte, payloadLen)
	copy(plain, p.Payload)
	pkt := aead.Seal(hdr, nonce, plain, hdr)

	hp, err := aes.NewCipher(keys.HP)
	if err != nil {
		return nil, err
	}
	mask := make([]byte, aes.BlockSize)
	sample := pnOffset + 4
	hp.Encrypt(mask, pkt[sample:sample+quicSampleLen])
	pkt[0] ^= mask[0] & 0x0f
	for i := range p.PNLen {
		pkt[pnOffset+i] ^= mask[1+i]
	}
	return pkt, nil
}

// QUICLongHeader is the version-independent long header (RFC 8999) of the
// first packet in a datagram.
type QUICLongHeader struct {
	// Type is set for QUIC v1 and v2 packets and Version Negotiation. For
	// another version the type bits are unknown and Type is QUICInitial.
	Type       QUICPacketType
	Version    uint32
	DCID, SCID []byte
	// SupportedVersions are the versions of a Version Negotiation packet.
	SupportedVersions []uint32
}

// ParseQUICLongHeader parses the long header at the start of b. It does
// not remove the header protection, nor decrypt. It fails on a short
// header, a truncated packet, and, for v1 and v2, a connection ID longer
// than 20 bytes. The type bits of a version other than v1 and v2 are not
// known, and Type is left QUICInitial.
func ParseQUICLongHeader(b []byte) (QUICLongHeader, error) {
	if len(b) < 7 {
		return QUICLongHeader{}, errors.New("QUIC packet too short")
	}
	if b[0]&quicLongHeaderBit == 0 {
		return QUICLongHeader{}, errors.New("not a QUIC long header")
	}
	h := QUICLongHeader{Version: binary.BigEndian.Uint32(b[1:5])}
	rest := b[5:]
	cid := func() ([]byte, error) {
		if len(rest) < 1 || len(rest) < 1+int(rest[0]) {
			return nil, errors.New("QUIC connection ID truncated")
		}
		id := rest[1 : 1+int(rest[0])]
		rest = rest[1+int(rest[0]):]
		return id, nil
	}
	var err error
	if h.DCID, err = cid(); err != nil {
		return QUICLongHeader{}, err
	}
	if h.SCID, err = cid(); err != nil {
		return QUICLongHeader{}, err
	}

	switch h.Version {
	case 0:
		h.Type = QUICVersionNegotiation
		if len(rest) == 0 || len(rest)%4 != 0 {
			return QUICLongHeader{}, errors.New("QUIC version list malformed")
		}
		for ; len(rest) > 0; rest = rest[4:] {
			h.SupportedVersions = append(
				h.SupportedVersions,
				binary.BigEndian.Uint32(rest),
			)
		}
	case QUICVersion1, QUICVersion2:
		if len(h.DCID) > QUICMaxCIDLen || len(h.SCID) > QUICMaxCIDLen {
			return QUICLongHeader{}, errors.New("QUIC connection ID longer than 20 bytes")
		}
		h.Type = quicPacketTypeOf(h.Version, b[0]>>4&0x03)
		if h.Type != QUICRetry && len(rest) == 0 {
			return QUICLongHeader{}, errors.New("QUIC packet truncated")
		}
	}
	return h, nil
}

// IsQUICClientInitial reports whether b starts with a QUIC v1 or v2
// client Initial, and returns its long header. It reads the header only
// and does not decrypt. A client Initial is in a datagram of at least 1200
// bytes (RFC 9000, section 14.1), has the fixed bit set (RFC 9000, section
// 17.2) and, as the first Initial of a connection, a Destination
// Connection ID of 8 to 20 bytes (RFC 9000, sections 7.2 and 17.2). Other
// versions are not recognised, as their type bits are unknown.
func IsQUICClientInitial(b []byte) (QUICLongHeader, bool) {
	if len(b) < QUICMinInitialSize || b[0]&quicFixedBit == 0 {
		return QUICLongHeader{}, false
	}
	h, err := ParseQUICLongHeader(b)
	if err != nil {
		return QUICLongHeader{}, false
	}
	if h.Version != QUICVersion1 && h.Version != QUICVersion2 {
		return QUICLongHeader{}, false
	}
	if h.Type != QUICInitial ||
		len(h.DCID) < quicMinClientDCIDLen || len(h.DCID) > QUICMaxCIDLen {
		return QUICLongHeader{}, false
	}
	return h, true
}

// AppendQUICVarint appends v as a QUIC variable-length integer (RFC 9000,
// section 16) in its shortest encoding. It panics if v is 2^62 or more.
func AppendQUICVarint(b []byte, v uint64) []byte {
	switch {
	case v < 1<<6:
		return append(b, byte(v))
	case v < 1<<14:
		return binary.BigEndian.AppendUint16(b, 0x4000|uint16(v))
	case v < 1<<30:
		return binary.BigEndian.AppendUint32(b, 0x80000000|uint32(v))
	case v < 1<<62:
		return binary.BigEndian.AppendUint64(b, 0xc000000000000000|v)
	}
	panic(fmt.Sprintf("QUIC varint %d out of range", v))
}

// ReadQUICVarint reads the variable-length integer at the start of b and
// returns it with its length.
func ReadQUICVarint(b []byte) (v uint64, n int, err error) {
	if len(b) == 0 {
		return 0, 0, errors.New("QUIC varint truncated")
	}
	n = 1 << (b[0] >> 6)
	if len(b) < n {
		return 0, 0, errors.New("QUIC varint truncated")
	}
	v = uint64(b[0] & 0x3f)
	for _, c := range b[1:n] {
		v = v<<8 | uint64(c)
	}
	return v, n, nil
}

// AppendQUICCryptoFrame appends a CRYPTO frame carrying data at offset.
func AppendQUICCryptoFrame(b []byte, offset uint64, data []byte) []byte {
	b = append(b, 0x06)
	b = AppendQUICVarint(b, offset)
	b = AppendQUICVarint(b, uint64(len(data)))
	return append(b, data...)
}

// AppendQUICTransportParameter appends the transport parameter id with
// value.
func AppendQUICTransportParameter(b []byte, id uint64, value []byte) []byte {
	b = AppendQUICVarint(b, id)
	b = AppendQUICVarint(b, uint64(len(value)))
	return append(b, value...)
}

// ErrQUICConnectionClose is returned by QUICInitialCryptoFrames when the
// payload carries a CONNECTION_CLOSE frame (RFC 9000, section 19.19).
var ErrQUICConnectionClose = errors.New("QUIC Initial carries CONNECTION_CLOSE")

// QUICOpenedInitial is a client Initial packet whose protection was
// removed.
type QUICOpenedInitial struct {
	Version    uint32
	DCID, SCID []byte
	// PacketNumber is the packet number as encoded on the wire; see
	// OpenQUICClientInitials.
	PacketNumber uint64
	// Payload is the decrypted frames. It does not alias the datagram.
	Payload []byte
}

// OpenQUICClientInitials opens the client Initial packets of a UDP
// datagram. It walks the coalesced long-header packets by their Length
// field (RFC 9000, section 12.2) and skips those that are not a v1 or v2
// Initial. It stops at a short-header packet, at a Retry packet, at a
// packet of another version, and at trailing bytes that are zero padding
// or too short for a long header. The keys of each Initial come from its
// own Destination Connection ID (RFC 9001, section 5.2), which is the
// client's first one only in the first flight: later Initials of a
// connection that went through a Retry or a server response do not open.
//
// The packet number is returned as encoded. A client Initial is the first
// packet of its number space for a server, so the largest acknowledged
// packet number is 0 and the decoding of RFC 9000, appendix A.3 returns
// the truncated value unchanged.
//
// It fails when no Initial opens, wrapping the first error met. It does
// not modify datagram; the returned slices do not alias it.
func OpenQUICClientInitials(datagram []byte) ([]QUICOpenedInitial, error) {
	var opened []QUICOpenedInitial
	var firstErr error
	fail := func(err error) {
		if firstErr == nil {
			firstErr = err
		}
	}

	rest := datagram
	for len(rest) > 0 && rest[0]&quicLongHeaderBit != 0 {
		pkt, size, err := splitQUICLongPacket(rest)
		if err != nil {
			fail(err)
			break
		}
		if pkt.version != QUICVersion1 && pkt.version != QUICVersion2 {
			break
		}
		if pkt.kind == QUICRetry {
			break
		}
		if pkt.kind == QUICInitial {
			initial, err := openQUICClientInitial(rest[:size], pkt)
			if err != nil {
				fail(err)
			} else {
				opened = append(opened, initial)
			}
		}
		rest = rest[size:]
	}

	if len(opened) == 0 {
		if firstErr == nil {
			firstErr = errors.New("no QUIC Initial in datagram")
		}
		return nil, fmt.Errorf("open QUIC client Initial: %w", firstErr)
	}
	return opened, nil
}

// quicLongPacket is the unprotected part of a long header, with the
// position of the protected rest of the packet.
type quicLongPacket struct {
	version    uint32
	kind       QUICPacketType
	dcid, scid []byte
	// pnOffset is the offset of the packet number in the packet.
	pnOffset int
}

// splitQUICLongPacket parses the long header at the start of b up to the
// Length field and returns it with the size of the whole packet (RFC 9000,
// section 17.2). A Retry packet has no Length: its size is all of b.
func splitQUICLongPacket(b []byte) (quicLongPacket, int, error) {
	var p quicLongPacket
	if len(b) < 7 {
		return p, 0, errors.New("QUIC long header truncated")
	}
	p.version = binary.BigEndian.Uint32(b[1:5])
	if p.version != QUICVersion1 && p.version != QUICVersion2 {
		return p, len(b), nil
	}
	p.kind = quicPacketTypeOf(p.version, b[0]>>4&0x03)

	off := 5
	cid := func() ([]byte, error) {
		if off >= len(b) || int(b[off]) > QUICMaxCIDLen ||
			off+1+int(b[off]) > len(b) {
			return nil, errors.New("QUIC connection ID malformed")
		}
		id := b[off+1 : off+1+int(b[off])]
		off += 1 + int(b[off])
		return id, nil
	}
	var err error
	if p.dcid, err = cid(); err != nil {
		return p, 0, err
	}
	if p.scid, err = cid(); err != nil {
		return p, 0, err
	}
	if p.kind == QUICRetry {
		return p, len(b), nil
	}
	if p.kind == QUICInitial {
		tokenLen, n, err := ReadQUICVarint(b[off:])
		if err != nil {
			return p, 0, err
		}
		off += n
		if tokenLen > uint64(len(b)-off) {
			return p, 0, errors.New("QUIC token truncated")
		}
		off += int(tokenLen)
	}
	length, n, err := ReadQUICVarint(b[off:])
	if err != nil {
		return p, 0, err
	}
	off += n
	if length > uint64(len(b)-off) {
		return p, 0, errors.New("QUIC packet shorter than its Length")
	}
	p.pnOffset = off
	return p, off + int(length), nil
}

// openQUICClientInitial removes the header and payload protection of the
// Initial packet pkt, which is exactly one packet (RFC 9001, section 5).
func openQUICClientInitial(
	pkt []byte,
	p quicLongPacket,
) (QUICOpenedInitial, error) {
	sample := p.pnOffset + 4
	if sample+quicSampleLen > len(pkt) {
		return QUICOpenedInitial{}, errors.New("QUIC Initial too short to sample")
	}
	keys, err := QUICInitialKeysForVersion(p.version, p.dcid, false)
	if err != nil {
		return QUICOpenedInitial{}, err
	}
	hp, err := aes.NewCipher(keys.HP)
	if err != nil {
		return QUICOpenedInitial{}, err
	}
	block, err := aes.NewCipher(keys.Key)
	if err != nil {
		return QUICOpenedInitial{}, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return QUICOpenedInitial{}, err
	}

	// Unprotect a copy: the caller's datagram stays as it was.
	buf := append([]byte(nil), pkt...)
	mask := make([]byte, aes.BlockSize)
	hp.Encrypt(mask, buf[sample:sample+quicSampleLen])
	buf[0] ^= mask[0] & 0x0f
	pnLen := int(buf[0]&0x03) + 1
	if p.pnOffset+pnLen+quicTagLen > len(buf) {
		return QUICOpenedInitial{}, errors.New(
			"QUIC Initial shorter than its packet number",
		)
	}
	var pn uint64
	for i := range pnLen {
		buf[p.pnOffset+i] ^= mask[1+i]
		pn = pn<<8 | uint64(buf[p.pnOffset+i])
	}

	nonce := append([]byte(nil), keys.IV...)
	for i := range 8 {
		nonce[len(nonce)-1-i] ^= byte(pn >> (8 * i))
	}
	header := buf[:p.pnOffset+pnLen]
	sealed := buf[len(header):]
	payload, err := aead.Open(sealed[:0], nonce, sealed, header)
	if err != nil {
		return QUICOpenedInitial{}, fmt.Errorf("decrypt QUIC Initial: %w", err)
	}
	return QUICOpenedInitial{
		Version:      p.version,
		DCID:         append([]byte(nil), p.dcid...),
		SCID:         append([]byte(nil), p.scid...),
		PacketNumber: pn,
		Payload:      payload[:len(payload):len(payload)],
	}, nil
}

// QUICCryptoFrame is a CRYPTO frame (RFC 9000, section 19.6).
type QUICCryptoFrame struct {
	Offset uint64
	Data   []byte
}

// QUICInitialCryptoFrames returns the CRYPTO frames of a decrypted
// Initial payload, in order. It accepts the frames an Initial packet may
// carry (RFC 9000, section 12.4, Table 3): PADDING, PING, ACK, CRYPTO and
// CONNECTION_CLOSE. It returns ErrQUICConnectionClose at a CONNECTION_CLOSE
// frame, and an error at any other frame type or at a truncated frame. The
// Data of the frames alias payload.
func QUICInitialCryptoFrames(payload []byte) ([]QUICCryptoFrame, error) {
	var frames []QUICCryptoFrame
	rest := payload
	readVarint := func() (uint64, error) {
		v, size, err := ReadQUICVarint(rest)
		if err == nil {
			rest = rest[size:]
		}
		return v, err
	}
	skipVarints := func(n uint64) error {
		for range n {
			if _, err := readVarint(); err != nil {
				return err
			}
		}
		return nil
	}

	for len(rest) > 0 {
		frameType, size, err := ReadQUICVarint(rest)
		if err != nil {
			return nil, err
		}
		rest = rest[size:]
		switch frameType {
		case 0x00, 0x01: // PADDING, PING (RFC 9000, sections 19.1 and 19.2)
		case 0x02, 0x03: // ACK (RFC 9000, section 19.3)
			// Largest Acknowledged and ACK Delay.
			if err := skipVarints(2); err != nil {
				return nil, fmt.Errorf("QUIC ACK frame: %w", err)
			}
			rangeCount, err := readVarint()
			if err != nil {
				return nil, fmt.Errorf("QUIC ACK frame: %w", err)
			}
			// First ACK Range, then a Gap and an ACK Range Length per
			// further range, then the ECN counts of type 0x03. A huge
			// rangeCount ends at the truncated payload.
			toSkip := 1 + 2*rangeCount
			if frameType == 0x03 {
				toSkip += 3
			}
			if err := skipVarints(toSkip); err != nil {
				return nil, fmt.Errorf("QUIC ACK frame: %w", err)
			}
		case 0x06: // CRYPTO (RFC 9000, section 19.6)
			offset, err := readVarint()
			if err != nil {
				return nil, fmt.Errorf("QUIC CRYPTO frame: %w", err)
			}
			length, err := readVarint()
			if err != nil {
				return nil, fmt.Errorf("QUIC CRYPTO frame: %w", err)
			}
			if length > uint64(len(rest)) {
				return nil, errors.New("QUIC CRYPTO frame data truncated")
			}
			frames = append(frames, QUICCryptoFrame{
				Offset: offset,
				Data:   rest[:length:length],
			})
			rest = rest[length:]
		case 0x1c: // CONNECTION_CLOSE (RFC 9000, section 19.19)
			return frames, ErrQUICConnectionClose
		default:
			return nil, fmt.Errorf("QUIC frame type %#x not allowed in Initial", frameType)
		}
	}
	return frames, nil
}
