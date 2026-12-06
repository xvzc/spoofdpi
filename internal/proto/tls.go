package proto

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"time"
)

// ErrSNINotFound is returned by sniOffset and ClientHelloSNIOffset for a
// well-formed Client Hello without a server_name extension, including one
// without any extensions.
var ErrSNINotFound = errors.New("sni not found")

type TLSMessageType byte

const (
	TLSMaxPayloadLen    uint16         = 16384 // 16 KB
	TLSHeaderLen                       = 5
	TLSInvalid          TLSMessageType = 0x0
	TLSChangeCipherSpec TLSMessageType = 0x14
	TLSAlert            TLSMessageType = 0x15
	TLSHandshake        TLSMessageType = 0x16
	TLSApplicationData  TLSMessageType = 0x17
	TLSHeartbeat        TLSMessageType = 0x18
)

// TLSMessage is a TLS record read by ReadTLSMessage.
type TLSMessage struct {
	header tlsHeader
	raw    []byte // Header + Payload
}

type tlsHeader struct {
	Type         TLSMessageType
	ProtoVersion uint16 // major | minor
	PayloadLen   uint16
}

func (m *TLSMessage) Len() int {
	return len(m.raw)
}

func (m *TLSMessage) Raw() []byte {
	return bytes.Clone(m.raw)
}

// ErrNotClientHello is returned by ParseTLSClientHello for a record
// that does not hold a Client Hello.
var ErrNotClientHello = errors.New("not a client hello")

// ParseTLSClientHello parses the record m as a Client Hello. It fails with
// ErrNotClientHello when m is not one, or with a wrapped parse error when
// it is malformed; hello is nil then. A Client Hello without an SNI is not
// an error: its SNI is empty.
func ParseTLSClientHello(m *TLSMessage) (*TLSClientHello, error) {
	// According to RFC 8446 section 4,
	// the first byte (raw[5]) of a handshake message should be 0x1 for a Client Hello.
	if len(m.raw) <= TLSHeaderLen ||
		m.header.Type != TLSHandshake ||
		m.raw[TLSHeaderLen] != 0x01 {
		return nil, ErrNotClientHello
	}

	start, end, err := sniOffset(m.raw)
	if errors.Is(err, ErrSNINotFound) {
		start, end = 0, 0
	} else if err != nil {
		return nil, fmt.Errorf("parse client hello: %w", err)
	}
	return &TLSClientHello{raw: m.raw, sniStart: start, sniEnd: end}, nil
}

// TLSClientHello is the Client Hello record of a TLSMessage, with the
// location of its SNI.
type TLSClientHello struct {
	raw      []byte // shared with the TLSMessage, not copied
	sniStart int    // sniStart == sniEnd when there is no SNI
	sniEnd   int
}

func (h *TLSClientHello) Len() int {
	return len(h.raw)
}

func (h *TLSClientHello) Raw() []byte {
	return bytes.Clone(h.raw)
}

// SNI returns the server name, or an empty string when there is none.
func (h *TLSClientHello) SNI() string {
	return string(h.raw[h.sniStart:h.sniEnd])
}

// SNIOffset returns the indices of the server name in Raw. ok is false when
// there is none.
func (h *TLSClientHello) SNIOffset() (start, end int, ok bool) {
	return h.sniStart, h.sniEnd, h.sniStart != h.sniEnd
}

// sniOffset parses the Client Hello record raw and returns the indices of the SNI field.
// The returned `start` and `end` values are absolute offsets into raw.
// [start:end] covers only the SNI hostname value (i.e., the actual server name string),
// and does NOT include the SNI extension header, type, or length fields.
// If SNI is not found or the packet is invalid, returns (0, 0, error).
//
// Example:
//
//	  Suppose raw contains the following (hex, simplified):
//		   ... [TLS headers] ... [Extensions] ...
//		   00 00    // SNI extension type (0x00 0x00)
//		   00 0e    // SNI extension length (0x00 0x0e)
//		   00 0c    // SNI list length (0x00 0x0c)
//		   00       // SNI type (0x00)
//		   00 09    // SNI value length (0x00 0x09)
//		   65 78 61 6d 70 6c 65 2e 63 6f 6d // SNI value ("example.com")
//		   ...
//
//		sniOffset will return start=position of '65', end=position after '6d',
//		covering only "example.com".
//
// This allows callers to extract the SNI hostname directly via raw[start:end].
func sniOffset(raw []byte) (start int, end int, err error) {
	// 1. Basic Length Check
	if len(raw) < 43 { // Minimal headers size
		return 0, 0, errors.New("packet too short")
	}

	// 2. Check Content Type (Must be Handshake 0x16) and skip the Record Header
	if raw[0] != 0x16 {
		return 0, 0, errors.New("not a handshake packet")
	}

	start, end, err = ClientHelloSNIOffset(raw[TLSHeaderLen:])
	if err != nil {
		return 0, 0, err
	}
	return start + TLSHeaderLen, end + TLSHeaderLen, nil
}

// ClientHelloLen returns the length of the handshake message hs starts with,
// header included, when it is a Client Hello: 4 + the uint24 length. ok is
// false when hs is not a Client Hello or is shorter than the 4-byte header.
func ClientHelloLen(hs []byte) (n int, ok bool) {
	if len(hs) < 4 || hs[0] != 0x01 {
		return 0, false
	}
	return 4 + (int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])), true
}

// ClientHelloSNIOffset is sniOffset for a handshake message without a TLS
// record header, such as the CRYPTO data of a QUIC Initial.
func ClientHelloSNIOffset(raw []byte) (start int, end int, err error) {
	if len(raw) < 38 { // Minimal size without the record header
		return 0, 0, errors.New("packet too short")
	}

	curr := 0

	// Check Handshake Type (Must be Client Hello 0x01)
	if raw[curr] != 0x01 {
		return 0, 0, errors.New("not a client hello")
	}
	curr += 4 // Skip Handshake Header

	// Skip Protocol Version (2) + Random (32)
	curr += 34
	if curr >= len(raw) {
		return 0, 0, errors.New("packet too short after random")
	}

	// 3. Skip Session ID
	sessionIDLen := int(raw[curr])
	curr += 1 + sessionIDLen
	if curr >= len(raw) {
		return 0, 0, errors.New("packet too short after session id")
	}

	// 4. Skip Cipher Suites
	if curr+2 > len(raw) {
		return 0, 0, errors.New("packet too short for cipher suites len")
	}
	cipherSuitesLen := int(binary.BigEndian.Uint16(raw[curr : curr+2]))
	curr += 2 + cipherSuitesLen
	if curr >= len(raw) {
		return 0, 0, errors.New("packet too short after cipher suites")
	}

	// 5. Skip Compression Methods
	if curr+1 > len(raw) {
		return 0, 0, errors.New("packet too short for compression len")
	}
	compressionMethodsLen := int(raw[curr])
	curr += 1 + compressionMethodsLen
	// TLS 1.0-1.2 allow a Client Hello that ends here, without extensions. Only
	// a complete message is one; otherwise the rest sits in a later record.
	if n, ok := ClientHelloLen(raw); curr == len(raw) && ok && n == len(raw) {
		return 0, 0, ErrSNINotFound
	}
	if curr >= len(raw) {
		return 0, 0, errors.New("packet too short after compression")
	}

	// 6. Parse Extensions
	if curr+2 > len(raw) {
		// No extensions present
		return 0, 0, errors.New("no extensions")
	}
	extensionsLen := int(binary.BigEndian.Uint16(raw[curr : curr+2]))
	curr += 2

	extensionsEnd := curr + extensionsLen
	if extensionsEnd > len(raw) {
		return 0, 0, errors.New("extensions length overflow")
	}

	// Loop through extensions
	for curr < extensionsEnd {
		if curr+4 > extensionsEnd {
			break
		}

		extType := binary.BigEndian.Uint16(raw[curr : curr+2])
		extLen := int(binary.BigEndian.Uint16(raw[curr+2 : curr+4]))
		curr += 4

		if curr+extLen > extensionsEnd {
			break
		}

		// Found SNI Extension (Type 0x0000)
		if extType == 0x0000 {
			// SNI structure: ListLen(2) + Type(1) + NameLen(2) + Hostname(...)
			// What we need is the actual location of the 'Hostname' string.
			// Typically, at curr+3 (after ListLen 2 + Type 1) is NameLen,
			// and from curr+5 the actual domain string begins.

			// To target only the domain string precisely:
			sniDataStart := curr
			if extLen < 5 {
				return 0, 0, errors.New("malformed sni extension")
			}

			// Calculate the actual domain string start position
			// List Length (2 bytes) skip
			// Name Type (1 byte) skip
			// Name Length (2 bytes) read
			nameLen := int(binary.BigEndian.Uint16(raw[sniDataStart+3 : sniDataStart+5]))

			realStart := sniDataStart + 5
			realEnd := realStart + nameLen

			if realEnd > curr+extLen {
				return 0, 0, errors.New("malformed sni length")
			}

			return realStart, realEnd, nil
		}

		curr += extLen
	}

	return 0, 0, ErrSNINotFound
}

func ReadTLSMessage(r io.Reader) (*TLSMessage, error) {
	var rawHeader [TLSHeaderLen]byte
	_, err := io.ReadFull(r, rawHeader[:])
	if err != nil {
		return nil, err
	}

	header := tlsHeader{
		Type:         TLSMessageType(rawHeader[0]),
		ProtoVersion: binary.BigEndian.Uint16(rawHeader[1:3]),
		PayloadLen:   binary.BigEndian.Uint16(rawHeader[3:5]),
	}
	if header.PayloadLen > TLSMaxPayloadLen {
		// Corrupted header? Check for integer overflow.
		return nil, fmt.Errorf(
			"invalid TLS header; Type=%x, ProtoVersion: %x, PayloadLen: %x",
			header.Type,
			header.ProtoVersion,
			header.PayloadLen,
		)
	}
	raw := make([]byte, header.PayloadLen+TLSHeaderLen)
	copy(raw[0:TLSHeaderLen], rawHeader[:])
	_, err = io.ReadFull(r, raw[TLSHeaderLen:])
	if err != nil {
		return nil, err
	}

	return &TLSMessage{header: header, raw: raw}, nil
}

// tlsExtPadding and tlsExtPreSharedKey are the TLS extension types of
// padding (RFC 7685) and pre_shared_key (RFC 8446, section 4.2.11).
const (
	tlsExtPadding      uint16 = 0x0015
	tlsExtPreSharedKey uint16 = 0x0029
)

// tlsSessionIDOffset is the offset of the session ID length in a record
// holding a ClientHello: record header 5, handshake header 4, version 2 and
// random 32.
const tlsSessionIDOffset = TLSHeaderLen + 4 + 2 + 32

// NewTLSFakeClientHello returns one TLS handshake record holding a ClientHello
// for sni that crypto/tls builds with X25519 as its only key share, padded
// with the padding extension (RFC 7685) to size bytes. When size is not more
// than the unpadded record, that record is returned as is. size is capped at
// one record, TLSHeaderLen + TLSMaxPayloadLen bytes. A padding of 1 to 3
// bytes is shorter than an empty padding extension, so the session ID gives
// up the bytes the extension has too many. It fails for an empty or
// IP-literal sni, which crypto/tls would leave out of the ClientHello.
func NewTLSFakeClientHello(sni string, size int) ([]byte, error) {
	if sni == "" {
		return nil, errors.New("fake TLS ClientHello needs an SNI")
	}
	if _, err := netip.ParseAddr(sni); err == nil {
		return nil, fmt.Errorf("fake TLS ClientHello SNI %q is an IP address", sni)
	}

	hello, err := BuildTLSClientHello(sni, []tls.CurveID{tls.X25519})
	if err != nil {
		return nil, err
	}
	rec := hello.Raw()
	return padTLSClientHello(rec, min(size, TLSHeaderLen+int(TLSMaxPayloadLen))-len(rec))
}

// errHelloRecorded stops the TLS handshake once the ClientHello is written.
var errHelloRecorded = errors.New("client hello recorded")

// tlsHelloRecorder is a net.Conn that records what the TLS client writes and
// fails every call, so that the handshake stops after the ClientHello.
type tlsHelloRecorder struct {
	buf bytes.Buffer
}

func (c *tlsHelloRecorder) Write(b []byte) (int, error) {
	c.buf.Write(b)
	return 0, errHelloRecorded
}

func (c *tlsHelloRecorder) Read(
	[]byte,
) (int, error) {
	return 0, errHelloRecorded
}
func (c *tlsHelloRecorder) Close() error                     { return nil }
func (c *tlsHelloRecorder) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *tlsHelloRecorder) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *tlsHelloRecorder) SetDeadline(time.Time) error      { return nil }
func (c *tlsHelloRecorder) SetReadDeadline(time.Time) error  { return nil }
func (c *tlsHelloRecorder) SetWriteDeadline(time.Time) error { return nil }

// BuildTLSClientHello returns the record holding the ClientHello that
// crypto/tls sends to host (ALPN h2 and http/1.1, TLS 1.2 to 1.3), with
// fresh random values and key shares. An IP literal host gets no SNI, as in
// browsers. curves selects the key exchanges; nil means the crypto/tls
// defaults, which change with the Go version.
func BuildTLSClientHello(host string, curves []tls.CurveID) (*TLSClientHello, error) {
	rec := &tlsHelloRecorder{}
	conn := tls.Client(rec, &tls.Config{
		ServerName:       host,
		NextProtos:       []string{"h2", "http/1.1"},
		MinVersion:       tls.VersionTLS12,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: curves,
	})
	if err := conn.HandshakeContext(
		context.Background(),
	); !errors.Is(
		err,
		errHelloRecorded,
	) {
		return nil, fmt.Errorf("build TLS ClientHello: %w", err)
	}
	msg, err := ReadTLSMessage(bytes.NewReader(rec.buf.Bytes()))
	if err != nil {
		return nil, fmt.Errorf("build TLS ClientHello: %w", err)
	}
	hello, err := ParseTLSClientHello(msg)
	if err != nil {
		return nil, fmt.Errorf("build TLS ClientHello: %w", err)
	}
	return hello, nil
}

// padTLSClientHello returns the ClientHello record rec made pad bytes longer
// with the padding extension, as NewTLSFakeClientHello describes, or rec as
// is when pad is not positive. An existing padding extension grows;
// otherwise one is appended last. Since pre_shared_key must be the last
// extension (RFC 8446, section 4.2.11), rec must not have one, whatever pad
// is.
func padTLSClientHello(rec []byte, pad int) ([]byte, error) {
	errMalformed := errors.New("pad TLS ClientHello: malformed ClientHello")
	if len(rec) <= tlsSessionIDOffset {
		return nil, errMalformed
	}
	p := tlsSessionIDOffset
	if p+1+int(rec[p]) > len(rec) {
		return nil, errMalformed
	}
	sessionID := rec[p+1 : p+1+int(rec[p])]
	p += 1 + len(sessionID)

	// The cipher suites and the compression methods are copied as is.
	middleStart := p
	if p+2 > len(rec) {
		return nil, errMalformed
	}
	p += 2 + int(binary.BigEndian.Uint16(rec[p:]))
	if p+1 > len(rec) {
		return nil, errMalformed
	}
	p += 1 + int(rec[p])
	if p+2 > len(rec) {
		return nil, errMalformed
	}
	middle := rec[middleStart:p]
	extsLen := int(binary.BigEndian.Uint16(rec[p:]))
	p += 2
	if p+extsLen != len(rec) {
		return nil, errMalformed
	}
	exts := rec[p:]

	paddingAt := -1
	for q := 0; q < len(exts); {
		if q+4 > len(exts) {
			return nil, errMalformed
		}
		typ := binary.BigEndian.Uint16(exts[q:])
		n := int(binary.BigEndian.Uint16(exts[q+2:]))
		if q+4+n > len(exts) {
			return nil, errMalformed
		}
		switch typ {
		case tlsExtPreSharedKey:
			return nil, errors.New("pad TLS ClientHello: has a pre_shared_key extension")
		case tlsExtPadding:
			paddingAt = q
		}
		q += 4 + n
	}
	if pad <= 0 {
		return rec, nil
	}

	var newExts []byte
	switch {
	case paddingAt >= 0:
		n := int(binary.BigEndian.Uint16(exts[paddingAt+2:]))
		end := paddingAt + 4 + n
		newExts = append(newExts, exts[:end]...)
		newExts = append(newExts, make([]byte, pad)...)
		newExts = append(newExts, exts[end:]...)
		binary.BigEndian.PutUint16(newExts[paddingAt+2:], uint16(n+pad))
	case pad >= 4:
		newExts = append(newExts, exts...)
		newExts = binary.BigEndian.AppendUint16(newExts, tlsExtPadding)
		newExts = binary.BigEndian.AppendUint16(newExts, uint16(pad-4))
		newExts = append(newExts, make([]byte, pad-4)...)
	default:
		shrink := 4 - pad
		if len(sessionID) < shrink {
			return nil, fmt.Errorf(
				"pad TLS ClientHello: session ID of %d bytes cannot give up %d",
				len(sessionID), shrink)
		}
		sessionID = sessionID[shrink:]
		newExts = append(newExts, exts...)
		newExts = append(newExts, 0x00, byte(tlsExtPadding), 0x00, 0x00)
	}

	out := make([]byte, 0, len(rec)+pad)
	out = append(out, rec[:tlsSessionIDOffset]...)
	out = append(out, byte(len(sessionID)))
	out = append(out, sessionID...)
	out = append(out, middle...)
	out = binary.BigEndian.AppendUint16(out, uint16(len(newExts)))
	out = append(out, newExts...)

	binary.BigEndian.PutUint16(out[3:], uint16(len(out)-TLSHeaderLen))
	hsLen := len(out) - TLSHeaderLen - 4
	out[TLSHeaderLen+1] = byte(hsLen >> 16)
	out[TLSHeaderLen+2] = byte(hsLen >> 8)
	out[TLSHeaderLen+3] = byte(hsLen)
	return out, nil
}
