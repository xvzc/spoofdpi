package proto

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"net/netip"
)

// quicTransportParameters returns the transport parameters of the QUIC
// ClientHello, with scid as the initial_source_connection_id that RFC 9000,
// section 7.3, requires. The others are those of a usual client.
func quicTransportParameters(scid []byte) []byte {
	integer := func(b []byte, id, v uint64) []byte {
		return AppendQUICTransportParameter(b, id, AppendQUICVarint(nil, v))
	}
	var b []byte
	b = AppendQUICTransportParameter(b, QUICTPInitialSourceConnectionID, scid)
	b = integer(b, QUICTPMaxIdleTimeout, 30000)
	b = integer(b, QUICTPMaxUDPPayloadSize, 1472)
	b = integer(b, QUICTPInitialMaxData, 1<<20)
	b = integer(b, QUICTPInitialMaxStreamDataBidiLocal, 1<<18)
	b = integer(b, QUICTPInitialMaxStreamDataBidiRemote, 1<<18)
	b = integer(b, QUICTPInitialMaxStreamDataUni, 1<<18)
	b = integer(b, QUICTPInitialMaxStreamsBidi, 100)
	b = integer(b, QUICTPInitialMaxStreamsUni, 100)
	return b
}

// BuildQUICClientHello returns the TLS ClientHello a QUIC client would send
// for host (ALPN h3, QUIC transport parameters with scid as
// initial_source_connection_id), as the CRYPTO data of its first Initial. An
// IP literal host gets no SNI. curves selects the key shares; nil means the
// crypto/tls defaults, including X25519MLKEM768, which makes the ClientHello
// span more than one Initial.
func BuildQUICClientHello(
	host string,
	scid []byte,
	curves []tls.CurveID,
) ([]byte, error) {
	q := tls.QUICClient(&tls.QUICConfig{TLSConfig: &tls.Config{
		ServerName:       host,
		NextProtos:       []string{"h3"},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: curves,
	}})
	defer func() { _ = q.Close() }()
	q.SetTransportParameters(quicTransportParameters(scid))
	if err := q.Start(context.Background()); err != nil {
		return nil, fmt.Errorf("build QUIC ClientHello: %w", err)
	}
	var hello []byte
	for {
		e := q.NextEvent()
		switch e.Kind {
		case tls.QUICNoEvent:
			if len(hello) == 0 {
				return nil, errors.New("build QUIC ClientHello: no ClientHello written")
			}
			return hello, nil
		case tls.QUICWriteData:
			if e.Level == tls.QUICEncryptionLevelInitial {
				// e.Data is reused by the next NextEvent.
				hello = append(hello, e.Data...)
			}
		}
	}
}

// QUICFakeSpec describes a fake client Initial; see NewQUICFakeInitial.
type QUICFakeSpec struct {
	// Version is the QUIC version of the real flow; 0 means QUICVersion1.
	Version uint32
	// SNI is the server name of the fake ClientHello.
	SNI string
	// DCIDLen and SCIDLen are the connection ID lengths, which match those
	// of the real flow. DCIDLen is 8 to 20.
	DCIDLen, SCIDLen int
	// PadTo is the size of the real first Initial. The fake is
	// max(QUICMinInitialSize, PadTo) bytes.
	PadTo int
}

// NewQUICFakeInitial returns a sealed client Initial with random
// connection IDs of the lengths of s, packet number 0 in 2 bytes, and one
// CRYPTO frame with an X25519-only ClientHello for s.SNI, padded to
// max(QUICMinInitialSize, s.PadTo) bytes. It looks like the first Initial
// of a separate connection to a server. It fails for an invalid length, an
// empty or IP-literal SNI (crypto/tls would leave out the server_name
// extension), or a ClientHello that does not fit that size.
func NewQUICFakeInitial(s QUICFakeSpec) ([]byte, error) {
	if s.SNI == "" {
		return nil, errors.New("fake QUIC Initial needs an SNI")
	}
	if _, err := netip.ParseAddr(s.SNI); err == nil {
		return nil, fmt.Errorf("fake QUIC Initial SNI %q is an IP address", s.SNI)
	}
	if s.DCIDLen < quicMinClientDCIDLen || s.DCIDLen > QUICMaxCIDLen {
		return nil, fmt.Errorf("fake QUIC Initial DCID length %d is not %d to %d",
			s.DCIDLen, quicMinClientDCIDLen, QUICMaxCIDLen)
	}
	if s.SCIDLen < 0 || s.SCIDLen > QUICMaxCIDLen {
		return nil, fmt.Errorf("fake QUIC Initial SCID length %d is not 0 to %d",
			s.SCIDLen, QUICMaxCIDLen)
	}
	version := s.Version
	if version == 0 {
		version = QUICVersion1
	}

	dcid := make([]byte, s.DCIDLen)
	scid := make([]byte, s.SCIDLen)
	_, _ = rand.Read(dcid)
	_, _ = rand.Read(scid)

	hello, err := BuildQUICClientHello(s.SNI, scid, []tls.CurveID{tls.X25519})
	if err != nil {
		return nil, err
	}
	keys, err := QUICInitialKeysForVersion(version, dcid, false)
	if err != nil {
		return nil, fmt.Errorf("fake QUIC Initial keys: %w", err)
	}
	size := max(QUICMinInitialSize, s.PadTo)
	pkt, err := SealQUICInitial(QUICInitialPacket{
		Version: version,
		DCID:    dcid,
		SCID:    scid,
		PNLen:   2,
		Payload: AppendQUICCryptoFrame(nil, 0, hello),
	}, keys, size)
	if err != nil {
		return nil, fmt.Errorf("seal fake QUIC Initial: %w", err)
	}
	if len(pkt) > size {
		return nil, fmt.Errorf(
			"QUIC ClientHello of %d bytes does not fit an Initial of %d bytes",
			len(hello), size)
	}
	return pkt, nil
}
