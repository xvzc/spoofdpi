package probe

import (
	"crypto/rand"
	"crypto/tls"
	"fmt"

	"github.com/xvzc/spoofdpi/internal/proto"
)

// quicInitialCIDLen is the length of the connection IDs of the Initial.
const quicInitialCIDLen = 8

// newQUICInitial returns a client Initial of proto.QUICMinInitialSize
// bytes, with fresh random connection IDs dcid and scid and packet number
// 0, that carries the ClientHello for host in one CRYPTO frame.
func newQUICInitial(host string) (pkt, dcid, scid []byte, err error) {
	dcid = make([]byte, quicInitialCIDLen)
	scid = make([]byte, quicInitialCIDLen)
	_, _ = rand.Read(dcid)
	_, _ = rand.Read(scid)

	// The key exchange is pinned to X25519, so that the ClientHello fits
	// one Initial packet.
	hello, err := proto.BuildQUICClientHello(host, scid, []tls.CurveID{tls.X25519})
	if err != nil {
		return nil, nil, nil, err
	}
	keys, err := proto.QUICInitialKeysFor(dcid, false)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("QUIC Initial keys: %w", err)
	}
	pkt, err = proto.SealQUICInitial(proto.QUICInitialPacket{
		DCID:    dcid,
		SCID:    scid,
		PNLen:   2,
		Payload: proto.AppendQUICCryptoFrame(nil, 0, hello),
	}, keys, proto.QUICMinInitialSize)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("seal QUIC Initial: %w", err)
	}
	// A ClientHello that does not fit would need a second Initial, which
	// the QUIC check does not send.
	if len(pkt) > proto.QUICMinInitialSize {
		return nil, nil, nil, fmt.Errorf(
			"QUIC ClientHello of %d bytes does not fit one Initial", len(hello))
	}
	return pkt, dcid, scid, nil
}
