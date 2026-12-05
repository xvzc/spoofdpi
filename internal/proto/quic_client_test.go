package proto

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewQUICClientInitial(t *testing.T) {
	pkt, dcid, scid, err := NewQUICClientInitial("www.example.org")
	require.NoError(t, err)
	assert.Len(t, pkt, QUICMinInitialSize)
	h, err := ParseQUICLongHeader(pkt)
	require.NoError(t, err)
	assert.Equal(t, QUICInitial, h.Type)
	assert.Equal(t, QUICVersion1, h.Version)
	assert.Equal(t, dcid, h.DCID)
	assert.Equal(t, scid, h.SCID)
	assert.Len(t, dcid, QUICClientCIDLen)
	assert.Len(t, scid, QUICClientCIDLen)

	_, dcid2, scid2, err := NewQUICClientInitial("www.example.org")
	require.NoError(t, err)
	assert.False(t, bytes.Equal(dcid, dcid2), "fresh DCIDs")
	assert.False(t, bytes.Equal(scid, scid2), "fresh SCIDs")
}

func TestNewQUICClientInitial_LongName(t *testing.T) {
	// A host name of 253 bytes still fits one Initial.
	label := bytes.Repeat([]byte("a"), 63)
	host := string(bytes.Join([][]byte{label, label, label, label[:61]}, []byte(".")))
	require.Len(t, host, 253)
	pkt, _, _, err := NewQUICClientInitial(host)
	require.NoError(t, err)
	assert.Len(t, pkt, QUICMinInitialSize)
}

// versionNegotiationPacket returns a Version Negotiation packet with the
// destination and source connection IDs dcid and scid, listing versions.
func versionNegotiationPacket(dcid, scid []byte, versions ...uint32) []byte {
	b := []byte{0x80 | 0x40, 0, 0, 0, 0}
	b = append(b, byte(len(dcid)))
	b = append(b, dcid...)
	b = append(b, byte(len(scid)))
	b = append(b, scid...)
	for _, v := range versions {
		b = binary.BigEndian.AppendUint32(b, v)
	}
	return b
}

func TestClassifyQUICAnswer(t *testing.T) {
	dcid, scid := []byte{1, 2, 3, 4}, []byte{5, 6, 7, 8}
	reply := func(typ QUICPacketType, version uint32, to []byte) []byte {
		b := []byte{0xC0 | byte(typ)<<4, 0, 0, 0, 0}
		binary.BigEndian.PutUint32(b[1:5], version)
		b = append(b, byte(len(to)))
		b = append(b, to...)
		return append(b, 0, 0)
	}

	for name, tc := range map[string]struct {
		payload []byte
		want    QUICAnswer
	}{
		"version negotiation": {
			versionNegotiationPacket(scid, dcid, 0x6b3343cf), QUICAnswerVersionNegotiation,
		},
		"version negotiation listing v1": {
			versionNegotiationPacket(scid, dcid, 0x6b3343cf, QUICVersion1), QUICAnswerNone,
		},
		"version negotiation, IDs not echoed": {
			versionNegotiationPacket(dcid, scid, 0x6b3343cf), QUICAnswerNone,
		},
		"initial to scid":   {reply(QUICInitial, QUICVersion1, scid), QUICAnswerReply},
		"handshake to scid": {reply(QUICHandshake, QUICVersion1, scid), QUICAnswerReply},
		"retry to scid":     {reply(QUICRetry, QUICVersion1, scid), QUICAnswerReply},
		"initial to dcid":   {reply(QUICInitial, QUICVersion1, dcid), QUICAnswerNone},
		"other version":     {reply(QUICInitial, 0x6b3343cf, scid), QUICAnswerNone},
		"0-RTT to scid":     {reply(QUIC0RTT, QUICVersion1, scid), QUICAnswerNone},
		"garbage":           {[]byte{1, 2, 3}, QUICAnswerNone},
		"empty":             {nil, QUICAnswerNone},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.want, ClassifyQUICAnswer(tc.payload, dcid, scid))
		})
	}
}
