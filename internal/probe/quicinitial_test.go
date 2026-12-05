package probe

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/proto"
)

func TestNewQUICInitial(t *testing.T) {
	pkt, dcid, scid, err := newQUICInitial("www.example.org")
	require.NoError(t, err)
	assert.Len(t, pkt, proto.QUICMinInitialSize)
	h, err := proto.ParseQUICLongHeader(pkt)
	require.NoError(t, err)
	assert.Equal(t, proto.QUICInitial, h.Type)
	assert.Equal(t, proto.QUICVersion1, h.Version)
	assert.Equal(t, dcid, h.DCID)
	assert.Equal(t, scid, h.SCID)
	assert.Len(t, dcid, quicInitialCIDLen)
	assert.Len(t, scid, quicInitialCIDLen)

	_, dcid2, scid2, err := newQUICInitial("www.example.org")
	require.NoError(t, err)
	assert.False(t, bytes.Equal(dcid, dcid2), "fresh DCIDs")
	assert.False(t, bytes.Equal(scid, scid2), "fresh SCIDs")
}

func TestNewQUICInitial_LongName(t *testing.T) {
	// A host name of 253 bytes still fits one Initial.
	label := bytes.Repeat([]byte("a"), 63)
	host := string(bytes.Join([][]byte{label, label, label, label[:61]}, []byte(".")))
	require.Len(t, host, 253)
	pkt, _, _, err := newQUICInitial(host)
	require.NoError(t, err)
	assert.Len(t, pkt, proto.QUICMinInitialSize)
}

func TestNewQUICFakeInitial(t *testing.T) {
	real, realDCID, _, err := newQUICInitial("www.example.org")
	require.NoError(t, err)
	pkt, dcid, scid, err := newQUICFakeInitial(len(real))
	require.NoError(t, err)
	assert.Len(t, pkt, len(real))

	h, ok := proto.IsQUICClientInitial(pkt)
	require.True(t, ok, "a client Initial")
	assert.Equal(t, proto.QUICVersion1, h.Version)
	assert.Equal(t, dcid, h.DCID)
	assert.Equal(t, scid, h.SCID)
	assert.Len(t, dcid, quicInitialCIDLen)
	assert.Len(t, scid, quicInitialCIDLen)
	assert.False(t, bytes.Equal(dcid, realDCID), "a connection ID of its own")

	opened, err := proto.OpenQUICClientInitials(pkt)
	require.NoError(t, err)
	require.Len(t, opened, 1)
	assert.True(t, bytes.Contains(opened[0].Payload, []byte(quicFakeSNI)))
}
