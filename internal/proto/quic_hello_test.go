package proto

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// helloExtensions returns the extensions of the ClientHello handshake
// message hello, by type.
func helloExtensions(t *testing.T, hello []byte) map[uint16][]byte {
	t.Helper()
	// type 1, length 3, version 2, random 32
	b := hello[4+2+32:]
	skip := func(lenBytes int) {
		n := 0
		for _, c := range b[:lenBytes] {
			n = n<<8 | int(c)
		}
		b = b[lenBytes+n:]
	}
	skip(1) // session ID
	skip(2) // cipher suites
	skip(1) // compression methods
	exts := map[uint16][]byte{}
	b = b[2:]
	for len(b) >= 4 {
		typ := binary.BigEndian.Uint16(b)
		n := int(binary.BigEndian.Uint16(b[2:]))
		exts[typ] = b[4 : 4+n]
		b = b[4+n:]
	}
	require.Empty(t, b, "the extensions fill the ClientHello")
	return exts
}

// transportParameters returns the transport parameters of the
// quic_transport_parameters extension ext, by ID.
func transportParameters(t *testing.T, ext []byte) map[uint64][]byte {
	t.Helper()
	params := map[uint64][]byte{}
	for len(ext) > 0 {
		id, n, err := ReadQUICVarint(ext)
		require.NoError(t, err)
		ext = ext[n:]
		l, n, err := ReadQUICVarint(ext)
		require.NoError(t, err)
		ext = ext[n:]
		params[id] = ext[:l]
		ext = ext[l:]
	}
	return params
}

func TestBuildQUICClientHello(t *testing.T) {
	scid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	hello, err := BuildQUICClientHello("www.example.org", scid, []tls.CurveID{tls.X25519})
	require.NoError(t, err)
	require.Equal(t, byte(0x01), hello[0], "a ClientHello handshake message")
	assert.Equal(t, len(hello)-4, int(hello[1])<<16|int(hello[2])<<8|int(hello[3]),
		"one whole message")

	record := append([]byte{0x16, 0x03, 0x01, byte(len(hello) >> 8), byte(len(hello))},
		hello...)
	start, end, err := sniOffset(record)
	require.NoError(t, err)
	assert.Equal(t, "www.example.org", string(record[start:end]))

	exts := helloExtensions(t, hello)
	assert.Equal(t, []byte{0, 3, 2, 'h', '3'}, exts[0x0010], "ALPN h3 only")
	require.Contains(t, exts, uint16(0x0039), "quic_transport_parameters")
	params := transportParameters(t, exts[0x0039])
	assert.Equal(t, scid, params[QUICTPInitialSourceConnectionID])
	assert.Equal(t, []byte{0x80, 0x10, 0x00, 0x00}, params[QUICTPInitialMaxData])
	// key_share: one X25519 share (group 0x001d, 32 bytes).
	assert.Equal(t, []byte{0x00, 0x1d, 0x00, 0x20}, exts[0x0033][2:6])
	assert.Len(t, exts[0x0033], 2+4+32, "one key share")
}

func TestBuildQUICClientHello_IPLiteral(t *testing.T) {
	hello, err := BuildQUICClientHello("192.0.2.1", []byte{1}, []tls.CurveID{tls.X25519})
	require.NoError(t, err)
	assert.NotContains(t, helloExtensions(t, hello), uint16(0x0000), "no SNI")
}

func TestBuildQUICClientHello_DefaultCurvesAreLarger(t *testing.T) {
	scid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	small, err := BuildQUICClientHello("www.example.org", scid, []tls.CurveID{tls.X25519})
	require.NoError(t, err)
	big, err := BuildQUICClientHello("www.example.org", scid, nil)
	require.NoError(t, err)
	assert.Greater(t, len(big), len(small)+1000, "the ML-KEM key share")
	assert.Greater(t, len(big), QUICMinInitialSize-100, "spans more than one Initial")
}

// fakeInitialSNI opens datagram and returns the SNI of its ClientHello.
func fakeInitialSNI(t *testing.T, datagram []byte) (QUICOpenedInitial, string) {
	t.Helper()
	opened, err := OpenQUICClientInitials(datagram)
	require.NoError(t, err)
	require.Len(t, opened, 1)
	frames, err := QUICInitialCryptoFrames(opened[0].Payload)
	require.NoError(t, err)
	stream := NewQUICCryptoStream(1 << 16)
	for _, f := range frames {
		require.NoError(t, stream.Add(f))
	}
	hello := stream.Prefix()
	n, ok := ClientHelloLen(hello)
	require.True(t, ok)
	require.Len(t, hello, n, "the whole ClientHello in one Initial")
	start, end, err := ClientHelloSNIOffset(hello)
	require.NoError(t, err)
	return opened[0], string(hello[start:end])
}

func TestNewQUICFakeInitial(t *testing.T) {
	tcs := []struct {
		name    string
		spec    QUICFakeSpec
		version uint32
		size    int
	}{
		{
			"v1 default size",
			QUICFakeSpec{SNI: "decoy.example", DCIDLen: 8, SCIDLen: 8},
			QUICVersion1,
			1200,
		},
		{
			"v1 explicit",
			QUICFakeSpec{
				Version: QUICVersion1,
				SNI:     "decoy.example",
				DCIDLen: 16,
				SCIDLen: 0,
				PadTo:   1252,
			},
			QUICVersion1,
			1252,
		},
		{
			"v2",
			QUICFakeSpec{
				Version: QUICVersion2,
				SNI:     "decoy.example",
				DCIDLen: 20,
				SCIDLen: 20,
				PadTo:   1350,
			},
			QUICVersion2,
			1350,
		},
		{
			"small PadTo is raised to 1200",
			QUICFakeSpec{SNI: "decoy.example", DCIDLen: 8, SCIDLen: 4, PadTo: 100},
			QUICVersion1,
			1200,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			pkt, err := NewQUICFakeInitial(tc.spec)
			require.NoError(t, err)
			assert.Len(t, pkt, tc.size)
			h, ok := IsQUICClientInitial(pkt)
			require.True(t, ok)
			assert.Equal(t, tc.version, h.Version)
			assert.Len(t, h.DCID, tc.spec.DCIDLen)
			assert.Len(t, h.SCID, tc.spec.SCIDLen)

			opened, sni := fakeInitialSNI(t, pkt)
			assert.Equal(t, "decoy.example", sni)
			assert.Equal(t, uint64(0), opened.PacketNumber)
		})
	}
}

func TestNewQUICFakeInitial_RandomConnectionIDs(t *testing.T) {
	spec := QUICFakeSpec{SNI: "decoy.example", DCIDLen: 8, SCIDLen: 8}
	a, err := NewQUICFakeInitial(spec)
	require.NoError(t, err)
	b, err := NewQUICFakeInitial(spec)
	require.NoError(t, err)
	ha, _ := IsQUICClientInitial(a)
	hb, _ := IsQUICClientInitial(b)
	assert.False(t, bytes.Equal(ha.DCID, hb.DCID), "fresh DCIDs")
	assert.False(t, bytes.Equal(ha.SCID, hb.SCID), "fresh SCIDs")
}

func TestNewQUICFakeInitial_Invalid(t *testing.T) {
	tcs := []struct {
		name string
		spec QUICFakeSpec
	}{
		{"empty SNI", QUICFakeSpec{DCIDLen: 8, SCIDLen: 8}},
		{"IP-literal SNI", QUICFakeSpec{SNI: "192.0.2.1", DCIDLen: 8, SCIDLen: 8}},
		{"IPv6-literal SNI", QUICFakeSpec{SNI: "2001:db8::1", DCIDLen: 8, SCIDLen: 8}},
		{"short DCID", QUICFakeSpec{SNI: "a.example", DCIDLen: 7, SCIDLen: 8}},
		{"long DCID", QUICFakeSpec{SNI: "a.example", DCIDLen: 21, SCIDLen: 8}},
		{"negative SCID", QUICFakeSpec{SNI: "a.example", DCIDLen: 8, SCIDLen: -1}},
		{"long SCID", QUICFakeSpec{SNI: "a.example", DCIDLen: 8, SCIDLen: 21}},
		{
			"unknown version",
			QUICFakeSpec{Version: 0xff00001d, SNI: "a.example", DCIDLen: 8, SCIDLen: 8},
		},
		{
			"hello does not fit",
			QUICFakeSpec{
				SNI:     string(bytes.Repeat([]byte("a"), 1200)),
				DCIDLen: 8,
				SCIDLen: 8,
			},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewQUICFakeInitial(tc.spec)
			assert.Error(t, err)
		})
	}
}
