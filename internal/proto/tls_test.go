package proto

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestClientHelloLen(t *testing.T) {
	// The CRYPTO data of RFC 9001 A.2 starts with the CRYPTO frame header
	// (type 06, offset 00, length 40f1), which is not part of the message.
	hello := unhex(t, rfc9001A2Crypto)[4:]

	tcs := []struct {
		name       string
		hs         []byte
		expectedN  int
		expectedOK bool
	}{
		{name: "client hello", hs: hello, expectedN: 241, expectedOK: true},
		{
			name:       "header only",
			hs:         []byte{0x01, 0x00, 0x01, 0x00},
			expectedN:  260,
			expectedOK: true,
		},
		{name: "not a client hello", hs: []byte{0x02, 0x00, 0x00, 0x10}},
		{name: "short", hs: []byte{0x01, 0x00, 0x00}},
		{name: "empty", hs: nil},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			n, ok := ClientHelloLen(tc.hs)
			assert.Equal(t, tc.expectedOK, ok)
			assert.Equal(t, tc.expectedN, n)
		})
	}

	t.Run("length matches the message", func(t *testing.T) {
		n, ok := ClientHelloLen(hello)
		require.True(t, ok)
		assert.Equal(t, len(hello), n)
	})
}

func TestClientHelloSNIOffset(t *testing.T) {
	hello := unhex(t, rfc9001A2Crypto)[4:]

	t.Run("bare client hello", func(t *testing.T) {
		start, end, err := ClientHelloSNIOffset(hello)
		require.NoError(t, err)
		assert.Equal(t, "example.com", string(hello[start:end]))
	})

	t.Run("record header offsets the result by its length", func(t *testing.T) {
		record := append([]byte{0x16, 0x03, 0x01, 0x00, byte(len(hello))}, hello...)

		bareStart, bareEnd, err := ClientHelloSNIOffset(hello)
		require.NoError(t, err)
		start, end, err := sniOffset(record)
		require.NoError(t, err)
		assert.Equal(t, bareStart+TLSHeaderLen, start)
		assert.Equal(t, bareEnd+TLSHeaderLen, end)
		assert.Equal(t, "example.com", string(record[start:end]))
	})

	t.Run("hello without server_name", func(t *testing.T) {
		body := []byte{0x03, 0x03}
		body = append(body, make([]byte, 32)...)    // random
		body = append(body, 0)                      // session ID length
		body = append(body, 0, 2, 0x13, 0x01)       // cipher suites
		body = append(body, 1, 0)                   // compression methods
		body = append(body, 0, 4, 0x00, 0x2b, 0, 0) // extensions: supported_versions
		bare := append([]byte{0x01, 0, 0, byte(len(body))}, body...)
		record := append([]byte{0x16, 0x03, 0x01, 0x00, byte(len(bare))}, bare...)

		_, _, err := ClientHelloSNIOffset(bare)
		assert.ErrorIs(t, err, ErrSNINotFound)
		_, _, err = sniOffset(record)
		assert.ErrorIs(t, err, ErrSNINotFound)
	})

	t.Run("hello without extensions", func(t *testing.T) {
		body := []byte{0x03, 0x03}
		body = append(body, make([]byte, 32)...) // random
		body = append(body, 0)                   // session ID length
		body = append(body, 0, 2, 0x00, 0x2f)    // cipher suites
		body = append(body, 1, 0)                // compression methods
		complete := append([]byte{0x01, 0, 0, byte(len(body))}, body...)
		truncated := append([]byte{0x01, 0, 0, byte(len(body) + 2)}, body...)

		_, _, err := ClientHelloSNIOffset(complete)
		assert.ErrorIs(t, err, ErrSNINotFound)

		_, _, err = ClientHelloSNIOffset(truncated)
		require.Error(t, err)
		assert.NotErrorIs(t, err, ErrSNINotFound)

		_, _, err = ClientHelloSNIOffset(append(complete, 0))
		require.Error(t, err)
		assert.NotErrorIs(t, err, ErrSNINotFound)
	})

	t.Run("errors", func(t *testing.T) {
		_, _, err := ClientHelloSNIOffset(hello[:20])
		assert.Error(t, err)

		notHello := append([]byte{0x02}, hello[1:]...)
		_, _, err = ClientHelloSNIOffset(notHello)
		assert.Error(t, err)

		_, _, err = sniOffset(append([]byte{0x17, 0x03, 0x01, 0x00, 0x00}, hello...))
		assert.Error(t, err)
	})

	t.Run("reassembled from out-of-order CRYPTO frames", func(t *testing.T) {
		crypto := unhex(t, rfc9001A2Crypto)
		// Skip the CRYPTO frame header: 06 00 40f1.
		data := crypto[4:]
		cuts := []int{0, 50, 120, 200, len(data)}

		frames := make([]QUICCryptoFrame, 0, len(cuts)-1)
		for i := 0; i+1 < len(cuts); i++ {
			frames = append(frames, QUICCryptoFrame{
				Offset: uint64(cuts[i]),
				Data:   append([]byte(nil), data[cuts[i]:cuts[i+1]]...),
			})
		}

		s := NewQUICCryptoStream(4096)
		for _, i := range []int{2, 3, 2, 1} {
			require.NoError(t, s.Add(frames[i]))
		}
		_, _, err := ClientHelloSNIOffset(s.Prefix())
		assert.Error(t, err, "prefix is empty before offset 0 arrives")

		require.NoError(t, s.Add(frames[0]))
		prefix := s.Prefix()
		n, ok := ClientHelloLen(prefix)
		require.True(t, ok)
		require.Equal(t, len(prefix), n)

		start, end, err := ClientHelloSNIOffset(prefix)
		require.NoError(t, err)
		assert.Equal(t, "example.com", string(prefix[start:end]))
	})
}

// tlsTestExt is one extension of a ClientHello parsed by parseTLSTestHello.
type tlsTestExt struct {
	typ  uint16
	data []byte
}

// tlsTestHello is the parts of a ClientHello record that the tests of
// NewTLSFakeClientHello check.
type tlsTestHello struct {
	recordLen, handshakeLen, extsLen int
	sessionIDLen                     int
	extsStart                        int
	exts                             []tlsTestExt
}

// parseTLSTestHello parses the ClientHello record rec, failing t if it is
// malformed.
func parseTLSTestHello(t *testing.T, rec []byte) tlsTestHello {
	t.Helper()
	var h tlsTestHello
	require.Greater(t, len(rec), tlsSessionIDOffset)
	h.recordLen = int(binary.BigEndian.Uint16(rec[3:]))
	h.handshakeLen = int(rec[6])<<16 | int(rec[7])<<8 | int(rec[8])
	p := tlsSessionIDOffset
	h.sessionIDLen = int(rec[p])
	p += 1 + h.sessionIDLen
	p += 2 + int(binary.BigEndian.Uint16(rec[p:]))
	p += 1 + int(rec[p])
	h.extsLen = int(binary.BigEndian.Uint16(rec[p:]))
	p += 2
	h.extsStart = p
	for p < len(rec) {
		require.LessOrEqual(t, p+4, len(rec))
		n := int(binary.BigEndian.Uint16(rec[p+2:]))
		require.LessOrEqual(t, p+4+n, len(rec))
		h.exts = append(h.exts, tlsTestExt{
			typ:  binary.BigEndian.Uint16(rec[p:]),
			data: rec[p+4 : p+4+n],
		})
		p += 4 + n
	}
	return h
}

func TestParseTLSClientHello(t *testing.T) {
	// helloBody returns a handshake message of type 0x01 whose body ends with
	// exts, the bytes after the compression methods.
	helloBody := func(exts []byte) []byte {
		body := []byte{0x03, 0x03}
		body = append(body, make([]byte, 32)...) // random
		body = append(body, 0)                   // session ID length
		body = append(body, 0, 2, 0x13, 0x01)    // cipher suites
		body = append(body, 1, 0)                // compression methods
		body = append(body, exts...)
		return append([]byte{0x01, 0, 0, byte(len(body))}, body...)
	}
	record := func(typ byte, payload []byte) []byte {
		return append([]byte{typ, 0x03, 0x01, byte(len(payload) >> 8), byte(len(payload))},
			payload...)
	}

	withSNI, err := BuildTLSClientHello("www.example.com", []tls.CurveID{tls.X25519})
	require.NoError(t, err)
	byIP, err := BuildTLSClientHello("1.1.1.1", []tls.CurveID{tls.X25519})
	require.NoError(t, err)

	tcs := []struct {
		name   string
		raw    []byte
		sni    string
		sniAt  bool // SNIOffset reports an SNI
		hasErr bool
		errIs  error
	}{
		{name: "sni present", raw: withSNI.Raw(), sni: "www.example.com", sniAt: true},
		{
			name: "no sni",
			raw:  byIP.Raw(),
		},
		{
			name: "no extensions",
			raw:  record(0x16, helloBody(nil)),
		},
		{
			name: "empty host name",
			raw: record(0x16, helloBody([]byte{
				0, 9, 0x00, 0x00, 0, 5, 0, 3, 0, 0, 0, // server_name with host_name of 0 bytes
			})),
		},
		{
			name: "malformed sni extension",
			raw: record(0x16, helloBody([]byte{
				0, 6, 0x00, 0x00, 0, 2, 0, 0, // server_name of 2 bytes
			})),
			hasErr: true,
		},
		{
			name:   "client hello split over records",
			raw:    record(0x16, withSNI.Raw()[TLSHeaderLen:][:100]),
			hasErr: true,
		},
		{
			name:   "client hello too short",
			raw:    []byte{0x16, 0x03, 0x01, 0x00, 0x01, 0x01},
			hasErr: true,
		},
		{
			name:   "not a client hello",
			raw:    record(0x16, append([]byte{0x02}, withSNI.Raw()[TLSHeaderLen+1:]...)),
			hasErr: true,
			errIs:  ErrNotClientHello,
		},
		{
			name:   "not a handshake record",
			raw:    record(0x17, withSNI.Raw()[TLSHeaderLen:]),
			hasErr: true,
			errIs:  ErrNotClientHello,
		},
		{
			name:   "empty record",
			raw:    record(0x16, nil),
			hasErr: true,
			errIs:  ErrNotClientHello,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			msg, err := ReadTLSMessage(bytes.NewReader(tc.raw))
			require.NoError(t, err)

			hello, err := ParseTLSClientHello(msg)
			if tc.hasErr {
				require.Error(t, err)
				assert.Nil(t, hello)
				if tc.errIs != nil {
					assert.ErrorIs(t, err, tc.errIs)
				} else {
					assert.NotErrorIs(t, err, ErrNotClientHello)
					assert.NotErrorIs(t, err, ErrSNINotFound)
				}
				return
			}
			require.NoError(t, err)

			assert.Equal(t, tc.sni, hello.SNI())
			assert.Equal(t, len(tc.raw), hello.Len())
			assert.Equal(t, tc.raw, hello.Raw())
			start, end, ok := hello.SNIOffset()
			assert.Equal(t, tc.sniAt, ok)
			if ok {
				assert.Equal(t, tc.sni, string(tc.raw[start:end]))
			}
		})
	}
}

func TestBuildTLSClientHello(t *testing.T) {
	hello, err := BuildTLSClientHello("www.example.com", []tls.CurveID{tls.X25519})
	require.NoError(t, err)

	raw := hello.Raw()
	assert.Equal(t, "www.example.com", hello.SNI())
	assert.True(t, bytes.Contains(raw, []byte("\x02h2\x08http/1.1")), "ALPN is offered")

	again, err := BuildTLSClientHello("www.example.com", []tls.CurveID{tls.X25519})
	require.NoError(t, err)
	assert.NotEqual(t, raw, again.Raw(), "each ClientHello has fresh random values")
}

func TestBuildTLSClientHello_IPLiteralHasNoSNI(t *testing.T) {
	hello, err := BuildTLSClientHello("192.0.2.1", nil)
	require.NoError(t, err)
	assert.Empty(t, hello.SNI())
	assert.False(t, bytes.Contains(hello.Raw(), []byte("192.0.2.1")))
}

func TestBuildTLSClientHello_DefaultCurvesAreLarger(t *testing.T) {
	small, err := BuildTLSClientHello("www.example.com", []tls.CurveID{tls.X25519})
	require.NoError(t, err)
	big, err := BuildTLSClientHello("www.example.com", nil)
	require.NoError(t, err)
	assert.Greater(t, big.Len(), small.Len()+1000, "the ML-KEM key share")
}

func TestNewTLSFakeClientHello(t *testing.T) {
	const sni = "www.example.com"

	unpadded, err := NewTLSFakeClientHello(sni, 0)
	require.NoError(t, err)
	minLen := len(unpadded)
	t.Logf("unpadded fake ClientHello for %q: %d bytes", sni, minLen)
	// The size bound and the padding check below are a canary for the
	// toolchain: they fail when a new crypto/tls changes the ClientHello it
	// builds enough to matter, such as a larger key share or a padding
	// extension of its own.
	assert.GreaterOrEqual(t, minLen, 200)
	assert.LessOrEqual(t, minLen, 512)
	unpaddedHello := parseTLSTestHello(t, unpadded)
	for _, e := range unpaddedHello.exts {
		require.NotEqual(t, tlsExtPadding, e.typ, "crypto/tls added a padding extension")
	}

	maxLen := TLSHeaderLen + int(TLSMaxPayloadLen)
	tcs := []struct {
		name     string
		size     int
		expected int
	}{
		{name: "min+1", size: minLen + 1, expected: minLen + 1},
		{name: "min+2", size: minLen + 2, expected: minLen + 2},
		{name: "min+3", size: minLen + 3, expected: minLen + 3},
		{name: "min+4", size: minLen + 4, expected: minLen + 4},
		{name: "1800", size: 1800, expected: 1800},
		{name: "max", size: maxLen, expected: maxLen},
		{name: "beyond max", size: maxLen + 100, expected: maxLen},
		{name: "min", size: minLen, expected: minLen},
		{name: "below min", size: minLen - 50, expected: minLen},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			rec, err := NewTLSFakeClientHello(sni, tc.size)
			require.NoError(t, err)
			require.Len(t, rec, tc.expected)

			msg, err := ReadTLSMessage(bytes.NewReader(rec))
			require.NoError(t, err)
			hello, err := ParseTLSClientHello(msg)
			require.NoError(t, err)
			require.Equal(t, len(rec), hello.Len())
			assert.Equal(t, sni, hello.SNI())

			h := parseTLSTestHello(t, rec)
			assert.Equal(t, len(rec)-TLSHeaderLen, h.recordLen)
			assert.Equal(t, len(rec)-TLSHeaderLen-4, h.handshakeLen)
			assert.Equal(t, len(rec)-h.extsStart, h.extsLen)

			pad := tc.expected - minLen
			if pad <= 0 {
				assert.Equal(t, unpaddedHello.exts[len(unpaddedHello.exts)-1].typ,
					h.exts[len(h.exts)-1].typ, "no padding added")
				assert.Len(t, h.exts, len(unpaddedHello.exts))
				return
			}
			last := h.exts[len(h.exts)-1]
			assert.Equal(t, tlsExtPadding, last.typ, "padding is the last extension")
			assert.Equal(t, make([]byte, len(last.data)), last.data, "padding is all zeros")
			assert.Len(t, h.exts, len(unpaddedHello.exts)+1)
			if pad < 4 {
				assert.Equal(t, unpaddedHello.sessionIDLen-(4-pad), h.sessionIDLen)
				assert.Empty(t, last.data)
			} else {
				assert.Equal(t, unpaddedHello.sessionIDLen, h.sessionIDLen)
				assert.Len(t, last.data, pad-4)
			}
		})
	}

	t.Run("a TLS server parses it", func(t *testing.T) {
		for _, size := range []int{0, minLen + 1, minLen + 3, minLen + 4, 1800} {
			rec, err := NewTLSFakeClientHello(sni, size)
			require.NoError(t, err)

			client, server := net.Pipe()
			go func() {
				_, _ = client.Write(rec)
				_, _ = io.Copy(io.Discard, client)
			}()
			errStop := errors.New("hello parsed")
			var got *tls.ClientHelloInfo
			srv := tls.Server(server, &tls.Config{
				GetConfigForClient: func(info *tls.ClientHelloInfo) (*tls.Config, error) {
					got = info
					return nil, errStop
				},
			})
			err = srv.Handshake()
			_ = server.Close()
			_ = client.Close()

			require.ErrorIs(t, err, errStop, "size %d", size)
			require.NotNil(t, got)
			assert.Equal(t, sni, got.ServerName)
			assert.Equal(t, []string{"h2", "http/1.1"}, got.SupportedProtos)
		}
	})

	t.Run("errors", func(t *testing.T) {
		for _, bad := range []string{"", "192.0.2.1", "2001:db8::1"} {
			_, err := NewTLSFakeClientHello(bad, 600)
			assert.Error(t, err, "sni %q", bad)
		}
	})
}

func TestPadTLSClientHello(t *testing.T) {
	rec, err := NewTLSFakeClientHello("www.example.com", 0)
	require.NoError(t, err)
	h := parseTLSTestHello(t, rec)

	t.Run("grows an existing padding extension", func(t *testing.T) {
		padded, err := padTLSClientHello(rec, 10)
		require.NoError(t, err)
		grown, err := padTLSClientHello(padded, 2)
		require.NoError(t, err)
		require.Len(t, grown, len(rec)+12)

		g := parseTLSTestHello(t, grown)
		assert.Equal(t, h.sessionIDLen, g.sessionIDLen)
		assert.Len(t, g.exts, len(h.exts)+1)
		last := g.exts[len(g.exts)-1]
		assert.Equal(t, tlsExtPadding, last.typ)
		assert.Len(t, last.data, 8)
	})

	t.Run("refuses pre_shared_key", func(t *testing.T) {
		psk := bytes.Clone(rec)
		lastAt := len(psk) - 4 - len(h.exts[len(h.exts)-1].data)
		binary.BigEndian.PutUint16(psk[lastAt:], tlsExtPreSharedKey)
		for _, pad := range []int{-5, 0, 10} {
			_, err := padTLSClientHello(psk, pad)
			assert.ErrorContains(t, err, "pre_shared_key", "pad %d", pad)
		}
	})

	t.Run("refuses a malformed record", func(t *testing.T) {
		_, err := padTLSClientHello(rec[:len(rec)-1], 10)
		assert.Error(t, err)
		_, err = padTLSClientHello(rec[:tlsSessionIDOffset], 10)
		assert.Error(t, err)
	})
}
