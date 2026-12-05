package proto

import (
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
		start, end, err := SNIOffset(record)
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
		_, _, err = SNIOffset(record)
		assert.ErrorIs(t, err, ErrSNINotFound)
	})

	t.Run("errors", func(t *testing.T) {
		_, _, err := ClientHelloSNIOffset(hello[:20])
		assert.Error(t, err)

		notHello := append([]byte{0x02}, hello[1:]...)
		_, _, err = ClientHelloSNIOffset(notHello)
		assert.Error(t, err)

		_, _, err = SNIOffset(append([]byte{0x17, 0x03, 0x01, 0x00, 0x00}, hello...))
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
