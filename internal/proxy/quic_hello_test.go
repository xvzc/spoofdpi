package proxy

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/proto"
	"github.com/xvzc/spoofdpi/internal/proto/quictest"
)

// startQUICHello starts a hello with the first datagram of datagrams and adds
// the others, returning the hello and the state after each datagram.
func startQUICHello(
	t *testing.T,
	datagrams [][]byte,
) (*QUICHelloAssembler, []QUICHelloState) {
	t.Helper()
	hdr, ok := proto.IsQUICClientInitial(datagrams[0])
	require.True(t, ok)
	h, state := NewQUICHelloAssembler(datagrams[0], hdr)
	states := []QUICHelloState{state}
	for _, d := range datagrams[1:] {
		states = append(states, h.Add(d))
	}
	return h, states
}

// sealQUICDatagram seals one Initial with payload to dcid, 1200 bytes long.
func sealQUICDatagram(t *testing.T, dcid, payload []byte) []byte {
	t.Helper()
	keys, err := proto.QUICInitialKeysForVersion(proto.QUICVersion1, dcid, false)
	require.NoError(t, err)
	pkt, err := proto.SealQUICInitial(proto.QUICInitialPacket{
		Version: proto.QUICVersion1,
		DCID:    dcid,
		SCID:    []byte{1, 2, 3, 4},
		PNLen:   2,
		Payload: payload,
	}, keys, proto.QUICMinInitialSize)
	require.NoError(t, err)
	return pkt
}

// helloWithoutSNI is a well-formed ClientHello with one extension, which is
// not server_name.
func helloWithoutSNI() []byte {
	body := []byte{0x03, 0x03}
	body = append(body, make([]byte, 32)...)    // random
	body = append(body, 0)                      // session ID length
	body = append(body, 0, 2, 0x13, 0x01)       // cipher suites
	body = append(body, 1, 0)                   // compression methods
	body = append(body, 0, 4, 0x00, 0x2b, 0, 0) // extensions: supported_versions
	return append([]byte{0x01, 0, 0, byte(len(body))}, body...)
}

func TestQUICHello_Flights(t *testing.T) {
	tcs := []struct {
		name string
		opts quictest.FlightOptions
	}{
		{"single datagram", quictest.FlightOptions{Datagrams: 1, SNI: "example.com"}},
		{"two datagrams", quictest.FlightOptions{Datagrams: 2, SNI: "example.com"}},
		{"three datagrams", quictest.FlightOptions{Datagrams: 3, SNI: "example.com"}},
		{"two datagrams shuffled", quictest.FlightOptions{
			Datagrams: 2, SNI: "example.com", Shuffle: true, Seed: 7,
		}},
		{"three datagrams shuffled", quictest.FlightOptions{
			Datagrams: 3, SNI: "example.com", Shuffle: true, Seed: 9,
		}},
		{"ping and padding", quictest.FlightOptions{
			Datagrams: 2, SNI: "example.com", PingPadding: true,
		}},
		{"version 2", quictest.FlightOptions{
			Datagrams: 2, SNI: "example.com", Version: proto.QUICVersion2,
		}},
		{"retransmit", quictest.FlightOptions{
			Datagrams: 2, SNI: "example.com", Retransmit: true,
		}},
		{"0-RTT tail", quictest.FlightOptions{
			Datagrams: 2, SNI: "example.com", ZeroRTTTail: true,
		}},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			flight := quictest.NewFlight(t, tc.opts)
			h, states := startQUICHello(t, flight.Datagrams)

			// Done is reached with the datagram that completes the hello;
			// later ones (a retransmission) change nothing.
			assert.Equal(t, QUICHelloDone, states[len(states)-1])
			assert.Equal(t, tc.opts.SNI, h.SNI())
			assert.NoError(t, h.Err())
		})
	}
}

func TestQUICHello_SNIOnlyInLastDatagram(t *testing.T) {
	flight := quictest.NewFlight(t, quictest.FlightOptions{
		Datagrams: 3, SNI: "example.com",
	})
	h, states := startQUICHello(t, flight.Datagrams)

	// The first datagram ends in the middle of the SNI.
	assert.Equal(t, []QUICHelloState{
		QUICHelloMore, QUICHelloMore, QUICHelloDone,
	}, states)
	assert.Equal(t, "example.com", h.SNI())
}

func TestQUICHello_ZeroRTTTailIsHeldAndIgnored(t *testing.T) {
	flight := quictest.NewFlight(t, quictest.FlightOptions{
		Datagrams: 1, SNI: "example.com", ZeroRTTTail: true,
	})
	h, states := startQUICHello(t, flight.Datagrams)

	assert.Equal(t, []QUICHelloState{QUICHelloDone}, states)
	assert.Equal(t, flight.Datagrams, h.Held())
}

func TestQUICHello_NoSNI(t *testing.T) {
	dcid := bytes.Repeat([]byte{9}, 8)
	payload := proto.AppendQUICCryptoFrame(nil, 0, helloWithoutSNI())
	h, states := startQUICHello(t, [][]byte{sealQUICDatagram(t, dcid, payload)})

	assert.Equal(t, []QUICHelloState{QUICHelloDone}, states)
	assert.Empty(t, h.SNI())
	assert.NoError(t, h.Err())
}

func TestQUICHello_FailedHello(t *testing.T) {
	dcid := bytes.Repeat([]byte{9}, 8)
	tcs := []struct {
		name string
		// payload is the CRYPTO payload of the first datagram.
		payload []byte
	}{
		{
			name:    "handshake type is not ClientHello",
			payload: proto.AppendQUICCryptoFrame(nil, 0, []byte{0x02, 0, 0, 4, 1, 2, 3, 4}),
		},
		{
			name: "malformed ClientHello",
			payload: proto.AppendQUICCryptoFrame(nil, 0,
				append([]byte{0x01, 0, 0, 20}, make([]byte, 20)...)),
		},
		{
			name:    "CRYPTO beyond the limit",
			payload: proto.AppendQUICCryptoFrame(nil, quicHelloMaxCrypto, []byte{1}),
		},
		{
			name:    "CONNECTION_CLOSE",
			payload: []byte{0x1c, 0, 0, 0}, // type, error code, frame type, reason length
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			h, states := startQUICHello(t, [][]byte{sealQUICDatagram(t, dcid, tc.payload)})

			assert.Equal(t, []QUICHelloState{QUICHelloFailed}, states)
			assert.Error(t, h.Err())
			assert.Empty(t, h.SNI())
			assert.Len(t, h.Held(), 1)
		})
	}
}

func TestQUICHello_CryptoLimitErrors(t *testing.T) {
	dcid := bytes.Repeat([]byte{9}, 8)
	hdr, ok := proto.IsQUICClientInitial(sealQUICDatagram(t, dcid, []byte{0}))
	require.True(t, ok)
	first := sealQUICDatagram(t, dcid, proto.AppendQUICCryptoFrame(nil, 5, []byte{1}))
	h, state := NewQUICHelloAssembler(first, hdr)
	require.Equal(t, QUICHelloMore, state)

	far := sealQUICDatagram(
		t,
		dcid,
		proto.AppendQUICCryptoFrame(nil, quicHelloMaxCrypto, []byte{1}),
	)
	assert.Equal(t, QUICHelloFailed, h.Add(far))
	assert.ErrorIs(t, h.Err(), proto.ErrQUICCryptoLimit)
}

func TestQUICHello_ConnectionCloseErrors(t *testing.T) {
	dcid := bytes.Repeat([]byte{9}, 8)
	first := sealQUICDatagram(t, dcid, proto.AppendQUICCryptoFrame(nil, 5, []byte{1}))
	hdr, ok := proto.IsQUICClientInitial(first)
	require.True(t, ok)
	h, _ := NewQUICHelloAssembler(first, hdr)

	assert.Equal(
		t,
		QUICHelloFailed,
		h.Add(sealQUICDatagram(t, dcid, []byte{0x1c, 0, 0, 0})),
	)
	assert.ErrorIs(t, h.Err(), proto.ErrQUICConnectionClose)
}

func TestQUICHello_TooManyDatagrams(t *testing.T) {
	dcid := bytes.Repeat([]byte{9}, 8)
	// Frames at offset 5 never complete the hello, as offset 0 is missing.
	first := sealQUICDatagram(t, dcid, proto.AppendQUICCryptoFrame(nil, 5, []byte{1}))
	hdr, ok := proto.IsQUICClientInitial(first)
	require.True(t, ok)
	h, state := NewQUICHelloAssembler(first, hdr)
	require.Equal(t, QUICHelloMore, state)

	for range quicHelloMaxDatagrams - 1 {
		require.Equal(t, QUICHelloMore, h.Add(first))
	}
	assert.Equal(t, QUICHelloFailed, h.Add(first))
	assert.Error(t, h.Err())
	assert.Len(t, h.Held(), quicHelloMaxDatagrams+1)

	assert.Equal(t, QUICHelloFailed, h.Add(first), "final state is kept")
	assert.Len(t, h.Held(), quicHelloMaxDatagrams+1, "nothing is held after Failed")
}

func TestQUICHello_OtherDCIDIgnored(t *testing.T) {
	flight := quictest.NewFlight(t, quictest.FlightOptions{
		Datagrams: 2, SNI: "example.com",
	})
	// A stray Initial of another DCID whose CRYPTO data would break the
	// stream if it counted.
	stray := sealQUICDatagram(t, bytes.Repeat([]byte{7}, 8),
		proto.AppendQUICCryptoFrame(nil, 0, []byte{0x02, 0, 0, 0}))
	datagrams := [][]byte{flight.Datagrams[0], stray, flight.Datagrams[1]}
	h, states := startQUICHello(t, datagrams)

	assert.Equal(t, []QUICHelloState{QUICHelloMore, QUICHelloMore, QUICHelloDone}, states)
	assert.Equal(t, "example.com", h.SNI())
	assert.Equal(t, datagrams, h.Held())
}

func TestQUICHello_GarbageDatagramIsHeld(t *testing.T) {
	flight := quictest.NewFlight(t, quictest.FlightOptions{
		Datagrams: 2, SNI: "example.com",
	})
	garbage := []byte("not a quic packet")
	datagrams := [][]byte{flight.Datagrams[0], garbage, flight.Datagrams[1]}
	h, states := startQUICHello(t, datagrams)

	assert.Equal(t, QUICHelloDone, states[2])
	assert.Equal(t, datagrams, h.Held())
}

func TestQUICHello_FirstDatagramDoesNotOpen(t *testing.T) {
	flight := quictest.NewFlight(t, quictest.FlightOptions{
		Datagrams: 1, SNI: "example.com",
	})
	broken := bytes.Clone(flight.Datagrams[0])
	broken[len(broken)-1] ^= 0xff // AEAD tag
	broken[len(broken)-2] ^= 0xff
	h, states := startQUICHello(t, [][]byte{broken})

	assert.Equal(t, []QUICHelloState{QUICHelloFailed}, states)
	assert.Error(t, h.Err())
	assert.Equal(t, [][]byte{broken}, h.Held())
}

func TestQUICHello_Expire(t *testing.T) {
	t.Run("before Done", func(t *testing.T) {
		flight := quictest.NewFlight(t, quictest.FlightOptions{
			Datagrams: 2, SNI: "example.com",
		})
		h, states := startQUICHello(t, flight.Datagrams[:1])
		require.Equal(t, []QUICHelloState{QUICHelloMore}, states)

		h.Expire()

		assert.ErrorIs(t, h.Err(), ErrQUICHelloTimeout)
		assert.Equal(t, QUICHelloFailed, h.Add(flight.Datagrams[1]))
		assert.Len(t, h.Held(), 1)
	})

	t.Run("after Done", func(t *testing.T) {
		flight := quictest.NewFlight(t, quictest.FlightOptions{
			Datagrams: 1, SNI: "example.com",
		})
		h, _ := startQUICHello(t, flight.Datagrams)

		h.Expire()

		assert.NoError(t, h.Err())
		assert.Equal(t, QUICHelloDone, h.Add(flight.Datagrams[0]))
		assert.Equal(t, "example.com", h.SNI())
	})
}

func TestQUICHello_Held(t *testing.T) {
	flight := quictest.NewFlight(t, quictest.FlightOptions{
		Datagrams: 3, SNI: "example.com", Shuffle: true, Seed: 3,
	})
	given := make([][]byte, len(flight.Datagrams))
	for i, d := range flight.Datagrams {
		given[i] = bytes.Clone(d)
	}
	h, _ := startQUICHello(t, given)

	// Mutating what the caller gave must not change what is held.
	for _, d := range given {
		clear(d)
	}
	held := h.Held()
	assert.Equal(t, flight.Datagrams, held, "arrival order")

	// Nor must mutating what Held returned.
	clear(held[0])
	assert.Equal(t, flight.Datagrams, h.Held())
}

func TestQUICHello_FakeSpec(t *testing.T) {
	tcs := []struct {
		name    string
		version uint32
		padTo   int
	}{
		{"version 1", proto.QUICVersion1, 1250},
		{"version 2", proto.QUICVersion2, 1300},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			flight := quictest.NewFlight(t, quictest.FlightOptions{
				Datagrams: 1, SNI: "example.com", Version: tc.version, PadTo: tc.padTo,
			})
			h, _ := startQUICHello(t, flight.Datagrams)

			assert.Equal(t, proto.QUICFakeSpec{
				Version: tc.version,
				SNI:     "fake.test",
				DCIDLen: len(flight.DCID),
				SCIDLen: 8,
				PadTo:   tc.padTo,
			}, h.FakeSpec("fake.test"))
		})
	}
}

func TestQUICHello_DeclaredLengthBeyondLimit(t *testing.T) {
	dcid := bytes.Repeat([]byte{9}, 8)
	// The header declares a ClientHello of 0xffffff bytes; fail without
	// waiting for them.
	payload := proto.AppendQUICCryptoFrame(nil, 0, []byte{0x01, 0xff, 0xff, 0xff})
	h, states := startQUICHello(t, [][]byte{sealQUICDatagram(t, dcid, payload)})

	assert.Equal(t, []QUICHelloState{QUICHelloFailed}, states)
	assert.ErrorIs(t, h.Err(), proto.ErrQUICCryptoLimit)
}

func TestQUICHello_ShortFirstFrame(t *testing.T) {
	dcid := bytes.Repeat([]byte{9}, 8)
	hello := helloWithoutSNI()
	first := sealQUICDatagram(t, dcid, proto.AppendQUICCryptoFrame(nil, 0, hello[:3]))
	rest := sealQUICDatagram(t, dcid, proto.AppendQUICCryptoFrame(nil, 3, hello[3:]))
	h, states := startQUICHello(t, [][]byte{first, rest})

	assert.Equal(t, []QUICHelloState{QUICHelloMore, QUICHelloDone}, states)
	assert.Empty(t, h.SNI())
	assert.NoError(t, h.Err())
}

func TestQUICHello_AddAfterDoneHoldsNothing(t *testing.T) {
	flight := quictest.NewFlight(t, quictest.FlightOptions{
		Datagrams: 1, SNI: "example.com",
	})
	h, _ := startQUICHello(t, flight.Datagrams)
	before := h.Held()

	assert.Equal(t, QUICHelloDone, h.Add([]byte("later datagram")))
	assert.Equal(t, before, h.Held())
}

func TestQUICHello_TooManyBytes(t *testing.T) {
	dcid := bytes.Repeat([]byte{9}, 8)
	// Frames at offset 5 never complete the hello, as offset 0 is missing.
	first := sealQUICDatagram(t, dcid, proto.AppendQUICCryptoFrame(nil, 5, []byte{1}))
	hdr, ok := proto.IsQUICClientInitial(first)
	require.True(t, ok)

	t.Run("later datagrams", func(t *testing.T) {
		h, state := NewQUICHelloAssembler(first, hdr)
		require.Equal(t, QUICHelloMore, state)

		// Two datagrams that reach the limit exactly, with the first.
		half := (quicHelloMaxHeld - len(first)) / 2
		require.Equal(t, QUICHelloMore, h.Add(make([]byte, half)))
		require.Equal(t, QUICHelloMore,
			h.Add(make([]byte, quicHelloMaxHeld-len(first)-half)))

		assert.Equal(t, QUICHelloFailed, h.Add([]byte{0}))
		assert.ErrorContains(t, h.Err(), "bytes")
		assert.Len(t, h.Held(), 4, "the datagram that fails the hello is held")
	})

	t.Run("first datagram", func(t *testing.T) {
		// An Initial with bytes after it, as a datagram may carry.
		large := append(bytes.Clone(first), make([]byte, quicHelloMaxHeld)...)

		h, state := NewQUICHelloAssembler(large, hdr)

		assert.Equal(t, QUICHelloFailed, state)
		assert.ErrorContains(t, h.Err(), "bytes")
		assert.Equal(t, [][]byte{large}, h.Held())
	})
}

func TestQUICDropped(t *testing.T) {
	tcs := []struct {
		name string
		skip bool
		mode config.QUICMode
		want bool
	}{
		{"drop mode drops", false, config.QUICModeDrop, true},
		{"skip wins over drop mode", true, config.QUICModeDrop, false},
		{"other mode does not drop", false, config.QUICModeFake, false},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.RuntimeConfig{}
			cfg.Desync.QUIC.Skip = tc.skip
			cfg.Desync.QUIC.Mode = tc.mode

			assert.Equal(t, tc.want, QUICDropped(cfg))
		})
	}
}
