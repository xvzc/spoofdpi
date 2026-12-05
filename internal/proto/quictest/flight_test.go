package quictest

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/proto"
)

// reassemble opens every datagram of f and returns the SNI of the
// reassembled ClientHello and the packet numbers of the Initials in send
// order.
func reassemble(t *testing.T, f Flight) (sni string, pns []uint64) {
	t.Helper()
	stream := proto.NewQUICCryptoStream(1 << 16)
	for _, d := range f.Datagrams {
		opened, err := proto.OpenQUICClientInitials(d)
		require.NoError(t, err)
		for _, o := range opened {
			assert.Equal(t, f.DCID, o.DCID)
			assert.Equal(t, f.Version, o.Version)
			pns = append(pns, o.PacketNumber)
			frames, err := proto.QUICInitialCryptoFrames(o.Payload)
			require.NoError(t, err)
			for _, fr := range frames {
				require.NoError(t, stream.Add(fr))
			}
		}
	}
	hello := stream.Prefix()
	n, ok := proto.ClientHelloLen(hello)
	require.True(t, ok)
	require.Len(t, hello, n, "the whole ClientHello")
	start, end, err := proto.ClientHelloSNIOffset(hello)
	require.NoError(t, err)
	return string(hello[start:end]), pns
}

func TestNewFlight(t *testing.T) {
	tcs := []struct {
		name string
		opts FlightOptions
		// datagrams is the expected number of datagrams, with Retransmit.
		datagrams int
	}{
		{"one datagram", FlightOptions{Datagrams: 1}, 1},
		{"two datagrams", FlightOptions{Datagrams: 2}, 2},
		{"three datagrams", FlightOptions{Datagrams: 3}, 3},
		{"v2", FlightOptions{Version: proto.QUICVersion2, Datagrams: 2}, 2},
		{"shuffled", FlightOptions{Datagrams: 3, Shuffle: true, Seed: 7}, 3},
		{"shuffled v2", FlightOptions{
			Version: proto.QUICVersion2, Datagrams: 2, Shuffle: true, Seed: 1,
		}, 2},
		{"ping and padding", FlightOptions{Datagrams: 2, PingPadding: true}, 2},
		{"0-RTT tail", FlightOptions{Datagrams: 2, ZeroRTTTail: true}, 2},
		{"0-RTT tail v2", FlightOptions{
			Version: proto.QUICVersion2, Datagrams: 1, ZeroRTTTail: true,
		}, 1},
		{"retransmit", FlightOptions{Datagrams: 2, Retransmit: true}, 3},
		{"custom size", FlightOptions{Datagrams: 2, PadTo: 1400}, 2},
		{"everything", FlightOptions{
			Datagrams: 3, Shuffle: true, Seed: 99, PingPadding: true,
			ZeroRTTTail: true, Retransmit: true,
		}, 4},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			tc.opts.SNI = "www.example.org"
			f := NewFlight(t, tc.opts)
			require.Len(t, f.Datagrams, tc.datagrams)
			assert.Equal(t, "www.example.org", f.SNI)
			wantVersion := tc.opts.Version
			if wantVersion == 0 {
				wantVersion = proto.QUICVersion1
			}
			assert.Equal(t, wantVersion, f.Version)

			wantSize := tc.opts.PadTo
			if wantSize == 0 {
				wantSize = 1250
			}
			for i, d := range f.Datagrams {
				h, ok := proto.IsQUICClientInitial(d)
				assert.True(t, ok, "datagram %d", i)
				assert.Equal(t, f.DCID, h.DCID)
				assert.Len(t, d, wantSize)
			}

			sni, pns := reassemble(t, f)
			assert.Equal(t, "www.example.org", sni)
			assert.Equal(t, uint64(0), pns[0])
			if !tc.opts.Retransmit {
				for i, pn := range pns[:tc.opts.Datagrams] {
					assert.Equal(t, uint64(i), pn, "packet numbers grow in send order")
				}
			}
		})
	}
}

func TestNewFlight_SNISplitAcrossDatagrams(t *testing.T) {
	f := NewFlight(t, FlightOptions{SNI: "www.example.org", Datagrams: 2})
	// The first datagram alone cannot name the server.
	opened, err := proto.OpenQUICClientInitials(f.Datagrams[0])
	require.NoError(t, err)
	frames, err := proto.QUICInitialCryptoFrames(opened[0].Payload)
	require.NoError(t, err)
	stream := proto.NewQUICCryptoStream(1 << 16)
	for _, fr := range frames {
		require.NoError(t, stream.Add(fr))
	}
	_, _, err = proto.ClientHelloSNIOffset(stream.Prefix())
	assert.Error(t, err)
}

func TestNewFlight_ShuffleIsDeterministic(t *testing.T) {
	o := FlightOptions{SNI: "www.example.org", Datagrams: 3, Shuffle: true, Seed: 5}
	a := NewFlight(t, o)
	b := NewFlight(t, o)
	assert.Equal(t, a.DCID, b.DCID)
	// The ClientHello random differs, so compare the order of the first
	// CRYPTO offsets instead of the bytes.
	firstOffsets := func(f Flight) []uint64 {
		var offsets []uint64
		for _, d := range f.Datagrams {
			opened, err := proto.OpenQUICClientInitials(d)
			require.NoError(t, err)
			frames, err := proto.QUICInitialCryptoFrames(opened[0].Payload)
			require.NoError(t, err)
			for _, fr := range frames {
				offsets = append(offsets, fr.Offset)
			}
		}
		return offsets
	}
	assert.Equal(t, firstOffsets(a), firstOffsets(b))
}

func TestNewFlight_ZeroRTTTailIsCoalesced(t *testing.T) {
	f := NewFlight(
		t,
		FlightOptions{SNI: "www.example.org", Datagrams: 2, ZeroRTTTail: true},
	)
	d := f.Datagrams[0]
	opened, err := proto.OpenQUICClientInitials(d)
	require.NoError(t, err)
	require.Len(t, opened, 1, "only the Initial opens")
	assert.Equal(
		t,
		byte(0xc0|0x10|1),
		d[len(d)-zeroRTTSize],
		"a v1 0-RTT header after the Initial",
	)
}
