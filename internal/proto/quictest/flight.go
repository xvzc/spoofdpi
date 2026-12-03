// Package quictest builds the first flight of a Chrome-like QUIC client for
// tests.
package quictest

import (
	"crypto/tls"
	"encoding/binary"
	"math/rand/v2"
	"testing"

	"github.com/xvzc/spoofdpi/internal/proto"
)

const (
	defaultPadTo = 1250
	cidLen       = 8
	pnLen        = 2
	// datagramOverhead is what a datagram keeps free of CRYPTO data for the
	// Initial header, the AEAD tag, the frame headers, the PING and PADDING
	// frames, and the 0-RTT packet.
	datagramOverhead = 160
	zeroRTTSize      = 60
	// zeroRTTTypeBitsV1 and zeroRTTTypeBitsV2 are the type bits of a 0-RTT
	// packet (RFC 9000, section 17.2; RFC 9369, section 3.2).
	zeroRTTTypeBitsV1 = 0x01
	zeroRTTTypeBitsV2 = 0x02
)

// Flight is the first flight of a client: the UDP datagrams it sends, in
// send order.
type Flight struct {
	Datagrams [][]byte
	SNI       string
	// DCID is the Destination Connection ID of every Initial.
	DCID    []byte
	Version uint32
}

// FlightOptions selects the shape of a Flight.
type FlightOptions struct {
	// Version is the QUIC version; 0 means QUICVersion1.
	Version uint32
	SNI     string
	// Datagrams is the number of Initials the ClientHello CRYPTO data is
	// split across, 1 or more. The ClientHello has the default key shares
	// of crypto/tls, including X25519MLKEM768, so that it spans several
	// Initials, except for a single datagram, where it is X25519 only to fit.
	Datagrams int
	// Shuffle sends the CRYPTO frames and the datagrams out of order.
	Shuffle bool
	// Seed makes Shuffle, and the connection IDs, deterministic. The
	// ClientHello itself is random, so the datagram bytes still differ.
	Seed int64
	// PingPadding mixes PING and PADDING frames between the CRYPTO frames.
	PingPadding bool
	// ZeroRTTTail coalesces a 0-RTT packet after the first Initial sent.
	ZeroRTTTail bool
	// Retransmit appends a copy of the first datagram sent.
	Retransmit bool
	// PadTo is the size of each datagram; 0 means 1250.
	PadTo int
}

// cryptoRange is a range of the ClientHello.
type cryptoRange struct{ start, end int }

// NewFlight builds the flight of o, failing t if it cannot. Every Initial
// has the same DCID and a packet number that grows in send order.
//
// The ClientHello is split by offset: the first datagram carries the start
// of it up to the middle of the SNI, and the datagrams after it the rest.
// With two or more datagrams, the SNI is thus never whole in the datagram
// that carries offset 0. Bytes that do not fit the later datagrams go in a
// second frame at the tail of the first one. With Shuffle, the datagram that
// carries offset 0 is not necessarily the first one sent.
func NewFlight(t testing.TB, o FlightOptions) Flight {
	t.Helper()
	if o.Datagrams < 1 {
		t.Fatalf("quictest: %d datagrams", o.Datagrams)
	}
	version := o.Version
	if version == 0 {
		version = proto.QUICVersion1
	}
	padTo := o.PadTo
	if padTo == 0 {
		padTo = defaultPadTo
	}
	rng := rand.New(rand.NewPCG(uint64(o.Seed), 0))
	dcid := randomBytes(rng, cidLen)
	scid := randomBytes(rng, cidLen)

	var curves []tls.CurveID
	if o.Datagrams == 1 {
		curves = []tls.CurveID{tls.X25519}
	}
	hello, err := proto.BuildQUICClientHello(o.SNI, scid, curves)
	if err != nil {
		t.Fatalf("quictest: %v", err)
	}
	sniStart, sniEnd, err := proto.ClientHelloSNIOffset(hello)
	if err != nil {
		t.Fatalf("quictest: %v", err)
	}
	datagrams := splitHello(t, len(hello), sniStart+(sniEnd-sniStart)/2,
		o.Datagrams, padTo-datagramOverhead)
	if o.Shuffle {
		datagrams = shuffled(rng, datagrams)
	}

	flight := Flight{SNI: o.SNI, DCID: dcid, Version: version}
	keys, err := proto.QUICInitialKeysForVersion(version, dcid, false)
	if err != nil {
		t.Fatalf("quictest: %v", err)
	}
	for pn, ranges := range datagrams {
		var payload []byte
		for _, r := range ranges {
			if o.PingPadding {
				payload = append(payload, 0x01, 0x00, 0x00, 0x00) // PING, PADDING
			}
			payload = proto.AppendQUICCryptoFrame(payload, uint64(r.start),
				hello[r.start:r.end])
		}
		size, tail := padTo, []byte(nil)
		if o.ZeroRTTTail && pn == 0 {
			tail = zeroRTTPacket(rng, version, dcid, scid)
			size -= len(tail)
		}
		pkt, err := proto.SealQUICInitial(proto.QUICInitialPacket{
			Version:      version,
			DCID:         dcid,
			SCID:         scid,
			PacketNumber: uint64(pn),
			PNLen:        pnLen,
			Payload:      payload,
		}, keys, size)
		if err != nil {
			t.Fatalf("quictest: %v", err)
		}
		datagram := append(pkt, tail...)
		if len(datagram) > padTo {
			t.Fatalf("quictest: datagram of %d bytes exceeds %d", len(datagram), padTo)
		}
		flight.Datagrams = append(flight.Datagrams, datagram)
	}
	if o.Retransmit {
		flight.Datagrams = append(flight.Datagrams,
			append([]byte(nil), flight.Datagrams[0]...))
	}
	return flight
}

// splitHello returns the CRYPTO ranges of each of n datagrams that carry a
// ClientHello of helloLen bytes, at most limit bytes each; see NewFlight.
func splitHello(t testing.TB, helloLen, sniMid, n, limit int) [][]cryptoRange {
	t.Helper()
	if n == 1 {
		if helloLen > limit {
			t.Fatalf("quictest: ClientHello of %d bytes exceeds %d", helloLen, limit)
		}
		return [][]cryptoRange{{{0, helloLen}}}
	}
	extra := max(0, helloLen-sniMid-(n-1)*limit)
	tail := helloLen - extra
	if sniMid+extra > limit || tail-sniMid < n-1 {
		t.Fatalf("quictest: cannot split ClientHello of %d bytes in %d datagrams",
			helloLen, n)
	}
	first := []cryptoRange{{0, sniMid}}
	if extra > 0 {
		first = append(first, cryptoRange{tail, helloLen})
	}
	datagrams := [][]cryptoRange{first}
	for i := range n - 1 {
		start := sniMid + (tail-sniMid)*i/(n-1)
		end := sniMid + (tail-sniMid)*(i+1)/(n-1)
		datagrams = append(datagrams, []cryptoRange{{start, end}})
	}
	return datagrams
}

// shuffled returns datagrams in random order, each with its ranges cut in
// two and in random order.
func shuffled(rng *rand.Rand, datagrams [][]cryptoRange) [][]cryptoRange {
	for i, ranges := range datagrams {
		var cut []cryptoRange
		for _, r := range ranges {
			mid := (r.start + r.end) / 2
			cut = append(cut, cryptoRange{r.start, mid}, cryptoRange{mid, r.end})
		}
		rng.Shuffle(len(cut), func(a, b int) { cut[a], cut[b] = cut[b], cut[a] })
		datagrams[i] = cut
	}
	rng.Shuffle(len(datagrams), func(a, b int) {
		datagrams[a], datagrams[b] = datagrams[b], datagrams[a]
	})
	return datagrams
}

// zeroRTTPacket returns a long-header 0-RTT packet of zeroRTTSize bytes
// with a random, undecryptable payload.
func zeroRTTPacket(rng *rand.Rand, version uint32, dcid, scid []byte) []byte {
	typeBits := byte(zeroRTTTypeBitsV1)
	if version == proto.QUICVersion2 {
		typeBits = zeroRTTTypeBitsV2
	}
	b := []byte{0xc0 | typeBits<<4 | (pnLen - 1)}
	b = binary.BigEndian.AppendUint32(b, version)
	b = append(b, byte(len(dcid)))
	b = append(b, dcid...)
	b = append(b, byte(len(scid)))
	b = append(b, scid...)
	length := zeroRTTSize - len(b) - 2
	b = binary.BigEndian.AppendUint16(b, 0x4000|uint16(length))
	return append(b, randomBytes(rng, length)...)
}

func randomBytes(rng *rand.Rand, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(rng.Uint32())
	}
	return b
}
