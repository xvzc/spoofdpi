//go:build windows && amd64

package inject

import (
	"net/netip"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMarshalIP_IPv4(t *testing.T) {
	// A TCP segment with a deliberately wrong checksum.
	l4 := make([]byte, 24)
	l4[12] = 5 << 4
	l4[16], l4[17] = 0xde, 0xad
	copy(l4[20:], "data")
	p := Packet{
		Src:      netip.MustParseAddr("192.0.2.1"),
		Dst:      netip.MustParseAddr("203.0.113.9"),
		Proto:    protoTCP,
		HopLimit: 3,
		L4:       l4,
	}

	b, err := marshalIP(p, 0x1234)
	require.NoError(t, err)
	assert.Len(t, b, 20+len(l4))
	assert.True(t, onesComplementValid(b[:20]))
	assert.Equal(t, l4, b[20:])

	pkt := gopacket.NewPacket(b, layers.LayerTypeIPv4, gopacket.Default)
	ip, ok := pkt.NetworkLayer().(*layers.IPv4)
	require.True(t, ok)
	assert.EqualValues(t, 4, ip.Version)
	assert.EqualValues(t, 5, ip.IHL)
	assert.EqualValues(t, 0, ip.TOS)
	assert.EqualValues(t, len(b), ip.Length)
	assert.EqualValues(t, 0x1234, ip.Id)
	assert.EqualValues(t, 0, ip.Flags)
	assert.EqualValues(t, 0, ip.FragOffset)
	assert.EqualValues(t, 3, ip.TTL)
	assert.Equal(t, layers.IPProtocolTCP, ip.Protocol)
	assert.Equal(t, p.Src.AsSlice(), []byte(ip.SrcIP))
	assert.Equal(t, p.Dst.AsSlice(), []byte(ip.DstIP))
	assert.Equal(t, l4, ip.Payload)
}

func TestMarshalIP_IPv6(t *testing.T) {
	l4 := make([]byte, 12)
	copy(l4, "udp-payload!")
	p := Packet{
		Src:      netip.MustParseAddr("2001:db8::1"),
		Dst:      netip.MustParseAddr("2001:db8::2"),
		Proto:    protoUDP,
		HopLimit: 5,
		L4:       l4,
	}

	b, err := marshalIP(p, 0x1234)
	require.NoError(t, err)
	assert.Len(t, b, 40+len(l4))
	assert.Equal(t, l4, b[40:])

	pkt := gopacket.NewPacket(b, layers.LayerTypeIPv6, gopacket.Default)
	ip, ok := pkt.NetworkLayer().(*layers.IPv6)
	require.True(t, ok)
	assert.EqualValues(t, 6, ip.Version)
	assert.EqualValues(t, 0, ip.TrafficClass)
	assert.EqualValues(t, 0, ip.FlowLabel)
	assert.EqualValues(t, len(l4), ip.Length)
	assert.Equal(t, layers.IPProtocolUDP, ip.NextHeader)
	assert.EqualValues(t, 5, ip.HopLimit)
	assert.Equal(t, p.Src.AsSlice(), []byte(ip.SrcIP))
	assert.Equal(t, p.Dst.AsSlice(), []byte(ip.DstIP))
}

func TestMarshalIP_TooBig(t *testing.T) {
	tcs := []struct {
		name    string
		src     string
		l4Len   int
		wantErr bool
	}{
		{"ipv4 largest", "192.0.2.1", 0xFFFF - 20, false},
		{"ipv4 one over", "192.0.2.1", 0xFFFF - 20 + 1, true},
		{"ipv6 largest", "2001:db8::1", 0xFFFF, false},
		{"ipv6 one over", "2001:db8::1", 0xFFFF + 1, true},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			p := testPacket(tc.src, tc.src)
			p.L4 = make([]byte, tc.l4Len)
			_, err := marshalIP(p, 1)
			if tc.wantErr {
				assert.ErrorIs(t, err, errTooBig)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}
