//go:build e2e

package e2e

import (
	"fmt"
	"net"
	"reflect"
	"sort"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// tcpPacket builds a TCP segment to port 443 in an IPv4 packet, or in an IPv6
// packet when v6 is set, with the TTL (hop limit) ttl. The checksum is valid;
// corrupt makes it wrong, and zero leaves it 0, as checksum offload does.
func tcpPacket(t *testing.T, v6 bool, ttl uint8, corrupt, zero bool) gopacket.Packet {
	t.Helper()
	tcp := &layers.TCP{SrcPort: 50000, DstPort: 443, SYN: true, Seq: 1, Window: 1000}
	var network gopacket.SerializableLayer
	var first gopacket.Decoder
	if v6 {
		ip := &layers.IPv6{
			Version: 6, NextHeader: layers.IPProtocolTCP, HopLimit: ttl,
			SrcIP: net.ParseIP("2001:db8::1"), DstIP: net.ParseIP("2001:4860::1"),
		}
		network, first = ip, layers.LayerTypeIPv6
		if err := tcp.SetNetworkLayerForChecksum(ip); err != nil {
			t.Fatal(err)
		}
	} else {
		ip := &layers.IPv4{
			Version: 4, IHL: 5, Protocol: layers.IPProtocolTCP, TTL: ttl,
			SrcIP: net.ParseIP("192.0.2.1").To4(), DstIP: net.ParseIP("198.51.100.1").To4(),
		}
		network, first = ip, layers.LayerTypeIPv4
		if err := tcp.SetNetworkLayerForChecksum(ip); err != nil {
			t.Fatal(err)
		}
	}
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(
		buf,
		opts,
		network,
		tcp,
		gopacket.Payload("fake"),
	); err != nil {
		t.Fatal(err)
	}
	data := buf.Bytes()
	// The TCP header follows the network header: 40 bytes for IPv6, 20 for IPv4.
	checksumAt := 20 + 16
	if v6 {
		checksumAt = 40 + 16
	}
	switch {
	case zero:
		data[checksumAt], data[checksumAt+1] = 0, 0
	case corrupt:
		data[checksumAt+1] ^= 0xff
	}
	return gopacket.NewPacket(data, first, gopacket.Default)
}

func TestCaptureRecord_NonRoot(t *testing.T) {
	tcs := []struct {
		name     string
		v6       bool
		ttl      uint8
		corrupt  bool
		zero     bool
		wantBad  int
		wantTTLs []int
		wantLow  []int
	}{
		{name: "ipv4 ttl 5 recorded", ttl: 5, wantTTLs: []int{5}},
		{name: "ipv4 ttl 1", ttl: 1, wantTTLs: []int{1}, wantLow: []int{1}},
		{name: "ipv4 ttl 64 recorded", ttl: 64, wantTTLs: []int{64}},
		{name: "ipv4 bad checksum", ttl: 5, corrupt: true, wantBad: 1, wantTTLs: []int{5}},
		{name: "ipv4 zero checksum", ttl: 5, zero: true, wantTTLs: []int{5}},
		{name: "ipv6 hop limit 17 recorded", v6: true, ttl: 17, wantTTLs: []int{17}},
		{name: "ipv6 hop limit 1", v6: true, ttl: 1, wantTTLs: []int{1}, wantLow: []int{1}},
		{name: "ipv6 hop limit 64 recorded", v6: true, ttl: 64, wantTTLs: []int{64}},
		{
			name:     "ipv6 bad checksum",
			v6:       true,
			ttl:      5,
			corrupt:  true,
			wantBad:  1,
			wantTTLs: []int{5},
		},
		{name: "ipv6 zero checksum", v6: true, ttl: 5, zero: true, wantTTLs: []int{5}},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			c := &fakeTally{ttlsSeen: map[uint8]bool{}}
			c.record(tcpPacket(t, tc.v6, tc.ttl, tc.corrupt, tc.zero))
			fakes, bad := c.counts()
			if fakes != 1 || bad != tc.wantBad {
				t.Errorf("counts = (%d, %d), want (1, %d)", fakes, bad, tc.wantBad)
			}
			fakes4, fakes6 := c.familyCounts()
			if tc.v6 && (fakes4 != 0 || fakes6 != 1) ||
				!tc.v6 && (fakes4 != 1 || fakes6 != 0) {
				t.Errorf("familyCounts = (%d, %d) with v6=%v", fakes4, fakes6, tc.v6)
			}
			ttls := c.ttls()
			sort.Ints(ttls)
			if !reflect.DeepEqual(ttls, tc.wantTTLs) {
				t.Errorf("ttls = %v, want %v", ttls, tc.wantTTLs)
			}
			if low := lowTTLs(ttls); !reflect.DeepEqual(low, tc.wantLow) {
				t.Errorf("lowTTLs = %v, want %v", low, tc.wantLow)
			}
		})
	}
}

func TestCaptureRecord_NonRoot_IgnoresNonIP(t *testing.T) {
	c := &fakeTally{ttlsSeen: map[uint8]bool{}}
	c.record(
		gopacket.NewPacket([]byte{1, 2, 3}, layers.LayerTypeEthernet, gopacket.Default),
	)
	if fakes, bad := c.counts(); fakes != 0 || bad != 0 {
		t.Errorf("counts = (%d, %d), want (0, 0)", fakes, bad)
	}
}

func TestTCPChecksumValid_NonRoot(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		name := map[bool]string{false: "ipv4", true: "ipv6"}[v6]
		for _, corrupt := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s corrupt=%v", name, corrupt), func(t *testing.T) {
				p := tcpPacket(t, v6, 5, corrupt, false)
				tcp := p.Layer(layers.LayerTypeTCP).(*layers.TCP)
				var src, dst net.IP
				if v6 {
					ip := p.NetworkLayer().(*layers.IPv6)
					src, dst = ip.SrcIP, ip.DstIP
				} else {
					ip := p.NetworkLayer().(*layers.IPv4)
					src, dst = ip.SrcIP, ip.DstIP
				}
				if got := tcpChecksumValid(
					src,
					dst,
					tcp.Contents,
					tcp.Payload,
				); got == corrupt {
					t.Errorf("valid = %v with corrupt=%v", got, corrupt)
				}
			})
		}
	}
}
