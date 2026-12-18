package capture

import (
	"fmt"
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/packetio/windivert"
)

const (
	synAckV4 = "(ip and ip.Protocol == 6 and ip.FragOff == 0 and tcp.Syn and tcp.Ack)"
	synAckV6 = "(ipv6 and ((ipv6.NextHdr == 6 and tcp.Syn and tcp.Ack) or " +
		"ipv6.NextHdr == 0 or ipv6.NextHdr == 43 or ipv6.NextHdr == 60))"
	udpV4 = "(ip and ip.Protocol == 17)"
	udpV6 = "(ipv6 and (ipv6.NextHdr == 17 or ipv6.NextHdr == 0 or " +
		"ipv6.NextHdr == 43 or ipv6.NextHdr == 60 or " +
		"(ipv6.NextHdr == 44 and packet[40] == 17)))"
	tcpV4 = "(ip and ip.Protocol == 6 and ip.FragOff == 0"
)

// hostClause returns the expected host terms of addrs, in order.
func hostClause(addrs ...string) string {
	terms := make([]string, len(addrs))
	for i, a := range addrs {
		terms[i] = fmt.Sprintf("ip.SrcAddr == %s or ip.DstAddr == %s", a, a)
	}
	return tcpV4 + " and (" + strings.Join(terms, " or ") + "))"
}

func TestFilter_WinDivert(t *testing.T) {
	hosts100 := goldenHosts(100)
	addrs100 := make([]string, len(hosts100))
	for i, h := range hosts100 {
		addrs100[i] = h.String()
	}

	tcs := []struct {
		name    string
		filter  Filter
		want    string
		wantErr error
	}{
		{"synack v4", SynAcks(ipv4Only), synAckV4, nil},
		{"synack v6", SynAcks(ipv6Only), synAckV6, nil},
		{"synack both", SynAcks(bothFamilies), synAckV4 + " or " + synAckV6, nil},
		{"udp v4", UDP(ipv4Only), udpV4, nil},
		{"udp v6", UDP(ipv6Only), udpV6, nil},
		{"udp both", UDP(bothFamilies), udpV4 + " or " + udpV6, nil},
		{"tcp hosts none", TCPHosts(nil), "false", nil},
		{
			"tcp hosts one v4",
			TCPHosts(goldenHosts(1)),
			hostClause("10.0.0.1"),
			nil,
		},
		{
			"tcp hosts two v4 one v6",
			TCPHosts(append(goldenHosts(2), netip.MustParseAddr("2001:db8::1"))),
			hostClause("10.0.0.1", "10.0.0.2"),
			nil,
		},
		{
			"tcp hosts only v6",
			TCPHosts([]netip.Addr{netip.MustParseAddr("2001:db8::1")}),
			"false",
			nil,
		},
		{
			"tcp hosts v4-mapped v6",
			TCPHosts([]netip.Addr{netip.MustParseAddr("::ffff:192.0.2.1")}),
			hostClause("192.0.2.1"),
			nil,
		},
		{"tcp hosts 100 v4", TCPHosts(hosts100), hostClause(addrs100...), nil},
		{"tcp hosts 101 v4", TCPHosts(goldenHosts(101)), tcpV4 + ")", nil},
		{
			"tcp hosts 101 with v6",
			TCPHosts(append(goldenHosts(100), netip.MustParseAddr("2001:db8::1"))),
			tcpV4 + ")",
			nil,
		},
		{"no family synack", SynAcks(0), "", ErrNoFamily},
		{"no family udp", UDP(0), "", ErrNoFamily},
		{"no family tcp hosts", Filter{Match: MatchTCPHosts}, "", ErrNoFamily},
		{"unknown match", Filter{Match: 99, Families: ipv4Only}, "", ErrInvalidFilter},
		{
			"hosts on synack",
			Filter{Match: MatchSynAcks, Families: ipv4Only, Hosts: goldenHosts(1)},
			"",
			ErrInvalidFilter,
		},
		{
			"tcp hosts over v6",
			Filter{Match: MatchTCPHosts, Families: bothFamilies},
			"",
			ErrInvalidFilter,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.filter.WinDivert()
			assert.ErrorIs(t, err, tc.wantErr)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestWinDivertOnInterface(t *testing.T) {
	tcs := []struct {
		name     string
		ifIdx    uint32
		loopback bool
		want     string
	}{
		{"interface", 12, false, "(ifIdx == 12 and !loopback) and (" + udpV4 + ")"},
		{"loopback", 1, true, "(loopback) and (" + udpV4 + ")"},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, winDivertOnInterface(udpV4, tc.ifIdx, tc.loopback))
		})
	}
}

// windivertDirEnv mirrors dirEnv of the windivert package: the variable that
// names the directory that holds WinDivert.dll.
const windivertDirEnv = "SPOOFDPI_WINDIVERT_DIR"

// requireWinDivertDLL skips t when windivertDirEnv is unset: the WinDivert
// DLL is not in the repository, and test binaries do not run from a
// directory that holds it.
func requireWinDivertDLL(t *testing.T) {
	t.Helper()
	if os.Getenv(windivertDirEnv) == "" {
		t.Skipf("needs WinDivert: set %s to the absolute path of the directory "+
			"that holds WinDivert.dll and WinDivert64.sys", windivertDirEnv)
	}
}

// ipv4FragmentOf builds an IPv4 fragment of proto at offset (in 8-byte
// units), with the More Fragments flag when more is set. Its payload looks
// like a TCP SYN/ACK header or a UDP header, as proto says, padded to a
// multiple of 8 bytes as every fragment but the last must be.
func ipv4FragmentOf(
	t *testing.T,
	proto layers.IPProtocol,
	offset uint16,
	more bool,
) []byte {
	t.Helper()

	ip := &layers.IPv4{
		Version:    4,
		TTL:        50,
		Protocol:   proto,
		FragOffset: offset,
		SrcIP:      filterSrc4,
		DstIP:      filterDst4,
	}
	if more {
		ip.Flags = layers.IPv4MoreFragments
	}
	// FixLengths sets the TCP data offset and the UDP length.
	opts := gopacket.SerializeOptions{FixLengths: true}
	l4 := gopacket.NewSerializeBuffer()
	if proto == layers.IPProtocolTCP {
		require.NoError(t, tcpLayer(true, true).SerializeTo(l4, opts))
	} else {
		udp := &layers.UDP{SrcPort: 443, DstPort: 50000}
		require.NoError(t, udp.SerializeTo(l4, opts))
	}
	payload := l4.Bytes()
	payload = append(payload, make([]byte, -len(payload)&7)...)
	return serialize(t, ip, gopacket.Payload(payload))
}

// ipv6NonFirstFragment builds a non-first IPv6 fragment of TCP whose
// payload is 16 zero bytes.
func ipv6NonFirstFragment(t *testing.T) []byte {
	t.Helper()

	return serialize(t, &layers.IPv6{
		Version:    6,
		HopLimit:   50,
		NextHeader: layers.IPProtocolIPv6Fragment,
		SrcIP:      filterSrc6,
		DstIP:      filterDst6,
	}, gopacket.Payload(append(fragmentHeader(layers.IPProtocolTCP, 185), make([]byte, 16)...)))
}

// rawPacket is a whole IP packet with a name for its test.
type rawPacket struct {
	name string
	data []byte
}

// rawIPPackets returns the IP packets of filterFrames, and IPv4 and IPv6
// fragments beside them.
func rawIPPackets(t *testing.T) []rawPacket {
	t.Helper()

	var pkts []rawPacket
	for _, f := range filterFrames(t) {
		if f.etherType == layers.EthernetTypeIPv4 ||
			f.etherType == layers.EthernetTypeIPv6 {
			pkts = append(pkts, rawPacket{f.name, f.payload})
		}
	}
	return append(
		pkts,
		rawPacket{
			"ipv4 tcp first fragment",
			ipv4FragmentOf(t, layers.IPProtocolTCP, 0, true),
		},
		rawPacket{
			"ipv4 udp first fragment",
			ipv4FragmentOf(t, layers.IPProtocolUDP, 0, true),
		},
		rawPacket{
			"ipv4 tcp middle fragment",
			ipv4FragmentOf(t, layers.IPProtocolTCP, 1, true),
		},
		rawPacket{
			"ipv4 udp middle fragment",
			ipv4FragmentOf(t, layers.IPProtocolUDP, 1, true),
		},
		rawPacket{
			"ipv4 tcp last fragment",
			ipv4FragmentOf(t, layers.IPProtocolTCP, 185, false),
		},
		rawPacket{
			"ipv6 tcp non-first fragment",
			ipv6NonFirstFragment(t),
		},
	)
}

// TestFilter_WinDivertMatchesBPF checks that WinDivert's own evaluator
// gives the verdict of the BPF program on every raw IP packet, for every
// filter. The address is a network layer packet of the IP version of the
// packet; it is inbound, which none of the filters looks at.
func TestFilter_WinDivertMatchesBPF(t *testing.T) {
	requireWinDivertDLL(t)

	hosts := func(addrs ...string) []netip.Addr {
		out := make([]netip.Addr, len(addrs))
		for i, a := range addrs {
			out[i] = netip.MustParseAddr(a)
		}
		return out
	}
	src, dst := filterSrc4.String(), filterDst4.String()
	tcs := []struct {
		name   string
		filter Filter
	}{
		{"synack v4", SynAcks(ipv4Only)},
		{"synack v6", SynAcks(ipv6Only)},
		{"synack both", SynAcks(bothFamilies)},
		{"udp v4", UDP(ipv4Only)},
		{"udp v6", UDP(ipv6Only)},
		{"udp both", UDP(bothFamilies)},
		{"tcp hosts none", TCPHosts(nil)},
		{"tcp hosts golden", TCPHosts(goldenHosts(1))},
		{"tcp hosts source", TCPHosts(hosts(src))},
		{"tcp hosts destination", TCPHosts(hosts(dst))},
		{"tcp hosts two with v6", TCPHosts(hosts(src, "2001:db8::1", dst))},
		{"tcp hosts v4-mapped", TCPHosts(hosts("::ffff:" + src))},
		{"tcp hosts only v6", TCPHosts(hosts("2001:db8::7"))},
		{
			"tcp hosts 100 with the frame host last",
			TCPHosts(append(goldenHosts(99), netip.MustParseAddr(dst))),
		},
		{"tcp hosts 100 without the frame hosts", TCPHosts(goldenHosts(100))},
		{
			"tcp hosts 100 v4 and a v6",
			TCPHosts(append(goldenHosts(100), netip.MustParseAddr("2001:db8::1"))),
		},
		{"tcp hosts 101 without the frame hosts", TCPHosts(goldenHosts(101))},
	}
	pkts := rawIPPackets(t)
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			prog, err := tc.filter.BPF(layers.LinkTypeRaw)
			require.NoError(t, err)
			str, err := tc.filter.WinDivert()
			require.NoError(t, err)

			for _, pkt := range pkts {
				t.Run(pkt.name, func(t *testing.T) {
					var addr windivert.Address
					addr.SetIPv6(pkt.data[0]>>4 == 6)

					got, err := windivert.EvalFilter(str, pkt.data, &addr)
					require.NoError(t, err)
					want := runFilter(t, prog, pkt.data)
					require.Equal(
						t, want, got,
						"filter %q\npacket %x\nbpf %v, windivert %v",
						str, pkt.data, want, got,
					)
				})
			}
		})
	}
}
