package capture

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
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
