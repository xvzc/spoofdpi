package capture

import (
	"fmt"
	"strings"

	"github.com/xvzc/spoofdpi/internal/netutil"
)

// IPv6 extension headers that the filters let through unchecked, as in the
// BPF programs: hop-by-hop options, routing and destination options.
const winDivertIPv6Extensions = "ipv6.NextHdr == 0 or ipv6.NextHdr == 43 or ipv6.NextHdr == 60"

// WinDivert returns the WinDivert 2.2 filter string of f. It gives the same
// verdict as the BPF program of f on raw IP packets, and it returns the errors of Filter validation, which
// include ErrNoFamily. The string does not name an interface; see
// winDivertOnInterface.
func (f Filter) WinDivert() (string, error) {
	if err := f.validate(); err != nil {
		return "", err
	}
	if f.Match == MatchTCPHosts {
		return f.winDivertTCPHosts(), nil
	}

	var v4, v6 string
	switch f.Match {
	case MatchSynAcks:
		v4 = "(ip and ip.Protocol == 6 and ip.FragOff == 0 and tcp.Syn and tcp.Ack)"
		v6 = "(ipv6 and ((ipv6.NextHdr == 6 and tcp.Syn and tcp.Ack) or " +
			winDivertIPv6Extensions + "))"
	case MatchUDP:
		v4 = "(ip and ip.Protocol == 17)"
		v6 = "(ipv6 and (ipv6.NextHdr == 17 or " + winDivertIPv6Extensions +
			" or (ipv6.NextHdr == 44 and packet[40] == 17)))"
	}
	switch {
	case f.Families.Has(netutil.FamilyV4) && f.Families.Has(netutil.FamilyV6):
		return v4 + " or " + v6, nil
	case f.Families.Has(netutil.FamilyV4):
		return v4, nil
	default:
		return v6, nil
	}
}

// winDivertTCPHosts is the WinDivert filter of a valid MatchTCPHosts
// Filter. The threshold comes from the BPF jump limit. Whether a filter of
// 100 hosts (about 200 comparisons) fits WinDivert's filter limits is checked
// on Windows by compiling it; if it does not, a lower threshold on Windows
// still gives a correct superset. Like the BPF program, it drops the host
// clause for more than maxFilterHosts hosts, IPv6 ones included, and matches
// nothing without an IPv4 host.
func (f Filter) winDivertTCPHosts() string {
	const prefix = "(ip and ip.Protocol == 6 and ip.FragOff == 0"
	if len(f.Hosts) > maxFilterHosts {
		return prefix + ")"
	}
	var terms []string
	for _, h := range f.Hosts {
		if h = h.Unmap(); h.Is4() {
			terms = append(terms,
				fmt.Sprintf("ip.SrcAddr == %s or ip.DstAddr == %s", h, h))
		}
	}
	if len(terms) == 0 {
		return "false"
	}
	return prefix + " and (" + strings.Join(terms, " or ") + "))"
}

// winDivertOnInterface restricts filter to the interface with index ifIdx.
// A loopback interface is selected by the loopback flag, which WinDivert
// sets on its packets whatever their interface index.
func winDivertOnInterface(filter string, ifIdx uint32, loopback bool) string {
	iface := fmt.Sprintf("ifIdx == %d and !loopback", ifIdx)
	if loopback {
		iface = "loopback"
	}
	return "(" + iface + ") and (" + filter + ")"
}
