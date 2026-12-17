package capture

import (
	"net"

	"github.com/google/gopacket/layers"
)

// BPF returns the classic BPF program of f on the given link type, the
// same program as SynAckFilter, UDPFilter or TCPHostFilter gives. It
// supports Ethernet, Null/Loop (loopback and VPN), Raw IP, and PPP, and
// returns ErrUnsupportedLinkType for any other. It returns the errors of
// Filter validation, which include ErrNoFamily.
func (f Filter) BPF(lt layers.LinkType) ([]BPFInstruction, error) {
	if err := f.validate(); err != nil {
		return nil, err
	}
	switch f.Match {
	case MatchSynAcks:
		build, err := familyProgram(f.Families, synAckIPv4Program, synAckIPv6Program)
		if err != nil {
			return nil, err
		}
		return buildForLink(lt, build)
	case MatchUDP:
		build, err := familyProgram(f.Families, udpIPv4Program, udpIPv6Program)
		if err != nil {
			return nil, err
		}
		return buildForLink(lt, build)
	default: // MatchTCPHosts, which validate checked.
		hosts := make([]net.IP, len(f.Hosts))
		for i, h := range f.Hosts {
			hosts[i] = net.IP(h.Unmap().AsSlice())
		}
		return TCPHostFilter(lt, hosts)
	}
}
