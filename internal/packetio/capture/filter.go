package capture

import (
	"errors"
	"fmt"
	"net/netip"

	"github.com/xvzc/spoofdpi/internal/netutil"
)

// Match is the kind of packets a Filter selects.
type Match uint8

const (
	// MatchSynAcks selects TCP segments with SYN and ACK set.
	MatchSynAcks Match = iota + 1
	// MatchUDP selects UDP datagrams, fragments included.
	MatchUDP
	// MatchTCPHosts selects unfragmented IPv4 TCP packets from or to Hosts.
	MatchTCPHosts
)

// ErrInvalidFilter is returned for a Filter whose fields do not fit its
// Match.
var ErrInvalidFilter = errors.New("invalid capture filter")

// Filter describes the packets to capture, independent of the OS. Build one
// with SynAcks, UDP or TCPHosts.
//
// A filter may pass a superset of what it describes: IPv6 packets with
// extension headers pass unchecked, and so does every packet when
// MatchTCPHosts has more than 100 hosts. The parsers (ParseSynAck,
// ParseUDP, ParseTCPSegment and FlowWatch) stay the authority on what a
// captured packet is.
type Filter struct {
	Match Match
	// Families are the address families to capture. For MatchTCPHosts,
	// they are IPv4 alone.
	Families netutil.FamilySet
	// Hosts are the addresses of MatchTCPHosts, and are unmapped before
	// use. IPv6 addresses are ignored, and an empty list matches nothing. More
	// than 100 hosts, IPv6 ones included, match every host.
	Hosts []netip.Addr
}

// SynAcks returns the filter of TCP SYN/ACKs of the families in fams.
func SynAcks(fams netutil.FamilySet) Filter {
	return Filter{Match: MatchSynAcks, Families: fams}
}

// UDP returns the filter of UDP datagrams of the families in fams.
func UDP(fams netutil.FamilySet) Filter {
	return Filter{Match: MatchUDP, Families: fams}
}

// TCPHosts returns the filter of unfragmented IPv4 TCP packets from or to
// hosts.
func TCPHosts(hosts []netip.Addr) Filter {
	return Filter{
		Match:    MatchTCPHosts,
		Families: netutil.NewFamilySet(netutil.FamilyV4),
		Hosts:    hosts,
	}
}

// validate returns ErrNoFamily for an empty set of families, and an error
// wrapping ErrInvalidFilter for an unknown Match, for Hosts on a filter
// other than MatchTCPHosts, and for families other than IPv4 alone on
// MatchTCPHosts.
func (f Filter) validate() error {
	switch f.Match {
	case MatchSynAcks, MatchUDP, MatchTCPHosts:
	default:
		return fmt.Errorf("%w: unknown match %d", ErrInvalidFilter, f.Match)
	}
	if !f.Families.Has(netutil.FamilyV4) && !f.Families.Has(netutil.FamilyV6) {
		return ErrNoFamily
	}
	if f.Match != MatchTCPHosts && f.Hosts != nil {
		return fmt.Errorf(
			"%w: hosts on a filter that does not match hosts",
			ErrInvalidFilter,
		)
	}
	if f.Match == MatchTCPHosts && f.Families != netutil.NewFamilySet(netutil.FamilyV4) {
		return fmt.Errorf("%w: hosts are matched over IPv4 alone", ErrInvalidFilter)
	}
	return nil
}
