//go:build linux

package netlink

import (
	"encoding/binary"
	"net/netip"

	"github.com/xvzc/spoofdpi/internal/netutil"
	"golang.org/x/sys/unix"
)

// in6AddrGenModeNone is IN6_ADDR_GEN_MODE_NONE of <linux/if_link.h>, which
// x/sys/unix lacks.
const in6AddrGenModeNone = 1

// AddressMessage is an address of a link, as RTM_NEWADDR and RTM_DELADDR
// carry it.
type AddressMessage struct {
	// Index is the interface index of the link.
	Index int
	// Local is the address of the link (IFA_LOCAL).
	Local netip.Addr
	// Peer is the address of the other end of a point-to-point link
	// (IFA_ADDRESS). The zero Addr means none: IFA_ADDRESS is then Local.
	Peer netip.Addr
	// PrefixLength is ifa_prefixlen, the prefix length of Peer, or of
	// Local without a peer.
	PrefixLength int
}

// appendModifyHeader appends the netlink header of a request that changes
// the kernel's state and asks for an acknowledgement (NLM_F_ACK), so that
// its errno, or 0, comes back as NLMSG_ERROR. create adds NLM_F_CREATE and
// NLM_F_EXCL, so that adding an existing object fails with EEXIST.
func appendModifyHeader(
	b []byte,
	payloadLen int,
	typ uint16,
	seq uint32,
	create bool,
) []byte {
	flags := uint16(unix.NLM_F_REQUEST | unix.NLM_F_ACK)
	if create {
		flags |= unix.NLM_F_CREATE | unix.NLM_F_EXCL
	}
	return appendHeader(b, payloadLen, typ, flags, seq)
}

// encodeAddressModify returns an RTM_NEWADDR (add) or RTM_DELADDR request
// for a. A delete removes the address of a.Index that matches the local
// and peer addresses and the prefix length.
func encodeAddressModify(seq uint32, a AddressMessage, add bool) []byte {
	peer := a.Peer
	if !peer.IsValid() {
		peer = a.Local
	}
	attrs := appendAttr(nil, unix.IFA_LOCAL, a.Local.AsSlice())
	attrs = appendAttr(attrs, unix.IFA_ADDRESS, peer.AsSlice())

	typ := uint16(unix.RTM_DELADDR)
	if add {
		typ = unix.RTM_NEWADDR
	}
	b := appendModifyHeader(nil, unix.SizeofIfAddrmsg+len(attrs), typ, seq, add)
	b = append(b,
		AddressFamily(netutil.FamilyOf(a.Local)), // ifa_family
		uint8(a.PrefixLength),                    // ifa_prefixlen
		0, 0,                                     // ifa_flags, ifa_scope
	)
	b = binary.NativeEndian.AppendUint32(b, uint32(int32(a.Index)))
	return append(b, attrs...)
}

// encodeLinkSetUp returns an RTM_NEWLINK request that sets the link with
// index up, or down, and changes no other flag.
func encodeLinkSetUp(seq uint32, index int, up bool) []byte {
	var flags uint32
	if up {
		flags = unix.IFF_UP
	}
	b := appendModifyHeader(nil, unix.SizeofIfInfomsg, unix.RTM_NEWLINK, seq, false)
	b = append(b, 0, 0, 0, 0) // ifi_family, pad, ifi_type
	b = binary.NativeEndian.AppendUint32(b, uint32(int32(index)))
	b = binary.NativeEndian.AppendUint32(b, flags)
	return binary.NativeEndian.AppendUint32(b, unix.IFF_UP) // ifi_change
}

// encodeLinkAddrGenModeNone returns an RTM_NEWLINK request that sets the
// IPv6 address generation mode of the link with index to none, as
// IFLA_AF_SPEC { AF_INET6 { IFLA_INET6_ADDR_GEN_MODE } } does.
func encodeLinkAddrGenModeNone(seq uint32, index int) []byte {
	inet6 := appendAttr(nil, unix.IFLA_INET6_ADDR_GEN_MODE, []byte{in6AddrGenModeNone})
	afSpec := appendAttr(nil, unix.AF_INET6|unix.NLA_F_NESTED, inet6)
	attrs := appendAttr(nil, unix.IFLA_AF_SPEC|unix.NLA_F_NESTED, afSpec)

	b := appendModifyHeader(
		nil,
		unix.SizeofIfInfomsg+len(attrs),
		unix.RTM_NEWLINK,
		seq,
		false,
	)
	b = append(b, 0, 0, 0, 0) // ifi_family, pad, ifi_type
	b = binary.NativeEndian.AppendUint32(b, uint32(int32(index)))
	b = binary.NativeEndian.AppendUint32(b, 0) // ifi_flags
	b = binary.NativeEndian.AppendUint32(b, 0) // ifi_change
	return append(b, attrs...)
}
