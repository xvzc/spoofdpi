//go:build linux

package netlink

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/sys/unix"
)

// Link types (ifi_type, ARPHRD_*).
const (
	LinkTypeEthernet = unix.ARPHRD_ETHER
	LinkTypePPP      = unix.ARPHRD_PPP
	LinkTypeLoopback = unix.ARPHRD_LOOPBACK
)

// Link flags (ifi_flags, IFF_*).
const (
	LinkFlagLoopback     = unix.IFF_LOOPBACK
	LinkFlagPointToPoint = unix.IFF_POINTOPOINT
)

// linkTypeNames names the link types for logs.
var linkTypeNames = map[uint16]string{
	unix.ARPHRD_ETHER:    "ARPHRD_ETHER",
	unix.ARPHRD_PPP:      "ARPHRD_PPP",
	unix.ARPHRD_RAWIP:    "ARPHRD_RAWIP",
	unix.ARPHRD_TUNNEL:   "ARPHRD_TUNNEL",
	unix.ARPHRD_TUNNEL6:  "ARPHRD_TUNNEL6",
	unix.ARPHRD_LOOPBACK: "ARPHRD_LOOPBACK",
	unix.ARPHRD_SIT:      "ARPHRD_SIT",
	unix.ARPHRD_IPGRE:    "ARPHRD_IPGRE",
	unix.ARPHRD_NONE:     "ARPHRD_NONE",
}

// LinkTypeName returns the name of the link type t for logs.
func LinkTypeName(t uint16) string {
	if name, ok := linkTypeNames[t]; ok {
		return name
	}
	return fmt.Sprintf("ARPHRD_%d", t)
}

// LinkMessage is a decoded RTM_NEWLINK message.
type LinkMessage struct {
	Index int
	Name  string
	// Type is ifi_type, the link type, such as LinkTypeEthernet.
	Type uint16
	// Flags is ifi_flags, such as LinkFlagLoopback.
	Flags uint32
	// Kind is IFLA_INFO_KIND, empty for a link without a driver kind,
	// such as a plain Ethernet or Wi-Fi device.
	Kind string
}

// encodeLinkGet returns an RTM_GETLINK request for the link with index.
func encodeLinkGet(seq uint32, index int) []byte {
	b := appendHeader(
		nil,
		unix.SizeofIfInfomsg,
		unix.RTM_GETLINK,
		unix.NLM_F_REQUEST,
		seq,
	)
	b = append(b, 0, 0, 0, 0) // ifi_family, pad, ifi_type
	b = binary.NativeEndian.AppendUint32(b, uint32(int32(index)))
	return append(b, make([]byte, 8)...) // ifi_flags, ifi_change
}

// parseLink decodes data, the payload of an RTM_NEWLINK message.
func parseLink(data []byte) (LinkMessage, error) {
	if len(data) < unix.SizeofIfInfomsg {
		return LinkMessage{}, errors.New("netlink: short link message")
	}
	l := LinkMessage{
		Type:  binary.NativeEndian.Uint16(data[2:4]),
		Index: int(int32(binary.NativeEndian.Uint32(data[4:8]))),
		Flags: binary.NativeEndian.Uint32(data[8:12]),
	}
	var nestedErr error
	err := walkAttrs(data[unix.SizeofIfInfomsg:], func(typ uint16, val []byte) {
		switch typ {
		case unix.IFLA_IFNAME:
			l.Name = parseString(val)
		case unix.IFLA_LINKINFO:
			nestedErr = walkAttrs(val, func(typ uint16, val []byte) {
				if typ == unix.IFLA_INFO_KIND {
					l.Kind = parseString(val)
				}
			})
		}
	})
	return l, errors.Join(err, nestedErr)
}

// parseString returns b, a NUL-terminated netlink string, as a string.
func parseString(b []byte) string {
	return strings.TrimRight(string(b), "\x00")
}

// linkFromReply decodes the link with index from reply, the answer to
// encodeLinkGet.
func linkFromReply(reply []message, index int) (LinkMessage, error) {
	if len(reply) != 1 || reply[0].typ != unix.RTM_NEWLINK {
		return LinkMessage{}, errors.New("no link in the reply")
	}
	l, err := parseLink(reply[0].data)
	if err != nil {
		return LinkMessage{}, err
	}
	if l.Index != index {
		return LinkMessage{}, fmt.Errorf("reply for link %d", l.Index)
	}
	return l, nil
}
