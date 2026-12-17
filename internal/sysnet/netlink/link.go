//go:build linux

package netlink

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// Linux link constants (<linux/rtnetlink.h>, <linux/if_link.h>,
// <linux/if.h>, <linux/if_arp.h>); see netlink.go for why they are kept
// here.
const (
	rtmNewLink   = 16
	rtmGetLink   = 18
	ifinfomsgLen = 16

	iflaIfname   = 3
	iflaLinkinfo = 18
	iflaInfoKind = 1

	iffLoopback    = 0x8
	iffPointopoint = 0x10

	arphrdEther    = 1
	arphrdPPP      = 512
	arphrdRawIP    = 519
	arphrdTunnel   = 768
	arphrdTunnel6  = 769
	arphrdLoopback = 772
	arphrdSit      = 776
	arphrdIPGRE    = 778
	arphrdNone     = 0xfffe
)

// Link types (ifi_type, ARPHRD_*).
const (
	LinkTypeEthernet = arphrdEther
	LinkTypePPP      = arphrdPPP
	LinkTypeLoopback = arphrdLoopback
)

// Link flags (ifi_flags, IFF_*).
const (
	LinkFlagLoopback     = iffLoopback
	LinkFlagPointToPoint = iffPointopoint
)

// linkTypeNames names the link types for logs.
var linkTypeNames = map[uint16]string{
	arphrdEther:    "ARPHRD_ETHER",
	arphrdPPP:      "ARPHRD_PPP",
	arphrdRawIP:    "ARPHRD_RAWIP",
	arphrdTunnel:   "ARPHRD_TUNNEL",
	arphrdTunnel6:  "ARPHRD_TUNNEL6",
	arphrdLoopback: "ARPHRD_LOOPBACK",
	arphrdSit:      "ARPHRD_SIT",
	arphrdIPGRE:    "ARPHRD_IPGRE",
	arphrdNone:     "ARPHRD_NONE",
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
	b := appendHeader(nil, ifinfomsgLen, rtmGetLink, nlmFRequest, seq)
	b = append(b, 0, 0, 0, 0) // ifi_family, pad, ifi_type
	b = binary.NativeEndian.AppendUint32(b, uint32(int32(index)))
	return append(b, make([]byte, 8)...) // ifi_flags, ifi_change
}

// parseLink decodes data, the payload of an RTM_NEWLINK message.
func parseLink(data []byte) (LinkMessage, error) {
	if len(data) < ifinfomsgLen {
		return LinkMessage{}, errors.New("netlink: short link message")
	}
	l := LinkMessage{
		Type:  binary.NativeEndian.Uint16(data[2:4]),
		Index: int(int32(binary.NativeEndian.Uint32(data[4:8]))),
		Flags: binary.NativeEndian.Uint32(data[8:12]),
	}
	var nestedErr error
	err := walkAttrs(data[ifinfomsgLen:], func(typ uint16, val []byte) {
		switch typ {
		case iflaIfname:
			l.Name = parseString(val)
		case iflaLinkinfo:
			nestedErr = walkAttrs(val, func(typ uint16, val []byte) {
				if typ == iflaInfoKind {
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
	if len(reply) != 1 || reply[0].typ != rtmNewLink {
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
