package route

import "fmt"

// LinkKind is what kind of link an interface is. Callers decide only on
// physical and loopback links; LinkInfo.Detail tells the others apart for
// logs.
type LinkKind uint8

const (
	// LinkOther is a link that is neither physical nor loopback: a VPN,
	// tunnel or PPP link, or one the OS cannot tell.
	LinkOther LinkKind = iota
	// LinkPhysical is Ethernet, Wi-Fi, a cellular modem, or a bond,
	// bridge, VLAN or veth on top of them.
	LinkPhysical
	LinkLoopback
)

func (k LinkKind) String() string {
	switch k {
	case LinkPhysical:
		return "physical"
	case LinkLoopback:
		return "loopback"
	default:
		return "other"
	}
}

// LinkInfo describes the link of one interface.
type LinkInfo struct {
	Index int
	Name  string
	Kind  LinkKind
	// Detail is the OS evidence for Kind, for logs, such as
	// "kind=wireguard", "ARPHRD_PPP" or "IFT_OTHER p2p".
	Detail string
}

// describeLink returns the name of link with its detail, such as
// "wg0 (kind=wireguard)".
func describeLink(link LinkInfo) string {
	name := link.Name
	if name == "" {
		name = fmt.Sprintf("#%d", link.Index)
	}
	if link.Detail == "" {
		return name
	}
	return name + " (" + link.Detail + ")"
}
