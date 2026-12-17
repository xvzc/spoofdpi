// Package link tells what kind of link an interface is: physical, loopback
// or other. Lookup reads it from the interface list of the routing sysctl on
// darwin and FreeBSD and with RTM_GETLINK on Linux; on other systems it
// reports every link as other.
package link

// Kind is what kind of link an interface is. Callers decide only on
// physical and loopback links; Info.Detail tells the others apart for
// logs.
type Kind uint8

const (
	// Other is a link that is neither physical nor loopback: a VPN,
	// tunnel or PPP link, or one the OS cannot tell.
	Other Kind = iota
	// Physical is Ethernet, Wi-Fi, a cellular modem, or a bond,
	// bridge, VLAN or veth on top of them.
	Physical
	Loopback
)

func (k Kind) String() string {
	switch k {
	case Physical:
		return "physical"
	case Loopback:
		return "loopback"
	default:
		return "other"
	}
}

// Info describes the link of one interface.
type Info struct {
	Index int
	Name  string
	Kind  Kind
	// Detail is the OS evidence for Kind, for logs, such as
	// "kind=wireguard", "ARPHRD_PPP" or "IFT_OTHER p2p".
	Detail string
}
