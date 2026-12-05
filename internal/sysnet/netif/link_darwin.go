package netif

import "golang.org/x/sys/unix"

// bsdLinkKind returns the kind of a darwin interface of type ifType.
func bsdLinkKind(ifType int) LinkKind {
	switch ifType {
	case unix.IFT_ETHER, unix.IFT_CELLULAR, unix.IFT_BRIDGE, unix.IFT_L2VLAN,
		unix.IFT_IEEE8023ADLAG:
		return LinkPhysical
	case unix.IFT_LOOP:
		return LinkLoopback
	}
	return LinkOther
}

// bsdLinkTypeNames names the interface types of bsdLinkKind for logs.
var bsdLinkTypeNames = map[int]string{
	unix.IFT_ETHER:         "IFT_ETHER",
	unix.IFT_CELLULAR:      "IFT_CELLULAR",
	unix.IFT_BRIDGE:        "IFT_BRIDGE",
	unix.IFT_L2VLAN:        "IFT_L2VLAN",
	unix.IFT_IEEE8023ADLAG: "IFT_IEEE8023ADLAG",
	unix.IFT_OTHER:         "IFT_OTHER",
	unix.IFT_PPP:           "IFT_PPP",
	unix.IFT_GIF:           "IFT_GIF",
	unix.IFT_STF:           "IFT_STF",
	unix.IFT_LOOP:          "IFT_LOOP",
}
