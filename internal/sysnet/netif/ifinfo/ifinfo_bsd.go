//go:build darwin || freebsd

package ifinfo

import (
	"fmt"

	xroute "golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// lookup returns the link of the interface with index, read from the
// interface list of the routing sysctl.
func lookup(index int) (Interface, error) {
	rib, err := xroute.FetchRIB(unix.AF_UNSPEC, xroute.RIBTypeInterface, index)
	if err != nil {
		return Interface{}, fmt.Errorf("link %d: %w", index, err)
	}
	msgs, err := xroute.ParseRIB(xroute.RIBTypeInterface, rib)
	if err != nil {
		return Interface{}, fmt.Errorf("link %d: parse interface list: %w", index, err)
	}
	for _, msg := range msgs {
		m, ok := msg.(*xroute.InterfaceMessage)
		if !ok || m.Index != index {
			continue
		}
		ifType := -1
		for _, sys := range m.Sys() {
			if mx, ok := sys.(*xroute.InterfaceMetrics); ok {
				ifType = mx.Type
			}
		}
		return bsdLinkInfo(index, m.Name, m.Flags, ifType), nil
	}
	return Interface{}, fmt.Errorf("link %d: no such interface", index)
}

// bsdLinkInfo returns the link of an interface from its interface flags
// and its type (if_data.ifi_type), or -1 when the type is unknown.
func bsdLinkInfo(index int, name string, flags, ifType int) Interface {
	p2p := flags&unix.IFF_POINTOPOINT != 0
	kind := bsdLinkKind(ifType)
	if flags&unix.IFF_LOOPBACK != 0 {
		kind = Loopback
	}
	detail := bsdLinkTypeName(ifType)
	if p2p {
		detail += " p2p"
	}
	return Interface{Index: index, Name: name, Kind: kind, Detail: detail}
}

// bsdLinkTypeName returns the name of the interface type ifType for logs.
func bsdLinkTypeName(ifType int) string {
	if name, ok := bsdLinkTypeNames[ifType]; ok {
		return name
	}
	if ifType < 0 {
		return "IFT_?"
	}
	return fmt.Sprintf("IFT_%#x", ifType)
}
