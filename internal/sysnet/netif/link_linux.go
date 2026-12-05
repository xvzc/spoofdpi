package netif

import (
	"fmt"

	"github.com/xvzc/spoofdpi/internal/sysnet/netlink"
)

// Link returns the link of the interface with index, read with
// RTM_GETLINK.
func Link(index int) (LinkInfo, error) {
	l, err := netlink.GetLink(index)
	if err != nil {
		return LinkInfo{}, fmt.Errorf("link %d: %w", index, err)
	}
	return linuxLinkInfo(l), nil
}
