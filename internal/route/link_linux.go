package route

import (
	"fmt"

	"github.com/xvzc/spoofdpi/internal/route/netlink"
)

// linkInfo returns the link of the interface with index, read with
// RTM_GETLINK.
func linkInfo(index int) (LinkInfo, error) {
	l, err := netlink.GetLink(index)
	if err != nil {
		return LinkInfo{}, fmt.Errorf("link %d: %w", index, err)
	}
	return linuxLinkInfo(l), nil
}
