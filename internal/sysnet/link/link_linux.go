package link

import (
	"fmt"

	"github.com/xvzc/spoofdpi/internal/sysnet/netlink"
)

// Lookup returns the link of the interface with index, read with
// RTM_GETLINK.
func Lookup(index int) (Info, error) {
	l, err := netlink.GetLink(index)
	if err != nil {
		return Info{}, fmt.Errorf("link %d: %w", index, err)
	}
	return linuxLinkInfo(l), nil
}
