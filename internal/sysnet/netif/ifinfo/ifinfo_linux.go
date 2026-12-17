package ifinfo

import (
	"fmt"

	"github.com/xvzc/spoofdpi/internal/sysnet/netlink"
)

// Lookup returns the link of the interface with index, read with
// RTM_GETLINK.
func Lookup(index int) (Interface, error) {
	l, err := netlink.GetLink(index)
	if err != nil {
		return Interface{}, fmt.Errorf("link %d: %w", index, err)
	}
	return linuxLinkInfo(l), nil
}
