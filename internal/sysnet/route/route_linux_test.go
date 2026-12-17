package route

import (
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/sysnet/netlink"
)

// The Linux address families, which the netlink tests build messages of.
var (
	linuxAFInet  = netlink.AddressFamily(netutil.FamilyV4)
	linuxAFInet6 = netlink.AddressFamily(netutil.FamilyV6)
)
