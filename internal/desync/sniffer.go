package desync

import (
	"errors"
	"net"
	"strconv"

	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/packetio/capture"
)

// joinAddrPort formats ip and port as ip:port, or [ip]:port for IPv6.
func joinAddrPort(ip net.IP, port uint16) string {
	return net.JoinHostPort(ip.String(), strconv.Itoa(int(port)))
}

// startCapture starts, with start, the capture of e's families on live,
// the capture handle opened on e, and returns the families it captures.
// err says why the other families of e are not captured; it is nil only
// when all of them are. start must fail without capturing and leave live
// open, as the starts of capture.Live do.
//
// When the capture of both families does not start, and required, the
// family of the network's own egress, is IPv4, the capture of IPv4 alone
// is started on the same live, as a filter of both families can fail
// where one of IPv4 alone works. A link type the capture filter does not
// support fails every family alike, so it is not retried.
//
// The live capture is closed unless a capture starts on it.
func startCapture(
	e EgressIface,
	required netutil.Family,
	live interface{ Close() },
	start func(fams netutil.FamilySet) error,
) (captured netutil.FamilySet, err error) {
	err = start(e.Fams)
	if err == nil {
		return e.Fams, nil
	}
	ipv4 := netutil.NewFamilySet(netutil.FamilyV4)
	both := netutil.NewFamilySet(netutil.FamilyV4, netutil.FamilyV6)
	if required == netutil.FamilyV4 && e.Fams == both &&
		!errors.Is(err, capture.ErrUnsupportedLinkType) {
		ipv4Err := start(ipv4)
		if ipv4Err == nil {
			return ipv4, err
		}
		err = ipv4Err
	}
	live.Close()
	return 0, err
}
