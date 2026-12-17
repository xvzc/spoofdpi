package route

import (
	"net/netip"

	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/sysnet/netlink"
)

// The Linux address families, which the netlink tests build messages of.
var (
	linuxAFInet  = netlink.AddressFamily(netutil.FamilyV4)
	linuxAFInet6 = netlink.AddressFamily(netutil.FamilyV6)
)

// Test destinations stand for "the internet" in the tests that compare
// lookups with the OS's tools. They are copies of the probe destinations
// of the egress package, which these tests cannot import.
var (
	testDstV4 = netip.MustParseAddr("192.0.2.1")
	testDstV6 = netip.MustParseAddr("2001:4860:4860::8888")
)

// liveDstsV4 are IPv4 destinations whose route prefix the tests compare
// with the OS's tools: testDstV4, and the first two hosts of the ranges
// that tunroute picks the TUN's subnet from.
var liveDstsV4 = []netip.Addr{
	testDstV4,
	netip.MustParseAddr("10.0.0.1"),
	netip.MustParseAddr("10.0.0.2"),
	netip.MustParseAddr("172.16.0.1"),
	netip.MustParseAddr("172.16.0.2"),
	netip.MustParseAddr("192.168.0.1"),
	netip.MustParseAddr("192.168.0.2"),
	netip.MustParseAddr("198.18.0.1"),
	netip.MustParseAddr("198.18.0.2"),
}

// testDst returns the test destination of fam.
func testDst(fam netutil.Family) netip.Addr {
	if fam == netutil.FamilyV6 {
		return testDstV6
	}
	return testDstV4
}
