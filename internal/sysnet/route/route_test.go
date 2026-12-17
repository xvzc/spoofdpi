package route

import (
	"net/netip"

	"github.com/xvzc/spoofdpi/internal/netutil"
)

// Test destinations stand for "the internet" in the tests that compare
// lookups with the OS's tools. They are copies of the probe destinations
// of the egress package, which these tests cannot import.
var (
	testDstV4 = netip.MustParseAddr("192.0.2.1")
	testDstV6 = netip.MustParseAddr("2001:4860:4860::8888")
)

// testDst returns the test destination of fam.
func testDst(fam netutil.Family) netip.Addr {
	if fam == netutil.FamilyV6 {
		return testDstV6
	}
	return testDstV4
}
