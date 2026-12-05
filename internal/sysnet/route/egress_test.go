package route

import "testing"

func TestIPv6Egress(t *testing.T) {
	// Whether the host has IPv6 egress depends on where the test runs; the
	// probe must only complete without panicking.
	_ = IPv6Egress()
}
