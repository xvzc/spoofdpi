package netif

import (
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/sysnet/netlink"
	"github.com/xvzc/spoofdpi/internal/testutil"
)

func TestAddressString(t *testing.T) {
	assert.Equal(t, "10.200.0.1 peer 10.200.0.2/32 dev 7", Address{
		Index:        7,
		Local:        netip.MustParseAddr("10.200.0.1"),
		Peer:         netip.MustParseAddr("10.200.0.2"),
		PrefixLength: 32,
	}.String())
	assert.Equal(t, "192.0.2.1/24 dev 3", Address{
		Index:        3,
		Local:        netip.MustParseAddr("192.0.2.1"),
		PrefixLength: 24,
	}.String())
}

func TestNetlinkAddressMessage(t *testing.T) {
	assert.Equal(t, netlink.AddressMessage{
		Index:        7,
		Local:        netip.MustParseAddr("10.200.0.1"),
		Peer:         netip.MustParseAddr("10.200.0.2"),
		PrefixLength: 32,
	}, netlinkAddressMessage(Address{
		Index:        7,
		Local:        netip.MustParseAddr("10.200.0.1"),
		Peer:         netip.MustParseAddr("10.200.0.2"),
		PrefixLength: 32,
	}))
}

// testLinkName is a link name that nothing else is expected to use, the
// route tests' included. The tests refuse to run when it is taken.
const testLinkName = "spdnetif0"

// skipWithoutIPv6 skips the test when the host has no IPv6 or has it
// disabled.
func skipWithoutIPv6(t *testing.T) {
	t.Helper()
	b, err := os.ReadFile("/proc/sys/net/ipv6/conf/all/disable_ipv6")
	if err != nil {
		t.Skipf("no IPv6: %v", err)
	}
	if strings.TrimSpace(string(b)) == "1" {
		t.Skip("IPv6 is disabled")
	}
}

// addDummyLink creates a dummy link named testLinkName with ip and deletes
// it when the test ends. It skips the test when ip or the dummy driver is
// missing.
func addDummyLink(t *testing.T) *net.Interface {
	t.Helper()
	if _, err := net.InterfaceByName(testLinkName); err == nil {
		t.Fatalf("link %s exists", testLinkName)
	}
	bin, err := exec.LookPath("ip")
	if err != nil {
		t.Skip("ip not found")
	}
	out, err := exec.Command(bin, "link", "add", testLinkName, "type", "dummy").
		CombinedOutput()
	if err != nil {
		t.Skipf("ip link add %s type dummy: %v: %s", testLinkName, err, out)
	}
	t.Cleanup(func() {
		out, err := exec.Command(bin, "link", "del", testLinkName).CombinedOutput()
		if err != nil {
			t.Errorf("cleanup: ip link del %s: %v: %s", testLinkName, err, out)
		}
	})
	link, err := net.InterfaceByName(testLinkName)
	require.NoError(t, err)
	return link
}

// linkFlags returns the flags of the link with index.
func linkFlags(t *testing.T, index int) net.Flags {
	t.Helper()
	link, err := net.InterfaceByIndex(index)
	require.NoError(t, err)
	return link.Flags
}

// linkAddrs returns the addresses of the link with index.
func linkAddrs(t *testing.T, index int) []net.Addr {
	t.Helper()
	link, err := net.InterfaceByIndex(index)
	require.NoError(t, err)
	addrs, err := link.Addrs()
	require.NoError(t, err)
	return addrs
}

// linkHasAddr reports whether the link with index has addr.
func linkHasAddr(t *testing.T, index int, addr netip.Addr) bool {
	t.Helper()
	return slices.ContainsFunc(linkAddrs(t, index), func(a net.Addr) bool {
		ipnet, ok := a.(*net.IPNet)
		return ok && ipnet.IP.Equal(addr.AsSlice())
	})
}

// hasLinkLocalAddr reports whether the link with index has an IPv6
// link-local address.
func hasLinkLocalAddr(t *testing.T, index int) bool {
	t.Helper()
	return slices.ContainsFunc(linkAddrs(t, index), func(a net.Addr) bool {
		ipnet, ok := a.(*net.IPNet)
		return ok && ipnet.IP.To4() == nil && ipnet.IP.IsLinkLocalUnicast()
	})
}

// addrGenMode returns the IPv6 address generation mode of the link named
// testLinkName, as the kernel's per-link sysctl shows it.
func addrGenMode(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("/proc/sys/net/ipv6/conf/" + testLinkName + "/addr_gen_mode")
	require.NoError(t, err)
	return strings.TrimSpace(string(b))
}

// TestLinkAddress_RequireRoot sets a dummy link up, adds and deletes
// addresses on it, as TUN mode does on its TUN, and sets it down.
func TestLinkAddress_RequireRoot(t *testing.T) {
	testutil.RequireRoot(t)
	link := addDummyLink(t)

	require.NoError(t, SetUp(link.Index))
	assert.NotZero(t, linkFlags(t, link.Index)&net.FlagUp, "up")
	assert.ErrorIs(t, SetUp(1<<30), syscall.ENODEV, "a missing link")

	addresses := []struct {
		name string
		addr Address
	}{
		{
			name: "IPv4 with peer",
			addr: Address{
				Index:        link.Index,
				Local:        netip.MustParseAddr("192.0.2.1"),
				Peer:         netip.MustParseAddr("192.0.2.2"),
				PrefixLength: 32,
			},
		},
		{
			name: "IPv6 without peer",
			addr: Address{
				Index:        link.Index,
				Local:        netip.MustParseAddr("fd53:7064::1"),
				PrefixLength: 128,
			},
		},
	}
	for _, tc := range addresses {
		t.Run(tc.name, func(t *testing.T) {
			a := tc.addr
			if a.Local.Is6() {
				skipWithoutIPv6(t)
			}
			require.NoError(t, AddAddress(a))
			t.Cleanup(func() { _ = DeleteAddress(a) })
			require.ErrorIs(t, AddAddress(a), syscall.EEXIST)
			assert.True(t, linkHasAddr(t, link.Index, a.Local))

			require.NoError(t, DeleteAddress(a))
			assert.False(t, linkHasAddr(t, link.Index, a.Local), "left behind")
			assert.ErrorIs(t, DeleteAddress(a), syscall.EADDRNOTAVAIL, "a missing address")
		})
	}

	require.NoError(t, SetDown(link.Index))
	assert.Zero(t, linkFlags(t, link.Index)&net.FlagUp, "down")
	assert.ErrorIs(t, SetDown(1<<30), syscall.ENODEV, "a missing link")
}

// The dummy link gets carrier when it is set up, so the kernel makes its
// link-local address then unless the mode is none.
func TestSetIPv6AddressGenerationNone_RequireRoot(t *testing.T) {
	testutil.RequireRoot(t)
	skipWithoutIPv6(t)

	t.Run("control without the call", func(t *testing.T) {
		link := addDummyLink(t)
		require.NoError(t, SetUp(link.Index))
		assert.Eventually(t, func() bool { return hasLinkLocalAddr(t, link.Index) },
			3*time.Second, 50*time.Millisecond, "the kernel makes a link-local address")
	})

	t.Run("with the call", func(t *testing.T) {
		link := addDummyLink(t)
		assert.NotEqual(t, "1", addrGenMode(t), "mode before the call")

		require.NoError(t, SetIPv6AddressGenerationNone(link.Index))
		assert.Equal(t, "1", addrGenMode(t), "mode none after the call")

		require.NoError(t, SetUp(link.Index))
		assert.NotZero(t, linkFlags(t, link.Index)&net.FlagUp, "up")
		assert.Never(t, func() bool { return hasLinkLocalAddr(t, link.Index) },
			time.Second, 50*time.Millisecond, "no link-local address")

		assert.ErrorIs(t, SetIPv6AddressGenerationNone(1<<30), syscall.ENODEV,
			"a missing link")
	})
}
