package netif

import (
	"net/netip"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/testutil"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"
)

// The C values come from <net/if.h> and <netinet/in_var.h> of the macOS
// SDK, the same on amd64 and arm64: struct ifreq is 32 bytes with a short
// ifr_flags, and struct in_aliasreq has no ifra_vhid. The IPv6 ones come
// from <netinet6/in6_var.h>: struct in6_ifreq is 288 bytes, and struct
// in6_aliasreq, which has no ifra_vhid either, is 128 bytes with
// ifra_lifetime at 104.
//
// The same checks as constant expressions make a wrong layout fail to
// compile, so cross-compiling the tests with go vet checks every GOARCH.
var (
	_ [32]byte  = [unsafe.Sizeof(ifreqFlags{})]byte{}
	_ [32]byte  = [unsafe.Sizeof(ifreqAddr{})]byte{}
	_ [64]byte  = [unsafe.Sizeof(inAliasreq{})]byte{}
	_ [16]byte  = [unsafe.Offsetof(ifreqFlags{}.Flags)]byte{}
	_ [48]byte  = [unsafe.Offsetof(inAliasreq{}.Mask)]byte{}
	_ [288]byte = [unsafe.Sizeof(in6IfreqAddr{})]byte{}
	_ [128]byte = [unsafe.Sizeof(in6Aliasreq{})]byte{}
	_ [104]byte = [unsafe.Offsetof(in6Aliasreq{}.Lifetime)]byte{}
)

func TestLayout(t *testing.T) {
	assertLayout(t, []layoutCase{
		{"ifreqFlags size", unsafe.Sizeof(ifreqFlags{}), 32},
		{"ifreqFlags.Flags offset", unsafe.Offsetof(ifreqFlags{}.Flags), 16},
		{"ifreqAddr size", unsafe.Sizeof(ifreqAddr{}), 32},
		{"ifreqAddr.Addr offset", unsafe.Offsetof(ifreqAddr{}.Addr), 16},
		{"inAliasreq size", unsafe.Sizeof(inAliasreq{}), 64},
		{"inAliasreq.Addr offset", unsafe.Offsetof(inAliasreq{}.Addr), 16},
		{"inAliasreq.Dstaddr offset", unsafe.Offsetof(inAliasreq{}.Dstaddr), 32},
		{"inAliasreq.Mask offset", unsafe.Offsetof(inAliasreq{}.Mask), 48},
		{"in6IfreqAddr size", unsafe.Sizeof(in6IfreqAddr{}), 288},
		{"in6IfreqAddr.Addr offset", unsafe.Offsetof(in6IfreqAddr{}.Addr), 16},
		{"in6Aliasreq size", unsafe.Sizeof(in6Aliasreq{}), 128},
		{"in6Aliasreq.Addr offset", unsafe.Offsetof(in6Aliasreq{}.Addr), 16},
		{"in6Aliasreq.Dstaddr offset", unsafe.Offsetof(in6Aliasreq{}.Dstaddr), 44},
		{"in6Aliasreq.Prefixmask offset", unsafe.Offsetof(in6Aliasreq{}.Prefixmask), 72},
		{"in6Aliasreq.Flags offset", unsafe.Offsetof(in6Aliasreq{}.Flags), 100},
		{"in6Aliasreq.Lifetime offset", unsafe.Offsetof(in6Aliasreq{}.Lifetime), 104},
		{"in6Addrlifetime size", unsafe.Sizeof(in6Addrlifetime{}), 24},
		{"in6Addrlifetime.Vltime offset", unsafe.Offsetof(in6Addrlifetime{}.Vltime), 16},
		{"in6Addrlifetime.Pltime offset", unsafe.Offsetof(in6Addrlifetime{}.Pltime), 20},
		{"SIOCAIFADDR", ioctlArgSize(siocAIFADDR), unsafe.Sizeof(inAliasreq{})},
		{"SIOCDIFADDR", ioctlArgSize(unix.SIOCDIFADDR), unsafe.Sizeof(ifreqAddr{})},
		{"SIOCAIFADDR_IN6", ioctlArgSize(siocAIFADDRIn6), unsafe.Sizeof(in6Aliasreq{})},
		{"SIOCDIFADDR_IN6", ioctlArgSize(siocDIFADDRIn6), unsafe.Sizeof(in6IfreqAddr{})},
		{"SIOCGIFFLAGS", ioctlArgSize(unix.SIOCGIFFLAGS), unsafe.Sizeof(ifreqFlags{})},
		{"SIOCSIFFLAGS", ioctlArgSize(unix.SIOCSIFFLAGS), unsafe.Sizeof(ifreqFlags{})},
	})
}

// TestSIOCAIFADDRIn6 checks the command against _IOW('i', 26, struct
// in6_aliasreq) of <netinet6/in6_var.h>.
func TestSIOCAIFADDRIn6(t *testing.T) {
	const iocIn = 0x80000000
	want := uint(iocIn | unsafe.Sizeof(in6Aliasreq{})<<16 | 'i'<<8 | 26)

	assert.Equal(t, want, uint(siocAIFADDRIn6))
}

func TestIfreqFlags(t *testing.T) {
	var r ifreqFlags

	assert.NoError(t, r.setFlags(0x8863))
	assert.Equal(t, uint16(0x8863), r.Flags)
	assert.Equal(t, uint32(0x8863), r.flags())
	assert.Error(t, r.setFlags(0x10000))
}

// testDst is the other end of the utun, next to testLocal.
var testDst = netip.MustParseAddr("198.51.100.2")

// TestUTUN_RequireRoot configures a new utun as TUN mode does, with a
// point-to-point address and the interface up, and undoes it. The utun
// goes away with its descriptor, so the cleanup only closes the device.
func TestUTUN_RequireRoot(t *testing.T) {
	testutil.RequireRoot(t)
	dev, err := tun.CreateTUN("utun", 1500)
	require.NoError(t, err)
	t.Cleanup(func() { _ = dev.Close() })
	name, err := dev.Name()
	require.NoError(t, err)

	require.NoError(t, AddAddress(Address{Name: name, Local: testLocal, Peer: testDst}))
	require.NoError(t, SetUp(name))
	assert.Contains(t, interfacePrefixes(t, name), testLocal)
	assert.True(t, interfaceUp(t, name))
	flags, err := Flags(name)
	require.NoError(t, err)
	assert.NotZero(t, flags&unix.IFF_POINTOPOINT)

	addr := Address{Name: name, Local: testLocal}
	require.NoError(t, DeleteAddress(addr))
	assert.NotContains(t, interfacePrefixes(t, name), testLocal)
	assert.ErrorIs(t, DeleteAddress(addr), unix.EADDRNOTAVAIL)

	require.NoError(t, SetDown(name))
	assert.False(t, interfaceUp(t, name))
}

// TestUTUN_Addr6_RequireRoot adds the IPv6 address of TUN mode to a new
// utun and deletes it. darwin skips duplicate address detection for it, so
// the address is never tentative.
func TestUTUN_Addr6_RequireRoot(t *testing.T) {
	testutil.RequireRoot(t)
	dev, err := tun.CreateTUN("utun", 1500)
	require.NoError(t, err)
	t.Cleanup(func() { _ = dev.Close() })
	name, err := dev.Name()
	require.NoError(t, err)

	addr := Address{Name: name, Local: testLocal6}
	require.NoError(t, AddAddress(addr))
	line := ifconfigInet6(t, name, testLocal6.Addr())
	require.NotEmpty(t, line)
	assert.Contains(t, line, "prefixlen 128")
	assert.NotContains(t, line, "tentative")

	require.NoError(t, DeleteAddress(addr))
	assert.Empty(t, ifconfigInet6(t, name, testLocal6.Addr()))
	assert.ErrorIs(t, DeleteAddress(addr), unix.EADDRNOTAVAIL)
}
