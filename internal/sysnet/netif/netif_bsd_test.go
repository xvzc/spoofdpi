//go:build darwin || freebsd

package netif

import (
	"errors"
	"net"
	"net/netip"
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// ioctlArgSize returns the argument size that the ioctl request req
// encodes, IOCPARM_LEN of <sys/ioccom.h>.
func ioctlArgSize(req uint) uintptr {
	return uintptr(req>>16) & 0x1fff
}

// layoutCase compares a size or an offset with its C value.
type layoutCase struct {
	name string
	got  uintptr
	want uintptr
}

func assertLayout(t *testing.T, tcs []layoutCase) {
	t.Helper()
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, tc.got)
		})
	}
}

func TestInterfaceName(t *testing.T) {
	tcs := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{name: "short", input: "utun3"},
		{name: "longest", input: "tun-spoofdpi-15"},
		{name: "empty", input: "", wantErr: true},
		{name: "too long", input: "tun-spoofdpi-016", wantErr: true},
		{name: "NUL", input: "lo\x000", wantErr: true},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			got, err := interfaceName(tc.input)
			if tc.wantErr {
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.input, unix.ByteSliceToString(got[:]))
			assert.Zero(t, got[unix.IFNAMSIZ-1])
		})
	}
}

func TestNetmask4(t *testing.T) {
	tcs := []struct {
		bits int
		want string
	}{
		{bits: 0, want: "0.0.0.0"},
		{bits: 8, want: "255.0.0.0"},
		{bits: 30, want: "255.255.255.252"},
		{bits: 32, want: "255.255.255.255"},
	}

	for _, tc := range tcs {
		t.Run(tc.want, func(t *testing.T) {
			assert.Equal(t, netip.MustParseAddr(tc.want), netmask4(tc.bits))
		})
	}
}

func TestSockaddrInet4(t *testing.T) {
	sa := sockaddrInet4(netip.MustParseAddr("198.51.100.1"))

	assert.Equal(t, unix.RawSockaddrInet4{
		Len:    16,
		Family: unix.AF_INET,
		Addr:   [4]byte{198, 51, 100, 1},
	}, sa)
}

// TestAddresses_RejectInvalidInput checks the input checks that run before
// any ioctl, so they need neither root nor the interface. The error must
// not wrap an errno: one would mean the input reached the kernel.
func TestAddresses_RejectInvalidInput(t *testing.T) {
	v4 := netip.MustParsePrefix("198.51.100.1/30")
	v6 := netip.MustParsePrefix("fd53:7064::1/128")

	tcs := []struct {
		name string
		call func() error
	}{
		{
			name: "add zero prefix",
			call: func() error { return AddAddress(Address{Name: "lo0"}) },
		},
		{
			name: "add IPv6 peer of IPv4 address",
			call: func() error {
				return AddAddress(Address{
					Name: "lo0", Local: v4, Peer: netip.MustParseAddr("2001:db8::2"),
				})
			},
		},
		{
			name: "add peer of IPv6 address",
			call: func() error {
				return AddAddress(Address{
					Name: "lo0", Local: v6, Peer: netip.MustParseAddr("fd53:7064::2"),
				})
			},
		},
		{
			name: "add IPv4 bad name",
			call: func() error { return AddAddress(Address{Local: v4}) },
		},
		{
			name: "add IPv6 bad name",
			call: func() error { return AddAddress(Address{Local: v6}) },
		},
		{
			name: "add IPv4-mapped prefix",
			call: func() error {
				return AddAddress(Address{
					Name: "lo0", Local: netip.MustParsePrefix("::ffff:198.51.100.1/128"),
				})
			},
		},
		{
			name: "add link-local address",
			call: func() error {
				return AddAddress(
					Address{Name: "lo0", Local: netip.MustParsePrefix("fe80::1/128")},
				)
			},
		},
		{
			name: "add multicast address",
			call: func() error {
				return AddAddress(
					Address{Name: "lo0", Local: netip.MustParsePrefix("ff02::1/128")},
				)
			},
		},
		{
			name: "delete zero prefix",
			call: func() error { return DeleteAddress(Address{Name: "lo0"}) },
		},
		{
			name: "delete IPv4-mapped prefix",
			call: func() error {
				return DeleteAddress(Address{
					Name: "lo0", Local: netip.MustParsePrefix("::ffff:198.51.100.1/128"),
				})
			},
		},
		{
			name: "delete IPv4 bad name",
			call: func() error { return DeleteAddress(Address{Local: v4}) },
		},
		{
			name: "delete IPv6 bad name",
			call: func() error { return DeleteAddress(Address{Local: v6}) },
		},
		{
			name: "deleteAddress6 zoned address",
			call: func() error {
				return deleteAddress6("lo0", netip.MustParseAddr("fd53:7064::1%lo0"))
			},
		},
		{
			name: "delete link-local address",
			call: func() error {
				return DeleteAddress(
					Address{Name: "lo0", Local: netip.MustParsePrefix("fe80::1/128")},
				)
			},
		},
		{
			name: "addAddress4 IPv6 prefix",
			call: func() error {
				return addAddress4("lo0", netip.MustParsePrefix("2001:db8::1/64"), netip.Addr{})
			},
		},
		{
			name: "deleteAddress4 IPv6 address",
			call: func() error { return deleteAddress4("lo0", netip.MustParseAddr("2001:db8::1")) },
		},
		{
			name: "addAddress6 IPv4 prefix",
			call: func() error { return addAddress6("lo0", v4) },
		},
		{
			name: "deleteAddress6 IPv4 address",
			call: func() error { return deleteAddress6("lo0", v4.Addr()) },
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.call()
			require.Error(t, err)
			var errno unix.Errno
			assert.False(t, errors.As(err, &errno), "kernel error %v", errno)
		})
	}
}

// testLocal is in TEST-NET-2 (RFC 5737), which no host routes.
var testLocal = netip.MustParsePrefix("198.51.100.1/30")

// testLocal6 is the unique local address that TUN mode puts on its
// interface.
var testLocal6 = netip.MustParsePrefix("fd53:7064::1/128")

// ifconfigInet6 returns the line of `ifconfig name` that shows the IPv6
// address addr with its flags, such as tentative, or "" when there is none.
func ifconfigInet6(t *testing.T, name string, addr netip.Addr) string {
	t.Helper()
	out, err := exec.Command("/sbin/ifconfig", name).Output()
	require.NoError(t, err)

	for line := range strings.Lines(string(out)) {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "inet6" {
			continue
		}
		shown, _, _ := strings.Cut(fields[1], "%")
		if shown == addr.String() {
			return strings.TrimSpace(line)
		}
	}
	return ""
}

// interfacePrefixes returns the IPv4 addresses of the interface name with
// their netmasks, as the standard library reads them.
func interfacePrefixes(t *testing.T, name string) []netip.Prefix {
	t.Helper()
	iface, err := net.InterfaceByName(name)
	require.NoError(t, err)
	addrs, err := iface.Addrs()
	require.NoError(t, err)

	var prefixes []netip.Prefix
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok || ipNet.IP.To4() == nil {
			continue
		}
		addr, _ := netip.AddrFromSlice(ipNet.IP.To4())
		ones, _ := ipNet.Mask.Size()
		prefixes = append(prefixes, netip.PrefixFrom(addr, ones))
	}
	return prefixes
}

// interfaceUp reports whether the standard library sees name as up.
func interfaceUp(t *testing.T, name string) bool {
	t.Helper()
	iface, err := net.InterfaceByName(name)
	require.NoError(t, err)
	return iface.Flags&net.FlagUp != 0
}

func TestFlags_Loopback(t *testing.T) {
	flags, err := Flags("lo0")
	require.NoError(t, err)

	assert.NotZero(t, flags&unix.IFF_UP)
	assert.NotZero(t, flags&unix.IFF_LOOPBACK)
}

func TestFlags_NoSuchInterface(t *testing.T) {
	_, err := Flags("spoofdpi-none0")

	assert.ErrorIs(t, err, unix.ENXIO)
}
