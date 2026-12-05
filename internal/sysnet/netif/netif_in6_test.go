//go:build darwin || (freebsd && (amd64 || arm64 || riscv64))

package netif

import (
	"net/netip"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"
)

func TestNetmask6(t *testing.T) {
	tcs := []struct {
		bits int
		want string
	}{
		{bits: 0, want: "::"},
		{bits: 7, want: "fe00::"},
		{bits: 64, want: "ffff:ffff:ffff:ffff::"},
		{bits: 127, want: "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe"},
		{bits: 128, want: "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"},
	}

	for _, tc := range tcs {
		t.Run(tc.want, func(t *testing.T) {
			assert.Equal(t, netip.MustParseAddr(tc.want), netmask6(tc.bits))
		})
	}
}

func TestSockaddrInet6(t *testing.T) {
	sa := sockaddrInet6(netip.MustParseAddr("fd53:7064::1"))

	assert.Equal(t, unix.RawSockaddrInet6{
		Len:    28,
		Family: unix.AF_INET6,
		Addr:   [16]byte{0xfd, 0x53, 0x70, 0x64, 15: 1},
	}, sa)
}

// TestSIOCDIFADDRIn6 checks the command against _IOW('i', 25, struct
// in6_ifreq) of <netinet6/in6_var.h>.
func TestSIOCDIFADDRIn6(t *testing.T) {
	const iocIn = 0x80000000
	want := uint(iocIn | unsafe.Sizeof(in6IfreqAddr{})<<16 | 'i'<<8 | 25)

	assert.Equal(t, want, uint(siocDIFADDRIn6))
}
