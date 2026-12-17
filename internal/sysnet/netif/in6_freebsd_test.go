//go:build freebsd && (amd64 || arm64 || riscv64)

package netif

import (
	"testing"
	"unsafe"

	"github.com/stretchr/testify/assert"
)

// The C values come from <netinet6/in6_var.h> of FreeBSD 15.0, the same on
// amd64, arm64 and riscv64: struct in6_ifreq is 288 bytes, and struct
// in6_aliasreq is 136 bytes with ifra_lifetime at 104 and an int ifra_vhid
// at 128.
var (
	_ [288]byte = [unsafe.Sizeof(in6IfreqAddr{})]byte{}
	_ [136]byte = [unsafe.Sizeof(in6Aliasreq{})]byte{}
	_ [104]byte = [unsafe.Offsetof(in6Aliasreq{}.Lifetime)]byte{}
	_ [128]byte = [unsafe.Offsetof(in6Aliasreq{}.Vhid)]byte{}
)

func TestIn6Layout(t *testing.T) {
	assertLayout(t, []layoutCase{
		{"in6IfreqAddr size", unsafe.Sizeof(in6IfreqAddr{}), 288},
		{"in6IfreqAddr.Addr offset", unsafe.Offsetof(in6IfreqAddr{}.Addr), 16},
		{"in6Aliasreq size", unsafe.Sizeof(in6Aliasreq{}), 136},
		{"in6Aliasreq.Addr offset", unsafe.Offsetof(in6Aliasreq{}.Addr), 16},
		{"in6Aliasreq.Dstaddr offset", unsafe.Offsetof(in6Aliasreq{}.Dstaddr), 44},
		{"in6Aliasreq.Prefixmask offset", unsafe.Offsetof(in6Aliasreq{}.Prefixmask), 72},
		{"in6Aliasreq.Flags offset", unsafe.Offsetof(in6Aliasreq{}.Flags), 100},
		{"in6Aliasreq.Lifetime offset", unsafe.Offsetof(in6Aliasreq{}.Lifetime), 104},
		{"in6Aliasreq.Vhid offset", unsafe.Offsetof(in6Aliasreq{}.Vhid), 128},
		{"in6Addrlifetime size", unsafe.Sizeof(in6Addrlifetime{}), 24},
		{"in6Addrlifetime.Vltime offset", unsafe.Offsetof(in6Addrlifetime{}.Vltime), 16},
		{"in6Addrlifetime.Pltime offset", unsafe.Offsetof(in6Addrlifetime{}.Pltime), 20},
		{"SIOCAIFADDR_IN6", ioctlArgSize(siocAIFADDRIn6), unsafe.Sizeof(in6Aliasreq{})},
		{"SIOCDIFADDR_IN6", ioctlArgSize(siocDIFADDRIn6), unsafe.Sizeof(in6IfreqAddr{})},
	})
}

// TestSIOCAIFADDRIn6 checks the command against _IOW('i', 27, struct
// in6_aliasreq) of <netinet6/in6_var.h>.
func TestSIOCAIFADDRIn6(t *testing.T) {
	const iocIn = 0x80000000
	want := uint(iocIn | unsafe.Sizeof(in6Aliasreq{})<<16 | 'i'<<8 | 27)

	assert.Equal(t, want, uint(siocAIFADDRIn6))
}
