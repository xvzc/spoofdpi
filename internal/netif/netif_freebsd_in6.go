//go:build freebsd && (amd64 || arm64 || riscv64)

package netif

import "golang.org/x/sys/unix"

// siocAIFADDRIn6 is SIOCAIFADDR_IN6 of <netinet6/in6_var.h>, _IOW('i', 27,
// struct in6_aliasreq). _IOW('i', 26, ...) is OSIOCAIFADDR_IN6, the form
// without ifra_vhid that the kernel keeps for compatibility.
const siocAIFADDRIn6 = 0x8088691b

// in6Aliasreq is struct in6_aliasreq of <netinet6/in6_var.h>.
type in6Aliasreq struct {
	Name       [unix.IFNAMSIZ]byte
	Addr       unix.RawSockaddrInet6
	Dstaddr    unix.RawSockaddrInet6
	Prefixmask unix.RawSockaddrInet6
	Flags      int32
	Lifetime   in6Addrlifetime
	Vhid       int32
}
