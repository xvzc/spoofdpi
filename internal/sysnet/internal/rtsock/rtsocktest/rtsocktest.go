//go:build darwin || freebsd

package rtsocktest

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/require"
	xroute "golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// Parse marshals msgs with x/net/route and parses them back as a routing
// socket read is parsed. RouteMessage.Marshal writes every address as a
// full-size sockaddr, not in the kernel's compact form; KernelMessage
// builds that form.
func Parse(t *testing.T, msgs ...*xroute.RouteMessage) []xroute.Message {
	t.Helper()
	var b []byte
	for _, m := range msgs {
		mb, err := m.Marshal()
		require.NoError(t, err)
		b = append(b, mb...)
	}
	parsed, err := xroute.ParseRIB(xroute.RIBTypeRoute, b)
	require.NoError(t, err)
	require.Len(t, parsed, len(msgs))
	return parsed
}

// KernelMessage builds an RTM_GET reply of pid 100 and seq 7 the way the
// kernel writes it: an rt_msghdr of headerLength bytes, whose fields up to
// rtm_seq darwin and FreeBSD lay out alike, followed by body, the
// addresses of the addrs bitmask in kernel form.
func KernelMessage(headerLength, flags, index, addrs int, body []byte) []byte {
	b := make([]byte, headerLength, headerLength+len(body))
	binary.NativeEndian.PutUint16(b[0:2], uint16(headerLength+len(body)))
	b[2] = unix.RTM_VERSION
	b[3] = unix.RTM_GET
	binary.NativeEndian.PutUint16(b[4:6], uint16(index))
	binary.NativeEndian.PutUint32(b[8:12], uint32(flags))
	binary.NativeEndian.PutUint32(b[12:16], uint32(addrs))
	binary.NativeEndian.PutUint32(b[16:20], 100)
	binary.NativeEndian.PutUint32(b[20:24], 7)
	return append(b, body...)
}

// Reply returns an RTM_GET reply of pid 100 and seq 7.
func Reply(flags, index int, addrs ...xroute.Addr) *xroute.RouteMessage {
	return &xroute.RouteMessage{
		Version: unix.RTM_VERSION,
		Type:    unix.RTM_GET,
		Flags:   flags,
		Index:   index,
		ID:      100,
		Seq:     7,
		Addrs:   addrs,
	}
}

// Addrs returns a routing socket address list from the addresses of dst,
// gateway, netmask, ifp and ifa, any of which may be nil.
func Addrs(dst, gateway, netmask, ifp, ifa xroute.Addr) []xroute.Addr {
	addrs := make([]xroute.Addr, unix.RTAX_IFA+1)
	addrs[unix.RTAX_DST] = dst
	addrs[unix.RTAX_GATEWAY] = gateway
	addrs[unix.RTAX_NETMASK] = netmask
	addrs[unix.RTAX_IFP] = ifp
	addrs[unix.RTAX_IFA] = ifa
	return addrs
}

// Inet4 returns the routing socket address of the IPv4 address s.
func Inet4(s string) *xroute.Inet4Addr {
	return &xroute.Inet4Addr{IP: netip.MustParseAddr(s).As4()}
}

// Inet6 returns the routing socket address of the IPv6 address s.
func Inet6(s string) *xroute.Inet6Addr {
	return &xroute.Inet6Addr{IP: netip.MustParseAddr(s).As16()}
}
