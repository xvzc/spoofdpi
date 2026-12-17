package route

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/sysnet/internal/rtsock/rtsocktest"
	"golang.org/x/sys/unix"
)

// TestKernelRouteFromReply_FreeBSDKernelForm parses a hand-written RTM_GET
// reply in the FreeBSD amd64 kernel form: a 152-byte rt_msghdr and
// addresses rounded up to 8 bytes, with a zero-length netmask.
func TestKernelRouteFromReply_FreeBSDKernelForm(t *testing.T) {
	body := []byte{
		// RTAX_DST: 0.0.0.0
		0x10, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
		// RTAX_GATEWAY: 192.168.1.1
		0x10, 0x02, 0, 0, 192, 168, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0,
		// RTAX_NETMASK: zero-length sockaddr in 8 bytes
		0, 0, 0, 0, 0, 0, 0, 0,
		// RTAX_IFP: sockaddr_dl "em0" with a MAC, 17 bytes, padded to 24
		0x11, 0x12, 1, 0, 0x06, 3, 6, 0, 'e', 'm', '0',
		0x02, 0, 0, 0, 0, 0x01, 0, 0, 0, 0, 0, 0, 0,
		// RTAX_IFA: 192.168.1.11
		0x10, 0x02, 0, 0, 192, 168, 1, 11, 0, 0, 0, 0, 0, 0, 0, 0,
	}
	addrs := unix.RTA_DST | unix.RTA_GATEWAY | unix.RTA_NETMASK |
		unix.RTA_IFP | unix.RTA_IFA
	b := rtsocktest.KernelMessage(0x98, unix.RTF_UP|unix.RTF_GATEWAY, 1, addrs, body)

	assert.Equal(t, kernelRoute{
		ifIndex: 1,
		gateway: netip.MustParseAddr("192.168.1.1"),
		src:     netip.MustParseAddr("192.168.1.11"),
	}, kernelRouteFromBytes(t, b, "192.0.2.1"))
}

// TestPrefixFromReply_FreeBSDKernelForm reads netmasks in the compact form
// the FreeBSD amd64 kernel writes them in, after a 152-byte rt_msghdr and
// with addresses rounded up to 8 bytes: cut after their last non-zero
// byte, and the default route's as a zero-length sockaddr.
func TestPrefixFromReply_FreeBSDKernelForm(t *testing.T) {
	addrs := unix.RTA_DST | unix.RTA_GATEWAY | unix.RTA_NETMASK

	t.Run("short netmask", func(t *testing.T) {
		body := []byte{
			// RTAX_DST: 10.0.0.0
			0x10, 0x02, 0, 0, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
			// RTAX_GATEWAY: sockaddr_dl of index 20, 8 bytes
			0x08, 0x12, 20, 0, 0, 0, 0, 0,
			// RTAX_NETMASK: 255.0.0.0 in 5 bytes, padded to 8
			0x05, 0x00, 0, 0, 0xff, 0, 0, 0,
		}
		b := rtsocktest.KernelMessage(0x98, unix.RTF_UP|unix.RTF_STATIC, 20, addrs, body)
		got, err := prefixFromBytes(t, b, "10.1.2.1")
		require.NoError(t, err)
		assert.Equal(t, netip.MustParsePrefix("10.0.0.0/8"), got)
	})

	t.Run("zero-length default netmask", func(t *testing.T) {
		body := []byte{
			// RTAX_DST: 0.0.0.0
			0x10, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
			// RTAX_GATEWAY: 192.168.1.1
			0x10, 0x02, 0, 0, 192, 168, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0,
			// RTAX_NETMASK: zero-length sockaddr, padded to 8
			0, 0, 0, 0, 0, 0, 0, 0,
		}
		b := rtsocktest.KernelMessage(
			0x98, unix.RTF_UP|unix.RTF_GATEWAY|unix.RTF_STATIC, 4, addrs, body,
		)
		got, err := prefixFromBytes(t, b, "192.0.2.1")
		require.NoError(t, err)
		assert.Equal(t, netip.MustParsePrefix("0.0.0.0/0"), got)
	})
}
