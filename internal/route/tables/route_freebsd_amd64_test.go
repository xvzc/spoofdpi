package tables

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/route/internal/rtsock/rtsocktest"
	xroute "golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// TestTableRoutes_FreeBSDKernelForm reads dump entries in the FreeBSD
// amd64 kernel form: a 152-byte rt_msghdr, addresses rounded up to 8
// bytes, and compact netmasks.
func TestTableRoutes_FreeBSDKernelForm(t *testing.T) {
	addrs := unix.RTA_DST | unix.RTA_GATEWAY | unix.RTA_NETMASK | unix.RTA_IFP

	// A tagged FIB default via gateway, as spoofdpi adds it.
	defFlags := unix.RTF_UP | unix.RTF_GATEWAY | unix.RTF_STATIC | unix.RTF_PROTO2
	def := rtsocktest.KernelMessage(0x98, defFlags, 1, addrs, []byte{
		// RTAX_DST: 0.0.0.0
		0x10, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
		// RTAX_GATEWAY: 192.168.1.1
		0x10, 0x02, 0, 0, 192, 168, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0,
		// RTAX_NETMASK: zero-length sockaddr in 8 bytes
		0, 0, 0, 0, 0, 0, 0, 0,
		// RTAX_IFP: sockaddr_dl "em0" with a MAC, 17 bytes, padded to 24
		0x11, 0x12, 1, 0, 0x06, 3, 6, 0, 'e', 'm', '0',
		0x02, 0, 0, 0, 0, 0x01, 0, 0, 0, 0, 0, 0, 0,
	})
	// A tagged FIB subnet route via the interface, as
	// `route add -net 192.168.1.0/24 -iface em0` adds it.
	netFlags := unix.RTF_UP | unix.RTF_STATIC | unix.RTF_PROTO2
	subnet := rtsocktest.KernelMessage(0x98, netFlags, 1, addrs, []byte{
		// RTAX_DST: 192.168.1.0
		0x10, 0x02, 0, 0, 192, 168, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0,
		// RTAX_GATEWAY: sockaddr_dl_short of index 1, 12 bytes, padded to 16
		0x0c, 0x12, 1, 0, 0x06, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
		// RTAX_NETMASK: 255.255.255.0 in 7 bytes, padded to 8
		0x07, 0x00, 0, 0, 0xff, 0xff, 0xff, 0,
		// RTAX_IFP: sockaddr_dl "em0" with a MAC, 17 bytes, padded to 24
		0x11, 0x12, 1, 0, 0x06, 3, 6, 0, 'e', 'm', '0',
		0x02, 0, 0, 0, 0, 0x01, 0, 0, 0, 0, 0, 0, 0,
	})

	msgs, err := xroute.ParseRIB(xroute.RIBTypeRoute, append(def, subnet...))
	require.NoError(t, err)
	assert.Equal(t, []TableRoute{
		{
			Dst:     netip.MustParsePrefix("0.0.0.0/0"),
			Gateway: netip.MustParseAddr("192.168.1.1"),
			Index:   1,
			IfName:  "em0",
			Flags:   defFlags,
		},
		{
			Dst:         netip.MustParsePrefix("192.168.1.0/24"),
			GatewayLink: 1,
			Index:       1,
			IfName:      "em0",
			Flags:       netFlags,
		},
	}, tableRoutes(msgs, netutil.FamilyV4, nil))
}

// TestMarshalRouteMessage_FreeBSDLinkLocalGateway checks the wire form of
// an add and a delete of ::/0 via fe80::1 on interface 3 on FreeBSD amd64:
// the gateway with sin6_scope_id 3 and bytes 2 and 3 of the address zero,
// and RTAX_IFP, the sockaddr_dl of index 3, after the netmask.
func TestMarshalRouteMessage_FreeBSDLinkLocalGateway(t *testing.T) {
	body := []byte{
		// RTAX_DST: ::, 28 bytes padded to 32
		0x1c, 0x1c, 0, 0, 0, 0, 0, 0,
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
		0, 0, 0, 0, 0, 0, 0, 0,
		// RTAX_GATEWAY: fe80::1 with sin6_scope_id 3, padded to 32
		0x1c, 0x1c, 0, 0, 0, 0, 0, 0,
		0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01,
		3, 0, 0, 0, 0, 0, 0, 0,
		// RTAX_NETMASK: ::, 28 bytes padded to 32
		0x1c, 0x1c, 0, 0, 0, 0, 0, 0,
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
		0, 0, 0, 0, 0, 0, 0, 0,
		// RTAX_IFP: sockaddr_dl of index 3
		0x08, 0x12, 3, 0, 0, 0, 0, 0,
	}
	r := TableRoute{
		Dst:          netip.MustParsePrefix("::/0"),
		Gateway:      netip.MustParseAddr("fe80::1"),
		GatewayScope: 3,
		Flags:        unix.RTF_PROTO2,
	}
	for _, typ := range []int{unix.RTM_ADD, unix.RTM_DELETE} {
		m, err := routeMessage(typ, r, linkGateway)
		require.NoError(t, err)
		b, err := marshalRouteMessage(m)
		require.NoError(t, err)

		require.Len(t, b, 0x98+len(body), "type %d", typ)
		assert.Equal(t, uint16(len(b)), binary.NativeEndian.Uint16(b[0:2]), "type %d", typ)
		assert.Equal(t, byte(typ), b[3])
		assert.Equal(t,
			uint32(unix.RTF_UP|unix.RTF_GATEWAY|unix.RTF_STATIC|unix.RTF_PROTO2),
			binary.NativeEndian.Uint32(b[8:12]), "type %d", typ)
		assert.Equal(t,
			uint32(unix.RTA_DST|unix.RTA_GATEWAY|unix.RTA_NETMASK|unix.RTA_IFP),
			binary.NativeEndian.Uint32(b[12:16]), "type %d", typ)
		assert.Equal(t, body, b[0x98:], "type %d", typ)
	}
}

// TestTableRoutes_FreeBSDLinkLocalGateway reads IPv6 defaults via a
// link-local gateway in the FreeBSD amd64 kernel form, as a dump returns
// one that AddRoute added: the scope in sin6_scope_id; and with the scope
// embedded in the address, the KAME form.
func TestTableRoutes_FreeBSDLinkLocalGateway(t *testing.T) {
	addrs := unix.RTA_DST | unix.RTA_GATEWAY | unix.RTA_NETMASK | unix.RTA_IFP
	flags := unix.RTF_UP | unix.RTF_GATEWAY | unix.RTF_STATIC | unix.RTF_PROTO2
	dst := []byte{
		// RTAX_DST: ::, 28 bytes padded to 32
		0x1c, 0x1c, 0, 0, 0, 0, 0, 0,
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
		0, 0, 0, 0, 0, 0, 0, 0,
	}
	maskIfp := []byte{
		// RTAX_NETMASK: zero-length sockaddr in 8 bytes
		0, 0, 0, 0, 0, 0, 0, 0,
		// RTAX_IFP: sockaddr_dl "vtnet0" of index 7 with a MAC, 20 bytes,
		// padded to 24
		0x14, 0x12, 7, 0, 0x06, 6, 6, 0, 'v', 't', 'n', 'e', 't', '0',
		0x02, 0, 0, 0, 0, 0x01, 0, 0, 0, 0,
	}
	scopeID := rtsocktest.KernelMessage(0x98, flags, 7, addrs, slices.Concat(dst, []byte{
		// RTAX_GATEWAY: fe80::1 with sin6_scope_id 7, padded to 32
		0x1c, 0x1c, 0, 0, 0, 0, 0, 0,
		0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01,
		7, 0, 0, 0, 0, 0, 0, 0,
	}, maskIfp))
	kame := rtsocktest.KernelMessage(0x98, flags, 7, addrs, slices.Concat(dst, []byte{
		// RTAX_GATEWAY: fe80:7::1, scope 7 embedded in bytes 2 and 3
		0x1c, 0x1c, 0, 0, 0, 0, 0, 0,
		0xfe, 0x80, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01,
		0, 0, 0, 0, 0, 0, 0, 0,
	}, maskIfp))

	msgs, err := xroute.ParseRIB(xroute.RIBTypeRoute, append(scopeID, kame...))
	require.NoError(t, err)
	want := TableRoute{
		Dst:          netip.MustParsePrefix("::/0"),
		Gateway:      netip.MustParseAddr("fe80::1"),
		GatewayScope: 7,
		Index:        7,
		IfName:       "vtnet0",
		Flags:        flags,
	}
	assert.Equal(t, []TableRoute{want, want}, tableRoutes(msgs, netutil.FamilyV6, nil))
}
