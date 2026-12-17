//go:build linux

package netlink

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"golang.org/x/sys/unix"
)

// unix.RT_SCOPE_LINK is RT_SCOPE_LINK, the scope of an IPv4 route to the hosts on
// a link.

// nlRouteFull encodes an rtmsg with every header field the dump parser
// reads, followed by attrs.
func nlRouteFull(
	family, dstLen, table, protocol, scope, typ uint8,
	attrs ...[]byte,
) []byte {
	b := []byte{family, dstLen, 0, 0, table, protocol, scope, typ, 0, 0, 0, 0}
	for _, a := range attrs {
		b = append(b, a...)
	}
	return b
}

func TestEncodeRouteModify(t *testing.T) {
	tcs := []struct {
		name      string
		route     RouteMessage
		add       bool
		wantTyp   uint16
		wantFlags uint16
		wantHdr   []byte
		wantAttrs []byte
	}{
		{
			name: "add ipv4 default dev in a 32-bit table",
			route: RouteMessage{
				Family:          unix.AF_INET,
				Table:           0x53504401,
				Destination:     netip.IPv4Unspecified(),
				OutputInterface: 9,
				Protocol:        213,
				Scope:           unix.RT_SCOPE_LINK,
			},
			add:       true,
			wantTyp:   unix.RTM_NEWROUTE,
			wantFlags: addFlags,
			wantHdr: []byte{
				unix.AF_INET, 0, 0, 0, 0, 213, unix.RT_SCOPE_LINK, unix.RTN_UNICAST, 0, 0, 0, 0,
			},
			wantAttrs: append(
				nlAttr(unix.RTA_TABLE, nlU32(0x53504401)),
				nlAttr(unix.RTA_OIF, nlU32(9))...,
			),
		},
		{
			name: "delete ipv6 prefix keeps a zero type",
			route: RouteMessage{
				Family:            unix.AF_INET6,
				DestinationLength: 3,
				Table:             0x53504401,
				Destination:       netip.MustParseAddr("2000::"),
				OutputInterface:   9,
				Protocol:          213,
			},
			wantTyp:   unix.RTM_DELROUTE,
			wantFlags: delFlags,
			wantHdr:   []byte{unix.AF_INET6, 3, 0, 0, 0, 213, 0, 0, 0, 0, 0, 0},
			wantAttrs: append(append(
				nlAttr(unix.RTA_TABLE, nlU32(0x53504401)),
				nlAttr(unix.RTA_DST, nlAddr("2000::"))...),
				nlAttr(unix.RTA_OIF, nlU32(9))...,
			),
		},
		{
			name: "add ipv4 prefix via gateway in main",
			route: RouteMessage{
				Family:            unix.AF_INET,
				DestinationLength: 24,
				Table:             254,
				Destination:       netip.MustParseAddr("198.51.100.0"),
				Gateway:           netip.MustParseAddr("192.0.2.1"),
				Type:              RouteTypeUnicast,
			},
			add:       true,
			wantTyp:   unix.RTM_NEWROUTE,
			wantFlags: addFlags,
			wantHdr:   []byte{unix.AF_INET, 24, 0, 0, 0, 0, 0, unix.RTN_UNICAST, 0, 0, 0, 0},
			wantAttrs: append(append(
				nlAttr(unix.RTA_TABLE, nlU32(254)),
				nlAttr(unix.RTA_DST, nlAddr("198.51.100.0"))...),
				nlAttr(unix.RTA_GATEWAY, nlAddr("192.0.2.1"))...,
			),
		},
		{
			name: "delete ipv6 with a metric",
			route: RouteMessage{
				Family:            unix.AF_INET6,
				DestinationLength: 3,
				Table:             0x53504401,
				Destination:       netip.MustParseAddr("2000::"),
				Metric:            1024,
				Protocol:          213,
			},
			wantTyp:   unix.RTM_DELROUTE,
			wantFlags: delFlags,
			wantHdr:   []byte{unix.AF_INET6, 3, 0, 0, 0, 213, 0, 0, 0, 0, 0, 0},
			wantAttrs: append(append(
				nlAttr(unix.RTA_TABLE, nlU32(0x53504401)),
				nlAttr(unix.RTA_DST, nlAddr("2000::"))...),
				nlAttr(unix.RTA_PRIORITY, nlU32(1024))...,
			),
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			m := parseOneRequest(t, encodeRouteModify(11, tc.route, tc.add))
			assert.Equal(t, tc.wantTyp, m.typ)
			assert.Equal(t, tc.wantFlags, m.flags)
			assert.Equal(t, uint32(11), m.seq)
			require.GreaterOrEqual(t, len(m.data), unix.SizeofRtMsg)
			assert.Equal(t, tc.wantHdr, m.data[:unix.SizeofRtMsg])
			assert.Equal(t, tc.wantAttrs, m.data[unix.SizeofRtMsg:])
		})
	}
}

func TestRoutesFromDump(t *testing.T) {
	msg := func(payload []byte) message {
		return message{typ: unix.RTM_NEWROUTE, data: payload}
	}

	t.Run("ipv4", func(t *testing.T) {
		reply := []message{
			// default dev 9 table 0x53504401 proto 213 scope link
			msg(nlRouteFull(unix.AF_INET, 0, 252, 213, unix.RT_SCOPE_LINK, unix.RTN_UNICAST,
				nlAttr(unix.RTA_TABLE, nlU32(0x53504401)),
				nlAttr(unix.RTA_OIF, nlU32(9)),
			)),
			// 192.0.2.0/24 via 10.0.0.1 dev 2 proto static in main
			msg(nlRouteFull(unix.AF_INET, 24, 254, 4, 0, unix.RTN_UNICAST,
				nlAttr(unix.RTA_TABLE, nlU32(254)),
				nlAttr(unix.RTA_DST, nlAddr("192.0.2.0")),
				nlAttr(unix.RTA_GATEWAY, nlAddr("10.0.0.1")),
				nlAttr(unix.RTA_OIF, nlU32(2)),
			)),
			// A local route without RTA_TABLE keeps the header's table.
			msg(nlRouteFull(unix.AF_INET, 32, 255, 2, 254, 2,
				nlAttr(unix.RTA_DST, nlAddr("127.0.0.1")),
				nlAttr(unix.RTA_OIF, nlU32(1)),
			)),
			// Another family and other message types are skipped.
			msg(nlRouteFull(unix.AF_INET6, 0, 254, 0, 0, unix.RTN_UNICAST)),
			{typ: unix.RTM_NEWLINK, data: []byte{1}},
		}

		got, err := routesFromDump(reply, netutil.FamilyV4)
		require.NoError(t, err)
		assert.Equal(t, []RouteMessage{
			{
				Family:          unix.AF_INET,
				Table:           0x53504401,
				OutputInterface: 9,
				Protocol:        213,
				Scope:           unix.RT_SCOPE_LINK,
				Type:            unix.RTN_UNICAST,
			},
			{
				Family:            unix.AF_INET,
				DestinationLength: 24,
				Table:             254,
				Destination:       netip.MustParseAddr("192.0.2.0"),
				OutputInterface:   2,
				Gateway:           netip.MustParseAddr("10.0.0.1"),
				Protocol:          4,
				Type:              unix.RTN_UNICAST,
			},
			{
				Family:            unix.AF_INET,
				DestinationLength: 32,
				Table:             255,
				Destination:       netip.MustParseAddr("127.0.0.1"),
				OutputInterface:   1,
				Protocol:          2,
				Scope:             254,
				Type:              2,
			},
		}, got)
	})

	t.Run("metric and other attributes", func(t *testing.T) {
		reply := []message{
			msg(nlRouteFull(unix.AF_INET, 0, 254, 16, 0, unix.RTN_UNICAST,
				nlAttr(unix.RTA_TABLE, nlU32(254)),
				nlAttr(unix.RTA_PRIORITY, nlU32(600)),
				nlAttr(unix.RTA_PREFSRC, nlAddr("10.0.0.2")),
				nlAttr(unix.RTA_MULTIPATH, make([]byte, 8)),
			)),
		}
		got, err := routesFromDump(reply, netutil.FamilyV4)
		require.NoError(t, err)
		assert.Equal(t, []RouteMessage{{
			Family:          unix.AF_INET,
			Table:           254,
			Metric:          600,
			PreferredSource: netip.MustParseAddr("10.0.0.2"),
			Protocol:        16,
			Type:            unix.RTN_UNICAST,
			OtherAttributes: []uint16{unix.RTA_PREFSRC, unix.RTA_MULTIPATH},
		}}, got)
	})

	t.Run("tos", func(t *testing.T) {
		payload := nlRouteFull(unix.AF_INET, 0, 254, 4, 0, unix.RTN_UNICAST,
			nlAttr(unix.RTA_TABLE, nlU32(254)),
		)
		payload[3] = 0x10
		got, err := routesFromDump([]message{msg(payload)}, netutil.FamilyV4)
		require.NoError(t, err)
		require.Len(t, got, 1)
		assert.Equal(t, uint8(0x10), got[0].TOS)
	})

	t.Run("ipv6", func(t *testing.T) {
		reply := []message{
			msg(nlRouteFull(unix.AF_INET6, 3, 252, 213, 0, unix.RTN_UNICAST,
				nlAttr(unix.RTA_TABLE, nlU32(0x53504401)),
				nlAttr(unix.RTA_DST, nlAddr("2000::")),
				nlAttr(unix.RTA_OIF, nlU32(9)),
			)),
			// Another family is skipped.
			msg(nlRouteFull(unix.AF_INET, 0, 254, 0, 0, unix.RTN_UNICAST)),
		}

		got, err := routesFromDump(reply, netutil.FamilyV6)
		require.NoError(t, err)
		assert.Equal(t, []RouteMessage{{
			Family:            unix.AF_INET6,
			DestinationLength: 3,
			Table:             0x53504401,
			Destination:       netip.MustParseAddr("2000::"),
			OutputInterface:   9,
			Protocol:          213,
			Type:              unix.RTN_UNICAST,
		}}, got)
	})

	t.Run("bad attribute", func(t *testing.T) {
		reply := []message{msg(append(
			nlRouteFull(unix.AF_INET, 0, 254, 0, 0, unix.RTN_UNICAST), 0xff, 0, 4, 0,
		))}
		_, err := routesFromDump(reply, netutil.FamilyV4)
		assert.Error(t, err)
	})

	t.Run("encoded add parses back", func(t *testing.T) {
		want := RouteMessage{
			Family:            unix.AF_INET6,
			DestinationLength: 3,
			Table:             0x53504401,
			Destination:       netip.MustParseAddr("2000::"),
			OutputInterface:   9,
			Metric:            1024,
			TOS:               0x10,
			Protocol:          213,
			Type:              RouteTypeUnicast,
		}
		m := parseOneRequest(t, encodeRouteModify(1, want, true))
		m.typ = unix.RTM_NEWROUTE
		got, err := routesFromDump([]message{m}, netutil.FamilyV6)
		require.NoError(t, err)
		assert.Equal(t, []RouteMessage{want}, got)
	})
}
