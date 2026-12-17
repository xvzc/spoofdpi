//go:build linux

package netlink

import (
	"encoding/binary"

	"github.com/xvzc/spoofdpi/internal/netutil"
	"golang.org/x/sys/unix"
)

// rtaNhID is RTA_NH_ID of <linux/rtnetlink.h>, which x/sys/unix lacks.
const rtaNhID = 30

// RouteAttributeNexthopID is the type of the RTA_NH_ID attribute, which
// names the nexthop object of a route instead of its next hops.
const RouteAttributeNexthopID = rtaNhID

// RouteScopeNowhere is RT_SCOPE_NOWHERE, the rtm_scope that a delete
// request sends to match a route of any scope.
const RouteScopeNowhere = unix.RT_SCOPE_NOWHERE

// encodeRouteModify returns an RTM_NEWROUTE (add) or RTM_DELROUTE request
// for r. The table goes in RTA_TABLE, so that tables above 255 work.
func encodeRouteModify(seq uint32, r RouteMessage, add bool) []byte {
	var attrs []byte
	attrs = appendAttr(
		attrs,
		unix.RTA_TABLE,
		binary.NativeEndian.AppendUint32(nil, r.Table),
	)
	if r.DestinationLength > 0 {
		attrs = appendAttr(attrs, unix.RTA_DST, r.Destination.AsSlice())
	}
	if r.OutputInterface != 0 {
		attrs = appendAttr(
			attrs,
			unix.RTA_OIF,
			binary.NativeEndian.AppendUint32(nil, uint32(int32(r.OutputInterface))),
		)
	}
	if r.Gateway.IsValid() {
		attrs = appendAttr(attrs, unix.RTA_GATEWAY, r.Gateway.AsSlice())
	}
	if r.Metric != 0 {
		attrs = appendAttr(
			attrs,
			unix.RTA_PRIORITY,
			binary.NativeEndian.AppendUint32(nil, r.Metric),
		)
	}

	typ := uint16(unix.RTM_DELROUTE)
	routeType := r.Type
	if add {
		typ = unix.RTM_NEWROUTE
		if routeType == 0 {
			routeType = unix.RTN_UNICAST
		}
	}
	b := appendModifyHeader(nil, unix.SizeofRtMsg+len(attrs), typ, seq, add)
	b = append(b,
		r.Family,
		r.DestinationLength,
		0, // rtm_src_len
		r.TOS,
		0, // rtm_table: RTA_TABLE instead
		r.Protocol,
		r.Scope,
		routeType,
	)
	b = binary.NativeEndian.AppendUint32(b, 0) // rtm_flags
	return append(b, attrs...)
}

// routesFromDump decodes the routes of fam from reply, the answer to
// encodeRouteDump.
func routesFromDump(reply []message, fam netutil.Family) ([]RouteMessage, error) {
	var routes []RouteMessage
	for _, m := range reply {
		if m.typ != unix.RTM_NEWROUTE {
			continue
		}
		r, err := parseRoute(m.data)
		if err != nil {
			return nil, err
		}
		if r.Family != AddressFamily(fam) {
			continue
		}
		routes = append(routes, r)
	}
	return routes, nil
}
