// Package netlink speaks Linux rtnetlink (NETLINK_ROUTE): it encodes the
// requests that look up, dump, add and delete routes, policy routing
// rules, links and addresses, sends them to the kernel and decodes the
// replies into plain message structs.
//
// The encoders and decoders build on every OS, so that they are tested
// everywhere; only the functions that talk to the kernel are Linux-only.
// The package knows the wire format only: what a route, rule or link
// means to spoofdpi is left to its callers.
package netlink

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"syscall"

	"github.com/xvzc/spoofdpi/internal/netutil"
)

// Linux netlink and rtnetlink constants (<linux/netlink.h>,
// <linux/rtnetlink.h>, <asm-generic/errno.h>). They are defined here
// rather than taken from x/sys/unix so that the encoder and parser build
// and are tested on every OS. A Linux-only test checks them against unix.
const (
	nlmsgHdrLen  = 16
	nlmsgError   = 0x2
	nlmsgDone    = 0x3
	nlmFRequest  = 0x1
	nlmFDump     = 0x300
	nlmFDumpIntr = 0x10
	nlaTypeMask  = 0x3fff

	rtmNewRoute     = 24
	rtmGetRoute     = 26
	rtmsgLen        = 12
	rtmFLookupTable = 0x1000

	rtaDst       = 1
	rtaOif       = 4
	rtaGateway   = 5
	rtaPrefsrc   = 7
	rtaMultipath = 9
	rtaTable     = 15
	rtaVia       = 18

	rtnUnicast     = 1
	rtnBlackhole   = 6
	rtnUnreachable = 7
	rtnProhibit    = 8
	rtnThrow       = 9

	linuxAFInet  = 2
	linuxAFInet6 = 10

	linuxEACCES       = 13
	linuxEINVAL       = 22
	linuxENETUNREACH  = 101
	linuxEHOSTUNREACH = 113
)

// Route types (rtm_type).
const (
	RouteTypeUnicast     = rtnUnicast
	RouteTypeBlackhole   = rtnBlackhole
	RouteTypeUnreachable = rtnUnreachable
	RouteTypeProhibit    = rtnProhibit
	RouteTypeThrow       = rtnThrow
)

// RouteAttributeMultipath is the type of the RTA_MULTIPATH attribute,
// which holds the next hops of a multipath route.
const RouteAttributeMultipath = rtaMultipath

// message is one netlink message: its header fields and payload.
type message struct {
	typ   uint16
	flags uint16
	seq   uint32
	pid   uint32
	data  []byte
}

// align rounds n up to the netlink alignment of 4 bytes.
func align(n int) int { return (n + 3) &^ 3 }

// appendHeader appends a netlink header for a message whose payload is
// payloadLen bytes long.
func appendHeader(
	b []byte,
	payloadLen int,
	typ, flags uint16,
	seq uint32,
) []byte {
	b = binary.NativeEndian.AppendUint32(b, uint32(nlmsgHdrLen+payloadLen))
	b = binary.NativeEndian.AppendUint16(b, typ)
	b = binary.NativeEndian.AppendUint16(b, flags)
	b = binary.NativeEndian.AppendUint32(b, seq)
	// The kernel fills in the sender's port id.
	return binary.NativeEndian.AppendUint32(b, 0)
}

// appendAttr appends a route attribute of typ with val, padded.
func appendAttr(b []byte, typ uint16, val []byte) []byte {
	b = binary.NativeEndian.AppendUint16(b, uint16(4+len(val)))
	b = binary.NativeEndian.AppendUint16(b, typ)
	b = append(b, val...)
	return append(b, make([]byte, align(len(val))-len(val))...)
}

// AddressFamily returns the Linux address family (AF_INET or AF_INET6) of
// fam.
func AddressFamily(fam netutil.Family) uint8 {
	if fam == netutil.FamilyV6 {
		return linuxAFInet6
	}
	return linuxAFInet
}

// encodeRouteGet returns an RTM_GETROUTE request for the route to dst,
// resolved the way a socket connected to dst would be (no dump), with the
// table of the matching route reported (RTM_F_LOOKUP_TABLE).
func encodeRouteGet(seq uint32, dst netip.Addr) []byte {
	return encodeRouteGetFlags(seq, dst, rtmFLookupTable)
}

// encodeRouteGetFlags returns an RTM_GETROUTE request for the route to
// dst with the rtm_flags flags (no dump).
func encodeRouteGetFlags(seq uint32, dst netip.Addr, flags uint32) []byte {
	addr := dst.AsSlice()
	attrs := appendAttr(nil, rtaDst, addr)

	b := appendHeader(nil, rtmsgLen+len(attrs), rtmGetRoute, nlmFRequest, seq)
	b = append(b,
		AddressFamily(netutil.FamilyOf(dst)), // rtm_family
		uint8(len(addr)*8),                   // rtm_dst_len
		0, 0, 0, 0, 0, 0,                     // src_len, tos, table, protocol, scope, type
	)
	b = binary.NativeEndian.AppendUint32(b, flags)
	return append(b, attrs...)
}

// encodeRouteDump returns an RTM_GETROUTE request that dumps the routes of
// fam in every table.
func encodeRouteDump(seq uint32, fam netutil.Family) []byte {
	b := appendHeader(nil, rtmsgLen, rtmGetRoute, nlmFRequest|nlmFDump, seq)
	b = append(b, AddressFamily(fam))
	return append(b, make([]byte, rtmsgLen-1)...)
}

// parseMessages splits b, the bytes of one netlink receive, into messages.
// The payloads alias b.
func parseMessages(b []byte) ([]message, error) {
	var msgs []message
	for len(b) >= nlmsgHdrLen {
		l := int(binary.NativeEndian.Uint32(b[0:4]))
		if l < nlmsgHdrLen || l > len(b) {
			return nil, fmt.Errorf("netlink: bad message length %d of %d", l, len(b))
		}
		msgs = append(msgs, message{
			typ:   binary.NativeEndian.Uint16(b[4:6]),
			flags: binary.NativeEndian.Uint16(b[6:8]),
			seq:   binary.NativeEndian.Uint32(b[8:12]),
			pid:   binary.NativeEndian.Uint32(b[12:16]),
			data:  b[nlmsgHdrLen:l],
		})
		b = b[min(align(l), len(b)):]
	}
	return msgs, nil
}

// messageError returns the error that m, an NLMSG_ERROR message, carries
// as a syscall.Errno with Linux numbering, or nil for an acknowledgement.
func messageError(m message) error {
	if len(m.data) < 4 {
		return errors.New("netlink: short error message")
	}
	code := int32(binary.NativeEndian.Uint32(m.data[0:4]))
	if code == 0 {
		return nil
	}
	return fmt.Errorf("netlink: %w", syscall.Errno(-code))
}

// errDumpInterrupted is returned by collectReply when the kernel marks a
// dump as interrupted (NLM_F_DUMP_INTR): the table changed while it was
// dumped, so the dump may be inconsistent.
var errDumpInterrupted = errors.New("netlink: dump interrupted")

// doneError returns the error that m, an NLMSG_DONE message, carries: a
// negative errno in its first 4 bytes, or nil for success.
func doneError(m message) error {
	if len(m.data) < 4 {
		return errors.New("netlink: short done message")
	}
	code := int32(binary.NativeEndian.Uint32(m.data[0:4]))
	if code < 0 {
		return fmt.Errorf("netlink: dump: %w", syscall.Errno(-code))
	}
	return nil
}

// IsNoRoute reports whether err is the errno the kernel answers the
// RTM_GETROUTE lookup of dst with when it has no route: no matching route
// (ENETUNREACH), an unreachable route (EHOSTUNREACH), a prohibit route
// (EACCES), and for IPv4 a blackhole route (EINVAL). EINVAL also means a
// malformed request, so it stays an error for IPv6 lookups and for every
// other request.
func IsNoRoute(err error, dst netip.Addr) bool {
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return false
	}
	switch errno {
	case linuxENETUNREACH, linuxEHOSTUNREACH, linuxEACCES:
		return true
	case linuxEINVAL:
		return dst.Is4()
	default:
		return false
	}
}

// collectReply adds the messages of msgs that answer the request of seq
// from port pid to reply. A request that is not a dump is answered by its
// first message; a dump ends with NLMSG_DONE, which carries the dump's
// errno. done reports whether the answer is complete. An NLMSG_ERROR ends
// it with its error, and a message of an interrupted dump with
// errDumpInterrupted. The payloads in reply are copies.
func collectReply(
	reply, msgs []message,
	seq, pid uint32,
	dump bool,
) (_ []message, done bool, err error) {
	for _, m := range msgs {
		if m.seq != seq || m.pid != pid {
			continue
		}
		if dump && m.flags&nlmFDumpIntr != 0 {
			return reply, true, errDumpInterrupted
		}
		switch m.typ {
		case nlmsgError:
			return reply, true, messageError(m)
		case nlmsgDone:
			return reply, true, doneError(m)
		}
		m.data = slices.Clone(m.data)
		reply = append(reply, m)
		if !dump {
			return reply, true, nil
		}
	}
	return reply, false, nil
}

// walkAttrs calls fn for each route attribute in b with its type, without
// the nested and byte-order flags, and its value.
func walkAttrs(b []byte, fn func(typ uint16, val []byte)) error {
	for len(b) >= 4 {
		l := int(binary.NativeEndian.Uint16(b[0:2]))
		if l < 4 || l > len(b) {
			return fmt.Errorf("netlink: bad attribute length %d of %d", l, len(b))
		}
		fn(binary.NativeEndian.Uint16(b[2:4])&nlaTypeMask, b[4:l])
		b = b[min(align(l), len(b)):]
	}
	return nil
}

// RouteMessage is a route as RTM_NEWROUTE carries it: a decoded reply, or
// the route of an add or delete request.
type RouteMessage struct {
	// Family is rtm_family, the Linux address family (AddressFamily).
	Family uint8
	// DestinationLength is rtm_dst_len, the prefix length of Destination.
	DestinationLength uint8
	// TOS is rtm_tos, the type of service.
	TOS      uint8
	Protocol uint8
	Scope    uint8
	// Type is rtm_type, such as RouteTypeUnicast. An add request sends
	// RouteTypeUnicast when it is zero.
	Type uint8
	// Table is the routing table: RTA_TABLE, or rtm_table without it.
	Table uint32
	// OutputInterface is the interface index of RTA_OIF, or 0 for none.
	OutputInterface int
	// Destination is RTA_DST, which a route with a DestinationLength of 0
	// does not carry.
	Destination netip.Addr
	// Gateway is RTA_GATEWAY, or the zero Addr for none.
	Gateway netip.Addr
	// PreferredSource is RTA_PREFSRC, or the zero Addr for none. Requests
	// do not send it.
	PreferredSource netip.Addr
	// Metric is RTA_PRIORITY, or 0 for none.
	Metric uint32
	// Via reports an RTA_VIA next hop, a gateway of another family
	// (RFC 5549). Requests do not send it.
	Via bool
	// OtherAttributes are the types of the attributes other than the ones
	// a request sends (RTA_TABLE, RTA_DST, RTA_OIF, RTA_GATEWAY and
	// RTA_PRIORITY), in message order. Requests do not send them.
	OtherAttributes []uint16
}

// parseRoute decodes data, the payload of an RTM_NEWROUTE message.
// RTA_TABLE, when present, overrides the 8-bit rtm_table.
func parseRoute(data []byte) (RouteMessage, error) {
	if len(data) < rtmsgLen {
		return RouteMessage{}, errors.New("netlink: short route message")
	}
	r := RouteMessage{
		Family:            data[0],
		DestinationLength: data[1],
		TOS:               data[3],
		Table:             uint32(data[4]),
		Protocol:          data[5],
		Scope:             data[6],
		Type:              data[7],
	}
	err := walkAttrs(data[rtmsgLen:], func(typ uint16, val []byte) {
		switch typ {
		case rtaDst:
			r.Destination, _ = netip.AddrFromSlice(val)
		case rtaOif:
			if len(val) >= 4 {
				r.OutputInterface = int(binary.NativeEndian.Uint32(val))
			}
		case rtaGateway:
			r.Gateway, _ = netip.AddrFromSlice(val)
		case rtaTable:
			if len(val) >= 4 {
				r.Table = binary.NativeEndian.Uint32(val)
			}
		case rtaPriority:
			if len(val) >= 4 {
				r.Metric = binary.NativeEndian.Uint32(val)
			}
		case rtaPrefsrc:
			r.PreferredSource, _ = netip.AddrFromSlice(val)
			r.OtherAttributes = append(r.OtherAttributes, typ)
		case rtaVia:
			r.Via = true
			r.OtherAttributes = append(r.OtherAttributes, typ)
		default:
			r.OtherAttributes = append(r.OtherAttributes, typ)
		}
	})
	return r, err
}

// routeFromReply decodes the route of reply, the answer to a lookup
// (encodeRouteGet or encodeRouteFIBMatch).
func routeFromReply(reply []message) (RouteMessage, error) {
	if len(reply) != 1 || reply[0].typ != rtmNewRoute {
		return RouteMessage{}, errors.New("no route in the reply")
	}
	return parseRoute(reply[0].data)
}

// rtmFFibMatch is RTM_F_FIB_MATCH (Linux 4.13+): a lookup with it reports
// the routing table entry that matched, with its prefix length in
// rtm_dst_len, instead of the route resolved for the destination. Older
// kernels ignore it and report a dst_len of the full address length.
const rtmFFibMatch = 0x2000

// encodeRouteFIBMatch returns an RTM_GETROUTE request for the routing
// table entry that the kernel matches for dst (RTM_F_FIB_MATCH), resolved
// the way a socket connected to dst would be (no dump).
func encodeRouteFIBMatch(seq uint32, dst netip.Addr) []byte {
	return encodeRouteGetFlags(seq, dst, rtmFFibMatch)
}
