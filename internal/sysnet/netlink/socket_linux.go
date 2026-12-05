package netlink

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sync/atomic"
	"time"

	"github.com/xvzc/spoofdpi/internal/netutil"
	"golang.org/x/sys/unix"
)

// replyTimeout bounds the wait for the kernel's answer to a netlink
// request.
const replyTimeout = 2 * time.Second

// sequence numbers the netlink requests of this process.
var sequence atomic.Uint32

// LookupRoute returns the route the kernel resolves for dst, the way a
// socket connected to dst would be routed, with the table of the matching
// route (RTM_F_LOOKUP_TABLE). The kernel answers a lookup without a route
// with an errno that IsNoRoute reports.
func LookupRoute(dst netip.Addr) (RouteMessage, error) {
	seq := sequence.Add(1)
	reply, err := exchange(encodeRouteGet(seq, dst), seq, false)
	if err != nil {
		return RouteMessage{}, err
	}
	return routeFromReply(reply)
}

// MatchRoute returns the routing table entry that the kernel matches for
// dst (RTM_F_FIB_MATCH), with its prefix length in DestinationLength.
// Kernels before 4.13 report the full address length instead.
func MatchRoute(dst netip.Addr) (RouteMessage, error) {
	seq := sequence.Add(1)
	reply, err := exchange(encodeRouteFIBMatch(seq, dst), seq, false)
	if err != nil {
		return RouteMessage{}, err
	}
	return routeFromReply(reply)
}

// GetLink returns the link with index.
func GetLink(index int) (LinkMessage, error) {
	seq := sequence.Add(1)
	reply, err := exchange(encodeLinkGet(seq, index), seq, false)
	if err != nil {
		return LinkMessage{}, err
	}
	return linkFromReply(reply, index)
}

// The functions below change the kernel's addresses, links, routes and
// rules, which needs CAP_NET_ADMIN. A failure the kernel reports wraps its
// syscall.Errno, so that callers can test it with errors.Is.

// AddAddress adds a to its link.
func AddAddress(a AddressMessage) error {
	return modify(func(seq uint32) []byte { return encodeAddressModify(seq, a, true) })
}

// DeleteAddress deletes a from its link.
func DeleteAddress(a AddressMessage) error {
	return modify(func(seq uint32) []byte { return encodeAddressModify(seq, a, false) })
}

// SetLinkState sets the link with index up, or down, and changes no other
// flag.
func SetLinkState(index int, up bool) error {
	return modify(func(seq uint32) []byte { return encodeLinkSetUp(seq, index, up) })
}

// SetLinkIPv6AddressGenerationNone sets the IPv6 address generation mode
// of the link with index to none.
func SetLinkIPv6AddressGenerationNone(index int) error {
	return modify(
		func(seq uint32) []byte { return encodeLinkAddrGenModeNone(seq, index) },
	)
}

// AddRoute adds r.
func AddRoute(r RouteMessage) error {
	return modify(func(seq uint32) []byte { return encodeRouteModify(seq, r, true) })
}

// DeleteRoute deletes the first route that the kernel's filter of r
// matches.
func DeleteRoute(r RouteMessage) error {
	return modify(func(seq uint32) []byte { return encodeRouteModify(seq, r, false) })
}

// DumpRoutes returns the routes of fam in every routing table.
func DumpRoutes(fam netutil.Family) ([]RouteMessage, error) {
	reply, err := dumpAll(func(seq uint32) []byte { return encodeRouteDump(seq, fam) })
	if err != nil {
		return nil, err
	}
	return routesFromDump(reply, fam)
}

// AddRule adds r.
func AddRule(r RuleMessage) error {
	return modify(func(seq uint32) []byte { return encodeRuleModify(seq, r, true) })
}

// DeleteRule deletes the first rule that the kernel's filter of r
// matches.
func DeleteRule(r RuleMessage) error {
	return modify(func(seq uint32) []byte { return encodeRuleModify(seq, r, false) })
}

// DumpRules returns the policy routing rules of fam, in the kernel's
// order.
func DumpRules(fam netutil.Family) ([]RuleMessage, error) {
	reply, err := dumpAll(func(seq uint32) []byte { return encodeRuleDump(seq, fam) })
	if err != nil {
		return nil, err
	}
	return rulesFromDump(reply, fam)
}

// modify sends the request that encode returns for a new sequence number
// and waits for the kernel's acknowledgement.
func modify(encode func(seq uint32) []byte) error {
	seq := sequence.Add(1)
	_, err := exchange(encode(seq), seq, false)
	return err
}

// dumpAll sends the dump request that encode returns for a new sequence
// number and returns every message of the dump. A dump that a concurrent
// change interrupts is tried once more.
func dumpAll(encode func(seq uint32) []byte) ([]message, error) {
	var reply []message
	var err error
	for range 2 {
		seq := sequence.Add(1)
		reply, err = exchange(encode(seq), seq, true)
		if !errors.Is(err, errDumpInterrupted) {
			break
		}
	}
	return reply, err
}

// exchange sends req, numbered seq, on a new NETLINK_ROUTE socket and
// returns the kernel's answer: one message, or every message of a dump.
func exchange(req []byte, seq uint32, dump bool) ([]message, error) {
	fd, err := unix.Socket(
		unix.AF_NETLINK,
		unix.SOCK_RAW|unix.SOCK_CLOEXEC,
		unix.NETLINK_ROUTE,
	)
	if err != nil {
		return nil, os.NewSyscallError("socket", err)
	}
	defer func() { _ = unix.Close(fd) }()

	tv := unix.NsecToTimeval(replyTimeout.Nanoseconds())
	err = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	if err != nil {
		return nil, os.NewSyscallError("setsockopt", err)
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, os.NewSyscallError("bind", err)
	}
	sa, err := unix.Getsockname(fd)
	if err != nil {
		return nil, os.NewSyscallError("getsockname", err)
	}
	nlsa, ok := sa.(*unix.SockaddrNetlink)
	if !ok {
		return nil, fmt.Errorf("netlink: socket address of type %T", sa)
	}

	kernel := &unix.SockaddrNetlink{Family: unix.AF_NETLINK}
	if err := unix.Sendto(fd, req, 0, kernel); err != nil {
		return nil, os.NewSyscallError("sendto", err)
	}

	var reply []message
	buf := make([]byte, 64<<10)
	for {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		switch {
		case errors.Is(err, unix.EINTR):
			continue
		case errors.Is(err, unix.EAGAIN):
			return nil, errors.New("netlink: no reply")
		case err != nil:
			return nil, os.NewSyscallError("recvfrom", err)
		}
		msgs, err := parseMessages(buf[:n])
		if err != nil {
			return nil, err
		}
		var done bool
		reply, done, err = collectReply(reply, msgs, seq, nlsa.Pid, dump)
		if done || err != nil {
			return reply, err
		}
	}
}
