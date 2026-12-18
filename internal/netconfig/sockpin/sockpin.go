// Package sockpin pins spoofdpi's own sockets in TUN mode to the physical
// egress, so they do not loop back into the TUN device: the connections it
// dials, through Binder, and the raw sockets of fake packets, through
// Control. It does nothing on systems without TUN mode.
package sockpin

import (
	"net"
	"syscall"

	"github.com/xvzc/spoofdpi/internal/sysnet/egress"
)

// Fwmark marks every socket TUN mode sends through the physical
// interface, so the capture rule, which matches only unmarked packets, passes
// them by. Any nonzero mark would do; this one avoids the bits that
// kube-proxy (0x4000, 0x8000), Cilium (0x0f00), Calico (0xffff0000) and
// Tailscale (0xff0000) use.
const Fwmark = 0x30d5

// NewBinder returns the Binder for the IPv4 and IPv6 egresses and FIB
// fibID. On systems without TUN mode, it returns a Binder that binds
// nothing and ignores its arguments.
//
// fibID is used only on FreeBSD, where the Binder binds nothing when fibID
// is not positive.
func NewBinder(egress4, egress6 *egress.Egress, fibID int) *Binder {
	return newBinder(egress4, egress6, fibID)
}

// BindDialer pins dialer, which dials targetIP over network, to the egress
// of targetIP's family with Control. On systems without TUN mode, it does
// nothing.
//
// On Linux and darwin, it fails when that family has no egress. On
// FreeBSD, it puts dialer in FIB b.fibID, from the egress of targetIP's
// family. It does nothing when b.fibID is not positive, and fails when that
// family has no egress.
func (b *Binder) BindDialer(
	dialer *net.Dialer,
	network string,
	targetIP net.IP,
) error {
	return b.bindDialer(dialer, network, targetIP)
}

// Control returns the socket control that pins a socket to the physical
// interface, as TUN mode needs: its routes would otherwise carry the
// traffic into the TUN. BindDialer pins the dialed connections with it, and
// TUN mode pins the raw sockets of fake packets with it too, so the two
// cannot diverge. On systems without TUN mode, it returns nil.
//
// On darwin, it pins an IPv6 socket with IPV6_BOUND_IF and an IPv4 one with
// IP_BOUND_IF. The socket's family comes from the network that the control
// is called with, such as "tcp4" or "ip6", and from rt's family when the
// network names none. fibID is not used on darwin. It returns nil when rt
// has no interface.
//
// On Linux, it binds a socket to the physical interface of rt with
// SO_BINDTODEVICE and marks it with Fwmark through SO_MARK: its capture
// rule would otherwise carry the traffic into the TUN, and any mark lets
// the socket pass that rule. Both options are socket-level, so the control
// is the same for IPv4 and IPv6 sockets. fibID is not used on Linux. It
// returns nil when rt has no interface.
//
// On FreeBSD, it puts a socket in FIB fibID with SO_SETFIB, whose default
// route is the physical one: the main FIB's routes would otherwise carry
// the traffic into the TUN. The FIB applies to IPv4 and IPv6 sockets alike,
// so rt, of either family, is not used on FreeBSD. It returns nil when
// fibID is not positive.
func Control(
	rt *egress.Egress,
	fibID int,
) func(network, address string, c syscall.RawConn) error {
	return control(rt, fibID)
}
