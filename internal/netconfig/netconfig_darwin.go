//go:build darwin

package netconfig

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"syscall"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/ipv6"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/sysnet/route"
	"github.com/xvzc/spoofdpi/internal/sysnet/tables"
	"golang.org/x/sys/unix"
)

type tunNetworkInfoDarwin struct {
	// Gateway is the zero Addr when the default route has no gateway.
	Gateway        netip.Addr
	PhysIfaceName  string
	PhysIfaceIndex int
	TUNName        string
	TUNIndex       int
	// TunLocal is the TUN's address with the length of its subnet.
	TunLocal         netip.Prefix
	TunRemote        netip.Addr
	RouteTargetCIDRs []netip.Prefix
	IPv6Enabled      bool
	HasIPv6Egress    bool
	// ULAConflictIface names an interface other than the TUN that has an
	// address inside tunULASite, or is empty when there is none. Then the
	// TUN gets no IPv6 jobs.
	ULAConflictIface string
	// ULACheckErr is the error of the check for ULAConflictIface. Then the
	// TUN gets no IPv6 jobs either, so that IPv4 does not depend on IPv6.
	ULACheckErr error
	// IPv6Forwarding is the switch of the IPv6 forward job.
	// collectNetworkInfo always sets it; only the IPv6 jobs use it.
	IPv6Forwarding *ipv6Switch
	// NAT64Prefixes are the NAT64 prefixes that the IPv6 jobs route into
	// the TUN besides ipv6.GlobalUnicast.
	NAT64Prefixes []netip.Prefix
	// SystemScopedDefault is the scoped default route of the physical
	// interface that is there without TUN mode, or nil when there is none.
	SystemScopedDefault *tables.Route
	// IPv6Only reports an IPv6-only network: there is no IPv4 egress, so
	// the IPv4 fields are zero, no IPv4 job is built, and the IPv6 jobs
	// are required.
	IPv6Only bool
}

func collectNetworkInfo(
	netConfig *TUN,
	tunName string,
) (*tunNetworkInfoDarwin, error) {
	tunIface, err := net.InterfaceByName(tunName)
	if err != nil {
		return nil, fmt.Errorf("failed to get interface %s: %w", tunName, err)
	}

	ipv6Only := netConfig.egress4 == nil
	var ipv4 ipv4InfoDarwin
	if !ipv6Only {
		if ipv4, err = collectIPv4InfoDarwin(netConfig); err != nil {
			return nil, err
		}
	}

	// Runs before the TUN routes exist, so it sees the system's own route.
	hasIPv6Egress := route.IPv6Egress()

	var ulaConflictIface string
	var ulaCheckErr error
	if netConfig.egress6 != nil && hasIPv6Egress {
		ulaConflictIface, ulaCheckErr = findULAConflict(tunIface.Index)
	}
	if ipv6Only {
		err := ipv6OnlyRoutableDarwin(
			netConfig.egress6 != nil && hasIPv6Egress, ulaConflictIface, ulaCheckErr,
		)
		if err != nil {
			return nil, err
		}
	}

	return &tunNetworkInfoDarwin{ //exhaustruct:enforce
		Gateway:             ipv4.gateway,
		PhysIfaceName:       ipv4.physIface.Name,
		PhysIfaceIndex:      ipv4.physIface.Index,
		TUNName:             tunName,
		TUNIndex:            tunIface.Index,
		TunLocal:            ipv4.tunLocal,
		TunRemote:           ipv4.tunRemote,
		RouteTargetCIDRs:    ipv4.routeTargetCIDRs,
		IPv6Enabled:         netConfig.egress6 != nil,
		HasIPv6Egress:       hasIPv6Egress,
		ULAConflictIface:    ulaConflictIface,
		ULACheckErr:         ulaCheckErr,
		IPv6Forwarding:      &netConfig.ipv6,
		NAT64Prefixes:       netConfig.nat64,
		SystemScopedDefault: ipv4.systemScopedDefault,
		IPv6Only:            ipv6Only,
	}, nil
}

// ipv4InfoDarwin is what collectNetworkInfo collects for IPv4.
type ipv4InfoDarwin struct {
	gateway             netip.Addr
	physIface           net.Interface
	tunLocal            netip.Prefix
	tunRemote           netip.Addr
	routeTargetCIDRs    []netip.Prefix
	systemScopedDefault *tables.Route
}

// collectIPv4InfoDarwin collects the TUN's IPv4 addresses and routes and
// the physical interface of the IPv4 egress of netConfig.
func collectIPv4InfoDarwin(
	netConfig *TUN,
) (ipv4InfoDarwin, error) {
	cidr, err := route.FindSafeCIDR()
	if err != nil {
		return ipv4InfoDarwin{}, fmt.Errorf("failed to find safe subnet: %w", err)
	}
	tunCIDR, err := netip.ParsePrefix(cidr)
	if err != nil {
		return ipv4InfoDarwin{}, fmt.Errorf("failed to parse safe subnet %q: %w", cidr, err)
	}
	tunCIDR = tunCIDR.Masked()
	tunLocalIP := tunCIDR.Addr().Next()
	tunRemoteIP := tunLocalIP.Next()

	routes, err := tables.Routes(netutil.FamilyV4, 0)
	if err != nil {
		return ipv4InfoDarwin{}, fmt.Errorf("failed to read routes: %w", err)
	}
	physIface := netConfig.egress4.Iface

	return ipv4InfoDarwin{
		gateway:   gateway4(netConfig.egress4),
		physIface: physIface,
		tunLocal:  netip.PrefixFrom(tunLocalIP, tunCIDR.Bits()),
		tunRemote: tunRemoteIP,
		routeTargetCIDRs: []netip.Prefix{
			tunCIDR,
			netip.MustParsePrefix("0.0.0.0/1"),
			netip.MustParsePrefix("128.0.0.0/1"),
		},
		systemScopedDefault: systemScopedDefault(routes, physIface.Index),
	}, nil
}

// ipv6OnlyRoutableDarwin returns an error when IPv6 cannot be routed into
// the TUN on an IPv6-only network, where TUN mode carries nothing without
// it: hasIPv6Egress is false, when IPv6 is off or the host has no IPv6
// route to the internet, or ulaConflictIface, an interface with an address
// in the TUN's ULA range, or ulaCheckErr, the failure to check for one, is
// set.
func ipv6OnlyRoutableDarwin(
	hasIPv6Egress bool,
	ulaConflictIface string,
	ulaCheckErr error,
) error {
	switch {
	case !hasIPv6Egress:
		return errors.New("IPv6-only network: no IPv6 route to the internet was found")
	case ulaConflictIface != "":
		return fmt.Errorf(
			"IPv6-only network: interface %s has an address in %s, "+
				"which the TUN takes its IPv6 address from",
			ulaConflictIface, tunULASite,
		)
	case ulaCheckErr != nil:
		return fmt.Errorf(
			"IPv6-only network: failed to check the TUN's IPv6 range: %w",
			ulaCheckErr,
		)
	}
	return nil
}

// findULAConflict returns the name of an interface other than the one with
// index tunIndex that has an address inside tunULASite, or "" when there is
// none.
func findULAConflict(tunIndex int) (string, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return "", fmt.Errorf("failed to list interfaces: %w", err)
	}
	addrs := make(map[int][]netip.Addr, len(ifaces))
	names := make(map[int]string, len(ifaces))
	for _, iface := range ifaces {
		list, err := iface.Addrs()
		if err != nil {
			return "", fmt.Errorf("failed to read addresses of %s: %w", iface.Name, err)
		}
		names[iface.Index] = iface.Name
		for _, a := range list {
			if ipNet, ok := a.(*net.IPNet); ok {
				if addr, ok := netip.AddrFromSlice(ipNet.IP); ok {
					addrs[iface.Index] = append(addrs[iface.Index], addr)
				}
			}
		}
	}
	if index, found := ulaConflict(addrs, tunIndex); found {
		return names[index], nil
	}
	return "", nil
}

// gateway4 returns the IPv4 gateway of rt, or the zero Addr when rt has
// none, as on a point-to-point uplink such as PPP.
func gateway4(rt *route.Egress) netip.Addr {
	gw, _ := netip.AddrFromSlice(rt.Gateway.To4())
	return gw
}

// systemScopedDefault returns the scoped default route of the interface
// with index among routes that TUN mode did not add, or nil when there is
// none. A tagged one is the leftover of a run that CleanLeftovers could
// not remove.
func systemScopedDefault(routes []tables.Route, index int) *tables.Route {
	for _, r := range routes {
		if isScopedDefault4(r) && r.Index == index && r.Flags&routeTag == 0 {
			return &r
		}
	}
	return nil
}

// jobsFor builds the jobs that route traffic into the TUN interface named
// tunName, which must exist.
func (n *TUN) jobsFor(
	tunName string,
) ([]NetworkJob, error) {
	info, err := collectNetworkInfo(n, tunName)
	if err != nil {
		return nil, err
	}
	if info.SystemScopedDefault != nil {
		n.logger.Debug().
			Stringer("route", info.SystemScopedDefault).
			Msg("the physical interface has a scoped default route; not adding one")
	}
	if info.ULAConflictIface != "" {
		n.logger.Warn().
			Str("interface", info.ULAConflictIface).
			Stringer("site", tunULASite).
			Msg("an interface has an address in the TUN's IPv6 range; " +
				"IPv6 keeps the system's routes")
	}
	if info.ULACheckErr != nil {
		n.logger.Warn().Err(info.ULACheckErr).
			Msg("failed to check the TUN's IPv6 range; IPv6 keeps the system's routes")
	}
	jobs := buildJobs(n.logger, info)
	thisRun.setRoutes(addedRoutes(jobs))
	return jobs, nil
}

// buildJobs returns the jobs that route traffic into the TUN described by
// info. logger gets the warning of a reset that keeps a scoped default
// route that is no longer this run's. The routes through the TUN come before the scoped default route,
// so that while the scoped default route is there, a tagged route through
// a utun shows CleanLeftovers of another run that this run is alive.
func buildJobs(
	logger zerolog.Logger,
	info *tunNetworkInfoDarwin,
) []NetworkJob {
	var jobs []NetworkJob

	if info.IPv6Only {
		jobs = append(jobs, NetworkJob{
			Description: "bring TUN interface up",
			Apply:       linkUpAction{name: info.TUNName},
			Reset:       linkDownAction{name: info.TUNName},
		})
	} else {
		jobs = append(jobs, ipv4Jobs(logger, info)...)
	}

	// Without ipv6 in ip-family, IPv6 is left to the system's routes, and so it is
	// when another interface has an address in the TUN's ULA range or the
	// check for one fails. With it, the TUN netstack forwards IPv6 or, when
	// that fails, refuses it so that applications fall back to IPv4. The
	// IPv6 jobs are optional: IPv4 keeps working without them. If the
	// address job fails, the forward switch stays on with no IPv6 route,
	// which is harmless. On an IPv6-only network, the TUN gets no IPv4
	// address, only brought up, no IPv4 route job is built, and the IPv6
	// jobs are required, as TUN mode carries nothing without them;
	// collectNetworkInfo then fails instead of leaving IPv6 to the system.
	if info.IPv6Enabled && info.HasIPv6Egress &&
		info.ULAConflictIface == "" && info.ULACheckErr == nil {
		jobs = append(
			jobs,
			ipv6Jobs(logger, info, ipv6.GlobalUnicast)...)
	}

	return jobs
}

// ipv4Jobs returns the IPv4 jobs of buildJobs: the TUN's address, which
// brings it up, the routes into the TUN, and the scoped default route.
func ipv4Jobs(logger zerolog.Logger, info *tunNetworkInfoDarwin) []NetworkJob {
	var jobs []NetworkJob

	jobs = append(jobs, NetworkJob{
		Description: "configure TUN interface address",
		Apply: tunAddrAction{
			name:   info.TUNName,
			local:  info.TunLocal,
			remote: info.TunRemote,
		},
		Reset: linkDownAction{name: info.TUNName},
	})

	for _, t := range info.RouteTargetCIDRs {
		r := tunRoute(info, t)
		jobs = append(jobs, NetworkJob{
			Description: fmt.Sprintf("add CIDR route %s via TUN", t),
			Apply:       addRouteAction{route: r},
			Reset:       deleteRouteAction{route: r},
		})
	}

	// The scoped default route lets sockets bound to the physical
	// interface leave through it. One that is already there serves them
	// as well, and is not this run's to delete. Nor is one that replaced
	// this run's while it ran.
	if info.SystemScopedDefault == nil {
		r := scopedDefaultRoute(info)
		jobs = append(jobs, NetworkJob{
			Description: "add scoped default route via physical interface",
			Apply:       addRouteAction{route: r},
			Reset:       resetScopedDefaultAction{logger: logger, route: r},
		})
	}
	return jobs
}

// ipv6Jobs returns the jobs that route the IPv6 prefix capture into the
// TUN: the TUN's ULA, which the route needs, the switch that makes the TUN
// netstack forward IPv6, the route, and the routes of info.NAT64Prefixes.
// The capture route comes after the switch and shares the group of the ULA
// job, so that a failed ULA skips it; the switch alone moves no traffic.
// The NAT64 routes come last and require that group without joining it: a
// failed ULA or capture route skips them all, while a failed NAT64 route
// skips nothing.
func ipv6Jobs(
	logger zerolog.Logger,
	info *tunNetworkInfoDarwin,
	capture netip.Prefix,
) []NetworkJob {
	r := tunRoute(info, capture)
	jobs := []NetworkJob{
		{
			Description: fmt.Sprintf("add address %s to TUN", tunULA),
			Apply:       tunAddr6Action{name: info.TUNName, addr: tunULA},
			Reset:       tunDelAddr6Action{name: info.TUNName, addr: tunULA.Addr()},
			Optional:    true,
			Group:       ipv6CaptureGroup,
		},
		ipv6ForwardJob(info.IPv6Forwarding),
		{
			Description: fmt.Sprintf("add IPv6 route %s via TUN", capture),
			Apply: ipv6CaptureStartAction{
				add:    addRouteAction{route: r},
				sw:     info.IPv6Forwarding,
				logger: logger,
			},
			Reset:    deleteRouteAction{route: r},
			Optional: true,
			Group:    ipv6CaptureGroup,
		},
	}
	for _, prefix := range info.NAT64Prefixes {
		r := tunRoute(info, prefix)
		jobs = append(jobs, NetworkJob{
			Description:   fmt.Sprintf("add IPv6 route %s via TUN", prefix),
			Apply:         addRouteAction{route: r},
			Reset:         deleteRouteAction{route: r},
			Optional:      true,
			RequiresGroup: ipv6CaptureGroup,
		})
	}
	if info.IPv6Only {
		return requireJobs(jobs)
	}
	return jobs
}

// tunRoute returns the tagged route to dst through the TUN, as
// `route add -net dst -interface tun` adds it.
func tunRoute(info *tunNetworkInfoDarwin, dst netip.Prefix) tables.Route {
	return tables.Route{
		Dst:         dst,
		GatewayLink: info.TUNIndex,
		IfName:      info.TUNName,
		Flags:       routeTag,
	}
}

// scopedDefaultRoute returns the tagged default route scoped to the
// physical interface, through its gateway, or without a gateway through
// the interface itself, as `route add -ifscope phys default gw` adds it.
func scopedDefaultRoute(info *tunNetworkInfoDarwin) tables.Route {
	r := tables.Route{
		Dst:     defaultDst4,
		Gateway: info.Gateway,
		Index:   info.PhysIfaceIndex,
		IfName:  info.PhysIfaceName,
		Flags:   routeTag | unix.RTF_IFSCOPE,
	}
	if !info.Gateway.IsValid() {
		r.GatewayLink = info.PhysIfaceIndex
	}
	return r
}

// addedRoutes returns the routes that jobs add.
func addedRoutes(jobs []NetworkJob) []tables.Route {
	var routes []tables.Route
	for _, job := range jobs {
		switch a := job.Apply.(type) {
		case addRouteAction:
			routes = append(routes, a.route)
		case ipv6CaptureStartAction:
			if add, ok := a.add.(addRouteAction); ok {
				routes = append(routes, add.route)
			}
		}
	}
	return routes
}

// TUNName is the name the TUN device is created with on Darwin. The kernel
// gives the device the first free utun unit.
const TUNName = "utun"

// TUN is the network configuration of the TUN mode on Darwin. It builds
// the jobs that route traffic into the TUN interface of dev.
type TUN struct {
	logger  zerolog.Logger
	dev     TUNDevice
	egress4 *route.Egress
	// egress6 is nil when IPv6 is off.
	egress6 *route.Egress
	// nat64 are the NAT64 prefixes that IPv6 capture routes into the TUN.
	nat64 []netip.Prefix
	ipv6  ipv6Switch
}

// NewTUN returns the TUN network config for TUN mode on Darwin, for the
// TUN server dev, with the IPv4 and IPv6 egresses. fibID is ignored on
// Darwin (FreeBSD-specific). egress6 is nil when IPv6 is off; IPv6 is
// routed into the TUN only when it is not. nat64Prefixes are the NAT64
// prefixes of the network that the IPv6 capture routes into the TUN
// besides 2000::/3.
func NewTUN(
	logger zerolog.Logger,
	dev TUNDevice,
	egress4, egress6 *route.Egress,
	nat64Prefixes []netip.Prefix,
	fibID int,
) (*TUN, error) {
	return &TUN{
		logger:  logger,
		dev:     dev,
		egress4: egress4,
		egress6: egress6,
		nat64:   nat64Prefixes,
		ipv6:    ipv6Switch{dev: dev},
	}, nil
}

// EgressBinder pins the connections that TUN mode dials to the physical
// egress of their family, so they do not loop back into the TUN.
type EgressBinder struct {
	egress4 *route.Egress
	// egress6 is nil when IPv6 is off.
	egress6 *route.Egress
}

// NewEgressBinder returns the EgressBinder for the IPv4 and IPv6 egresses.
// fibID is ignored on Darwin (FreeBSD-specific).
func NewEgressBinder(egress4, egress6 *route.Egress, fibID int) *EgressBinder {
	return &EgressBinder{egress4: egress4, egress6: egress6}
}

// EgressControl returns the socket control that pins a socket to the
// physical interface of rt, as TUN mode needs: its routes would otherwise
// carry the traffic into the TUN. An IPv6 socket is pinned with
// IPV6_BOUND_IF and an IPv4 one with IP_BOUND_IF. The socket's family
// comes from the network that the control is called with, such as "tcp4"
// or "ip6", and from rt's family when the network names none. fibID is not
// used on darwin. It returns nil when rt has no interface. BindDialer pins
// the dialed connections with it, and TUN mode pins the raw sockets of
// fake packets with it too, so the two cannot diverge.
func EgressControl(
	rt *route.Egress,
	fibID int,
) func(network, address string, c syscall.RawConn) error {
	if rt == nil || rt.Iface.Name == "" {
		return nil
	}
	index := rt.Iface.Index
	return func(network, _ string, c syscall.RawConn) error {
		level, opt, optName := unix.IPPROTO_IP, unix.IP_BOUND_IF, "IP_BOUND_IF"
		if socketFamily(network, rt.Family) == netutil.FamilyV6 {
			level, opt, optName = unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, "IPV6_BOUND_IF"
		}
		var sockErr error
		err := c.Control(func(fd uintptr) {
			sockErr = unix.SetsockoptInt(int(fd), level, opt, index)
		})
		if err != nil {
			return fmt.Errorf("failed to control socket: %w", err)
		}
		if sockErr != nil {
			return fmt.Errorf("failed to set %s: %w", optName, sockErr)
		}
		return nil
	}
}

// socketFamily returns the family of a socket of network, as a socket
// control gets it, such as "tcp6", "udp4" or "ip6:tcp", or fallback when
// network names no family.
func socketFamily(network string, fallback netutil.Family) netutil.Family {
	network, _, _ = strings.Cut(network, ":")
	switch {
	case strings.HasSuffix(network, "4"):
		return netutil.FamilyV4
	case strings.HasSuffix(network, "6"):
		return netutil.FamilyV6
	default:
		return fallback
	}
}

// BindDialer pins dialer, which dials targetIP over network, to the egress
// of targetIP's family with EgressControl. It fails when that family has
// no egress.
func (b *EgressBinder) BindDialer(
	dialer *net.Dialer,
	network string,
	targetIP net.IP,
) error {
	rt, err := egressFor(b.egress4, b.egress6, targetIP)
	if err != nil {
		return err
	}
	return bindEgress(dialer, network, targetIP, rt, EgressControl(rt, 0))
}
