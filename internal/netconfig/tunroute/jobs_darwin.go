//go:build darwin

package tunroute

import (
	"errors"
	"fmt"
	"net"
	"net/netip"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/ipv6"
	"github.com/xvzc/spoofdpi/internal/netconfig"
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
	// IPv6Only reports that no IPv4 is routed into the TUN, as
	// Options.ipv6OnlyCause tells why, so the IPv4 fields are zero, no
	// IPv4 job is built, and the IPv6 jobs are required.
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

	opts := netConfig.opts
	ipv6Only := opts.ipv6OnlyCause() != ""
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
	if opts.Egress6 != nil && hasIPv6Egress {
		ulaConflictIface, ulaCheckErr = findULAConflict(tunIface.Index)
	}
	if ipv6Only {
		err := ipv6OnlyRoutableDarwin(
			opts.Egress6 != nil && hasIPv6Egress, ulaConflictIface, ulaCheckErr,
		)
		if err != nil {
			return nil, opts.ipv6OnlyError(err)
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
		IPv6Enabled:         opts.Egress6 != nil,
		HasIPv6Egress:       hasIPv6Egress,
		ULAConflictIface:    ulaConflictIface,
		ULACheckErr:         ulaCheckErr,
		IPv6Forwarding:      &netConfig.ipv6,
		NAT64Prefixes:       opts.NAT64Prefixes,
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
	physIface := netConfig.opts.Egress4.Iface

	return ipv4InfoDarwin{
		gateway:   gateway4(netConfig.opts.Egress4),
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
// the TUN while no IPv4 is, where TUN mode carries nothing without it:
// hasIPv6Egress is false, when IPv6 is off or the host has no IPv6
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
		return errors.New("no IPv6 route to the internet was found")
	case ulaConflictIface != "":
		return fmt.Errorf(
			"interface %s has an address in %s, "+
				"which the TUN takes its IPv6 address from",
			ulaConflictIface, tunULASite,
		)
	case ulaCheckErr != nil:
		return fmt.Errorf(
			"failed to check the TUN's IPv6 range: %w",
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
) ([]netconfig.NetworkJob, error) {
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
) []netconfig.NetworkJob {
	var jobs []netconfig.NetworkJob

	if info.IPv6Only {
		jobs = append(jobs, netconfig.NetworkJob{
			Description: "bring TUN interface up",
			Apply:       linkUpAction{name: info.TUNName},
			Reset:       linkDownAction{name: info.TUNName},
		})
	} else {
		jobs = append(jobs, ipv4Jobs(logger, info)...)
	}

	// Without an IPv6 egress, IPv6 is left to the system's routes, and so
	// it is when another interface has an address in the TUN's ULA range
	// or the check for one fails. Otherwise the TUN netstack forwards IPv6
	// or, when that fails, refuses it so that applications fall back to IPv4. The
	// IPv6 jobs are optional: IPv4 keeps working without them. If the
	// address job fails, the forward switch stays on with no IPv6 route,
	// which is harmless. When no IPv4 is routed into the TUN (IPv6Only),
	// the TUN gets no IPv4 address, only brought up, no IPv4 route job is
	// built, and the IPv6 jobs are required, as TUN mode carries nothing
	// without them; collectNetworkInfo then fails instead of leaving IPv6
	// to the system.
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
func ipv4Jobs(
	logger zerolog.Logger,
	info *tunNetworkInfoDarwin,
) []netconfig.NetworkJob {
	var jobs []netconfig.NetworkJob

	jobs = append(jobs, netconfig.NetworkJob{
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
		jobs = append(jobs, netconfig.NetworkJob{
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
		jobs = append(jobs, netconfig.NetworkJob{
			Description: "add scoped default route via physical interface",
			Apply:       addRouteAction{route: r},
			Reset:       resetScopedDefaultAction{logger: logger, route: r},
		})
	}
	return jobs
}

// ipv6Jobs returns the jobs that route the IPv6 prefix capture into the
// TUN: the TUN's ULA, which the routes need, the switch that makes the TUN
// netstack forward IPv6, the capture route, and the routes of
// info.NAT64Prefixes. The capture route comes after the switch and shares
// the group of the ULA job, so that a failed ULA skips it; the switch alone
// moves no traffic. The NAT64 routes come last and require that group
// without joining it: a failed ULA or capture route skips them all, while a
// failed NAT64 route skips nothing.
func ipv6Jobs(
	logger zerolog.Logger,
	info *tunNetworkInfoDarwin,
	capture netip.Prefix,
) []netconfig.NetworkJob {
	r := tunRoute(info, capture)
	jobs := []netconfig.NetworkJob{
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
		jobs = append(jobs, netconfig.NetworkJob{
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
func addedRoutes(jobs []netconfig.NetworkJob) []tables.Route {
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

// DeviceName is the name the TUN device is created with on Darwin. The
// kernel gives the device the first free utun unit.
const DeviceName = "utun"

// TUN is the network configuration of the TUN mode on Darwin. It builds
// the jobs that route traffic into the TUN interface of dev.
type TUN struct {
	logger zerolog.Logger
	dev    Device
	opts   Options
	ipv6   ipv6Switch
}

// New returns the TUN network config for TUN mode on Darwin, for the
// TUN server dev, which routes into the TUN what opts tell. It fails when
// opts route nothing into the TUN. Darwin ignores opts.FreeBSDFIB.
func New(
	logger zerolog.Logger,
	dev Device,
	opts Options,
) (*TUN, error) {
	if err := opts.checkCapture(); err != nil {
		return nil, err
	}
	return &TUN{
		logger: logger,
		dev:    dev,
		opts:   opts,
		ipv6:   ipv6Switch{dev: dev},
	}, nil
}
