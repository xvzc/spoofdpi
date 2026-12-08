//go:build freebsd

package netconfig

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"syscall"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/ipv6"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/sysnet/netif"
	"github.com/xvzc/spoofdpi/internal/sysnet/route"
	"github.com/xvzc/spoofdpi/internal/sysnet/tables"
	"golang.org/x/sys/unix"
)

// tunIfName is the name of the TUN interface on FreeBSD. CleanLeftovers
// finds a run that crashed by it.
const tunIfName = "tun-spoofdpi"

// routeTag is the flag that marks the routes spoofdpi adds, so that
// CleanLeftovers can tell them from the routes of others with the same
// shape.
const routeTag = unix.RTF_PROTO2

type tunNetworkInfoFreeBSD struct {
	FIBID int
	// Gateway is the zero Addr when the default route has no gateway.
	Gateway        netip.Addr
	PhysIfaceName  string
	PhysIfaceIndex int
	// PhysIfaceSubnet is the zero Prefix when the FIB needs no subnet
	// route, as needsFIBSubnetRoute decides.
	PhysIfaceSubnet netip.Prefix
	// PhysIfaceP2P reports a point-to-point interface, such as PPP.
	PhysIfaceP2P bool
	// FIBHasSubnetRoute reports that the FIB already has the kernel's
	// route to PhysIfaceSubnet, as with net.add_addr_allfibs=1.
	FIBHasSubnetRoute bool
	TUNName           string
	TUNIndex          int
	// TunAddr is the TUN's local address with the prefix length of its
	// subnet, or the zero Prefix on an IPv6-only network.
	TunAddr       netip.Prefix
	RouteTargets  []netip.Prefix
	IPv6Enabled   bool
	HasIPv6Egress bool
	// IPv6FIBDefault is the IPv6 default route of the FIB that lets the
	// TUN netstack forward IPv6, as ipv6FIBDefault returns it, or the zero
	// Route when IPv6 is refused.
	IPv6FIBDefault tables.Route
	// NAT64Prefixes are the NAT64 prefixes that the IPv6 jobs route into
	// the TUN besides ipv6.GlobalUnicast.
	NAT64Prefixes []netip.Prefix
	// IPv6Only reports an IPv6-only network: there is no IPv4 egress, so
	// the physical interface fields are zero, no IPv4 route job is built,
	// and the IPv6 jobs are required.
	IPv6Only bool
}

func collectNetworkInfo(
	netConfig *TUN,
	tunName string,
) (*tunNetworkInfoFreeBSD, error) {
	tunIface, err := net.InterfaceByName(tunName)
	if err != nil {
		return nil, fmt.Errorf("failed to get TUN interface %s: %w", tunName, err)
	}

	ipv6Only := netConfig.egress4 == nil
	var phys physIfaceInfo
	if !ipv6Only {
		if phys, err = collectPhysIfaceInfo(netConfig); err != nil {
			return nil, err
		}
	}

	var tunAddr netip.Prefix
	if !ipv6Only {
		if tunAddr, err = tunAddress4(); err != nil {
			return nil, err
		}
	}

	// The TUN's own /30 needs no route job: the address below is set with
	// its prefix length, so the kernel adds the /30 interface route.
	routeTargets := mainFIBTargetsV4
	if ipv6Only {
		routeTargets = nil
	}

	// Runs before the TUN routes exist, so it sees the system's own route.
	hasIPv6Egress := route.IPv6Egress()
	ipv6Routable := netConfig.egress6 != nil && hasIPv6Egress

	var fibDefault6 tables.Route
	var fibDefault6Err error
	if ipv6Routable {
		fibDefault6, fibDefault6Err = collectIPv6FIBDefault(netConfig, tunIface.Index)
	}
	switch {
	case ipv6Only:
		if err := checkIPv6OnlyRoutable(ipv6Routable, fibDefault6Err); err != nil {
			return nil, err
		}
	case fibDefault6Err != nil:
		netConfig.logger.Warn().Err(fibDefault6Err).Msg("IPv6 is refused")
	}

	return &tunNetworkInfoFreeBSD{ //exhaustruct:enforce
		FIBID:             netConfig.fibID,
		Gateway:           phys.gateway,
		PhysIfaceName:     phys.name,
		PhysIfaceIndex:    phys.index,
		PhysIfaceSubnet:   phys.subnet,
		PhysIfaceP2P:      phys.p2p,
		FIBHasSubnetRoute: phys.fibHasSubnetRoute,
		TUNName:           tunName,
		TUNIndex:          tunIface.Index,
		TunAddr:           tunAddr,
		RouteTargets:      routeTargets,
		IPv6Enabled:       netConfig.egress6 != nil,
		HasIPv6Egress:     hasIPv6Egress,
		IPv6FIBDefault:    fibDefault6,
		NAT64Prefixes:     netConfig.nat64,
		IPv6Only:          ipv6Only,
	}, nil
}

// checkIPv6OnlyRoutable returns an error when IPv6 cannot be routed into
// the TUN on an IPv6-only network, where TUN mode carries nothing without
// it: IPv6 is off or the host has no IPv6 route to the internet
// (ipv6Routable), or fibDefault6Err tells why the FIB cannot get its IPv6
// default route, so that the TUN netstack would refuse IPv6.
func checkIPv6OnlyRoutable(ipv6Routable bool, fibDefault6Err error) error {
	switch {
	case !ipv6Routable:
		return errors.New("IPv6-only network: no IPv6 route to the internet was found")
	case fibDefault6Err != nil:
		return fmt.Errorf(
			"IPv6-only network: the TUN cannot forward IPv6: %w", fibDefault6Err,
		)
	}
	return nil
}

// tunAddress4 returns the TUN's IPv4 address, the first of a /30 that
// FindSafeCIDR chooses, with the prefix length of that subnet.
func tunAddress4() (netip.Prefix, error) {
	cidr, err := route.FindSafeCIDR()
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("failed to find safe subnet: %w", err)
	}
	tunSubnet, err := netip.ParsePrefix(cidr)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("failed to parse safe subnet %s: %w", cidr, err)
	}
	tunLocalIP, err := route.AddrInCIDR(cidr, 1)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("failed to get %dth ip in %s: %w", 1, cidr, err)
	}
	tunLocalAddr, err := netip.ParseAddr(tunLocalIP)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf(
			"failed to parse TUN address %s: %w",
			tunLocalIP,
			err,
		)
	}
	return netip.PrefixFrom(tunLocalAddr, tunSubnet.Bits()), nil
}

// physIfaceInfo is what collectNetworkInfo collects of the physical
// interface of the IPv4 egress.
type physIfaceInfo struct {
	name  string
	index int
	// gateway is the zero Addr when the default route has no gateway.
	gateway netip.Addr
	p2p     bool
	// subnet is the zero Prefix when the FIB needs no subnet route.
	subnet            netip.Prefix
	fibHasSubnetRoute bool
}

// collectPhysIfaceInfo collects the physical interface of the IPv4 egress
// of netConfig, and checks that the FIB of netConfig is free for its IPv4 routes.
func collectPhysIfaceInfo(
	netConfig *TUN,
) (physIfaceInfo, error) {
	fibRoutes, err := tables.Routes(netutil.FamilyV4, netConfig.fibID)
	if err != nil {
		return physIfaceInfo{}, fmt.Errorf(
			"failed to read the routes of FIB %d: %w",
			netConfig.fibID,
			err,
		)
	}
	var gateway netip.Addr
	if gw := gatewayIP(netConfig.egress4); gw != "" {
		gateway, err = netip.ParseAddr(gw)
		if err != nil {
			return physIfaceInfo{}, fmt.Errorf("failed to parse gateway %s: %w", gw, err)
		}
		gateway = gateway.Unmap()
	}
	physIfaceP2P := netConfig.egress4.Iface.Flags&net.FlagPointToPoint != 0
	var physIfaceSubnet netip.Prefix
	if needsFIBSubnetRoute(physIfaceP2P, gateway) {
		physIfaceSubnet, err = getInterfaceSubnet(netConfig.egress4.Iface.Name)
		if err != nil {
			return physIfaceInfo{}, fmt.Errorf("failed to get interface subnet: %w", err)
		}
	}
	if err := checkFIBUnused(netConfig.fibID, fibRoutes, physIfaceSubnet); err != nil {
		return physIfaceInfo{}, err
	}
	return physIfaceInfo{
		name:    netConfig.egress4.Iface.Name,
		index:   netConfig.egress4.Iface.Index,
		gateway: gateway,
		p2p:     physIfaceP2P,
		subnet:  physIfaceSubnet,
		fibHasSubnetRoute: hasKernelSubnetRoute(
			fibRoutes,
			physIfaceSubnet,
			netConfig.egress4.Iface.Index,
		),
	}, nil
}

// collectIPv6FIBDefault reads what ipv6FIBDefault needs for the FIB of
// netConfig and returns its result. tunIndex is the TUN's interface index.
func collectIPv6FIBDefault(
	netConfig *TUN,
	tunIndex int,
) (tables.Route, error) {
	addrs, err := interfaceAddrs()
	if err != nil {
		return tables.Route{}, err
	}
	var conflictName string
	if index, found := ulaConflict(addrs, tunIndex); found {
		conflictName = strconv.Itoa(index)
		if iface, err := net.InterfaceByIndex(index); err == nil {
			conflictName = iface.Name
		}
	}
	fibRoutes6, err := tables.Routes(netutil.FamilyV6, netConfig.fibID)
	if err != nil {
		return tables.Route{}, fmt.Errorf(
			"failed to read the IPv6 routes of FIB %d: %w",
			netConfig.fibID,
			err,
		)
	}
	return ipv6FIBDefault(netConfig.fibID, netConfig.egress6, fibRoutes6, conflictName)
}

// ipv6FIBDefault returns the tagged IPv6 default route of fib through
// egress6, which spoofdpi's own IPv6 sockets take, or an error that tells
// why IPv6 is refused instead: ulaConflictIface, the name of an interface
// with an address in tunULASite or "", has one, fibRoutes6, the IPv6
// routes of fib, hold a default route, or egress6 has a global gateway.
// The default route of an earlier run that CleanLeftovers would have
// removed means that it could not, and the error tells how to remove it by
// hand. A link-local gateway leaves through the interface of egress6, its
// scope; without a gateway, the route leaves through that interface itself.
func ipv6FIBDefault(
	fib int,
	egress6 *route.Egress,
	fibRoutes6 []tables.Route,
	ulaConflictIface string,
) (tables.Route, error) {
	if ulaConflictIface != "" {
		return tables.Route{}, fmt.Errorf(
			"interface %s has an address in %s, which the TUN takes its "+
				"IPv6 address %s from",
			ulaConflictIface, tunULASite, tunULA.Addr(),
		)
	}
	for _, r := range fibRoutes6 {
		if r.Dst.Bits() != 0 {
			continue
		}
		if isTaggedRoute(r) && isFIBRouteShape6(r) {
			return tables.Route{}, fmt.Errorf(
				"FIB %d still has the IPv6 default route %s of an earlier "+
					"spoofdpi run, which could not be removed; remove it with '%s'",
				fib, r, manualRouteDelete(fib, r),
			)
		}
		return tables.Route{}, fmt.Errorf(
			"FIB %d already has an IPv6 default route %s",
			fib, r,
		)
	}
	r := tables.Route{
		Dst:   netip.PrefixFrom(netip.IPv6Unspecified(), 0),
		Flags: routeTag,
	}
	switch {
	case egress6.Gateway == nil:
		r.GatewayLink = egress6.Iface.Index
		r.IfName = egress6.Iface.Name
	case egress6.Zone != "":
		gateway, ok := netip.AddrFromSlice(egress6.Gateway)
		if !ok {
			return tables.Route{}, fmt.Errorf(
				"invalid IPv6 gateway %s", egress6.GatewayString(),
			)
		}
		r.Gateway = gateway
		r.GatewayScope = egress6.Iface.Index
	default:
		return tables.Route{}, fmt.Errorf(
			"the IPv6 gateway %s is not link-local, which is not supported",
			egress6.GatewayString(),
		)
	}
	return r, nil
}

// interfaceAddrs returns the addresses of every interface by interface
// index.
func interfaceAddrs() (map[int][]netip.Addr, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("failed to list the interfaces: %w", err)
	}
	addrs := make(map[int][]netip.Addr, len(ifaces))
	for _, iface := range ifaces {
		ifaceAddrs, err := iface.Addrs()
		if err != nil {
			return nil, fmt.Errorf(
				"failed to get the addresses of %s: %w", iface.Name, err,
			)
		}
		for _, a := range ifaceAddrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			if addr, ok := netip.AddrFromSlice(ipnet.IP); ok {
				addrs[iface.Index] = append(addrs[iface.Index], addr)
			}
		}
	}
	return addrs, nil
}

// checkFIBUnused returns an error when fibRoutes, the IPv4 routes of fib,
// show that fib is not free for this run: it has a default route, or an
// untagged route to subnet, the physical interface's subnet, which the
// subnet route job would fail to add. subnet is the zero Prefix when no
// such job runs. Other routes do not count: the rc scripts add a loopback
// route to every FIB, and a route that clashes with a job fails that job.
// The kernel's own route to subnet does not count either, which
// hasKernelSubnetRoute tells. A default route that CleanLeftovers would
// have removed means that it could not, and the error tells how to remove
// it by hand.
func checkFIBUnused(fib int, fibRoutes []tables.Route, subnet netip.Prefix) error {
	for _, r := range fibRoutes {
		if r.Dst.Bits() != 0 {
			if subnet.IsValid() && r.Dst == subnet && !isTaggedRoute(r) &&
				r.Flags&(unix.RTF_STATIC|unix.RTF_GATEWAY) != 0 {
				return fmt.Errorf(
					"FIB %d is already in use: it has the route %s; "+
						"set freebsd-fib to a FIB that only spoofdpi uses, "+
						"or remove the route with '%s'",
					fib, r, manualRouteDelete(fib, r),
				)
			}
			continue
		}
		if isTaggedRoute(r) && isFIBRouteShape(r) {
			return fmt.Errorf(
				"FIB %d still has the default route %s of an earlier spoofdpi "+
					"run, which could not be removed; remove it with '%s'",
				fib, r, manualRouteDelete(fib, r),
			)
		}
		return fmt.Errorf(
			"FIB %d is already in use: it has the default route %s; "+
				"set freebsd-fib to a FIB that only spoofdpi uses",
			fib, r,
		)
	}
	return nil
}

// hasKernelSubnetRoute reports whether fibRoutes hold the route that the
// kernel adds for an address of the interface physIndex in subnet, which
// it adds to every FIB with net.add_addr_allfibs=1.
func hasKernelSubnetRoute(
	fibRoutes []tables.Route,
	subnet netip.Prefix,
	physIndex int,
) bool {
	if !subnet.IsValid() {
		return false
	}
	return slices.ContainsFunc(fibRoutes, func(r tables.Route) bool {
		return r.Dst == subnet && r.Index == physIndex &&
			r.Flags&(unix.RTF_STATIC|unix.RTF_GATEWAY) == 0
	})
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
	rememberRun(runInfo{FIB: info.FIBID, TUNName: info.TUNName, TUNIndex: info.TUNIndex})
	return buildJobs(info, &n.ipv6, n.logger), nil
}

// buildJobs returns the jobs that route traffic into the TUN described by
// info. Every route they add carries routeTag. sw is the switch that the
// IPv6 jobs turn on, so that the TUN netstack forwards IPv6, and logger
// logs what the netstack does with the IPv6 routed into the TUN.
func buildJobs(
	info *tunNetworkInfoFreeBSD,
	sw *ipv6Switch,
	logger zerolog.Logger,
) []NetworkJob {
	var jobs []NetworkJob

	// wireguard-go puts the FreeBSD tun into IFF_BROADCAST mode, so a
	// destination address would be read as the broadcast address. The
	// address goes without one, with the /30 chosen by FindSafeCIDR as its
	// netmask. The TUN cannot be destroyed while spoofdpi holds it open, so
	// the reset only removes the address; closing the TUN at shutdown
	// destroys it. The job also brings the TUN up. On an IPv6-only network
	// the TUN gets no IPv4 address and is only brought up.
	if info.IPv6Only {
		jobs = append(jobs, NetworkJob{
			Description: "bring TUN interface up",
			Apply:       linkUpAction{Name: info.TUNName},
			Reset:       linkDownAction{Name: info.TUNName},
		})
	} else {
		jobs = append(jobs, NetworkJob{
			Description: "configure TUN interface address",
			Apply:       tunAddressAddAction{Name: info.TUNName, Addr: info.TunAddr},
			Reset: tunAddressDeleteAction{
				Name: info.TUNName,
				Addr: info.TunAddr.Addr(),
			},
		})
		jobs = append(jobs, ipv4RouteJobs(info)...)
	}

	// Without ipv6 in ip-family, IPv6 is left to the system's routes. With it, the TUN
	// netstack forwards IPv6 through the FIB's IPv6 default route, or
	// refuses it without one, so that applications fall back to IPv4. The
	// IPv6 jobs are optional: IPv4 keeps working without them. On an
	// IPv6-only network, the IPv4 route jobs are left out and the IPv6 jobs
	// are required, as TUN mode carries nothing without them.
	if info.IPv6Enabled && info.HasIPv6Egress {
		jobs = append(jobs, ipv6Jobs(info, sw, logger, ipv6.GlobalUnicast)...)
	}

	return jobs
}

// ipv4RouteJobs returns the IPv4 route jobs of buildJobs: the FIB's subnet
// and default routes, which spoofdpi's own IPv4 sockets take, and the
// routes into the TUN.
func ipv4RouteJobs(info *tunNetworkInfoFreeBSD) []NetworkJob {
	var jobs []NetworkJob

	// With the kernel's own route to the subnet in the FIB, the job would
	// fail as a duplicate, and its reset would delete the kernel's route.
	if needsFIBSubnetRoute(info.PhysIfaceP2P, info.Gateway) && !info.FIBHasSubnetRoute {
		jobs = append(jobs, routeJob(
			"add FIB subnet route",
			info.FIBID,
			tables.Route{
				Dst:         info.PhysIfaceSubnet,
				GatewayLink: info.PhysIfaceIndex,
				IfName:      info.PhysIfaceName,
				Flags:       routeTag,
			},
		))
	}

	// Without a gateway, the FIB default route leaves through the
	// interface itself.
	fibDefault := tables.Route{
		Dst:     netip.PrefixFrom(netip.IPv4Unspecified(), 0),
		Gateway: info.Gateway,
		Flags:   routeTag,
	}
	if !info.Gateway.IsValid() {
		fibDefault.GatewayLink = info.PhysIfaceIndex
		fibDefault.IfName = info.PhysIfaceName
	}
	jobs = append(jobs, routeJob("add FIB default route", info.FIBID, fibDefault))

	for _, t := range info.RouteTargets {
		jobs = append(jobs, routeJob(
			fmt.Sprintf("add CIDR route %s via TUN", t),
			mainFIB,
			tunRoute(t, info),
		))
	}
	return jobs
}

// ipv6Jobs returns the IPv6 jobs of buildJobs, whose capture route sends
// capture of the main FIB into the TUN: the egress jobs when
// info.IPv6FIBDefault is set, then the capture route and the routes of
// info.NAT64Prefixes.
func ipv6Jobs(
	info *tunNetworkInfoFreeBSD,
	sw *ipv6Switch,
	logger zerolog.Logger,
	capture netip.Prefix,
) []NetworkJob {
	var jobs []NetworkJob
	if info.IPv6FIBDefault.Dst.IsValid() {
		jobs = append(jobs, ipv6EgressJobs(info, sw)...)
	}
	captureJob := routeJob(
		fmt.Sprintf("add IPv6 route %s via TUN", capture),
		mainFIB,
		tunRoute(capture, info),
	)
	captureJob.Apply = ipv6CaptureStartAction{
		add:    captureJob.Apply,
		sw:     sw,
		logger: logger,
	}
	captureJob.Optional = true
	captureJob.Group = ipv6CaptureGroup
	jobs = append(jobs, captureJob)

	// The NAT64 routes come after the capture route and require its group
	// without joining it: a failed capture route skips them all, while a
	// failed NAT64 route skips nothing.
	for _, prefix := range info.NAT64Prefixes {
		job := routeJob(
			fmt.Sprintf("add IPv6 route %s via TUN", prefix),
			mainFIB,
			tunRoute(prefix, info),
		)
		job.Optional = true
		job.RequiresGroup = ipv6CaptureGroup
		jobs = append(jobs, job)
	}
	if info.IPv6Only {
		return requireJobs(jobs)
	}
	return jobs
}

// ipv6EgressJobs returns the jobs of ipv6EgressGroup, which let the TUN
// netstack forward IPv6 and turn sw on last. The TUN's unique local
// address is not needed to route into the TUN, but applications pick it as
// their IPv6 source address. The FIB's IPv6 default route carries
// spoofdpi's own IPv6 sockets out of the physical interface.
func ipv6EgressJobs(info *tunNetworkInfoFreeBSD, sw *ipv6Switch) []NetworkJob {
	address := NetworkJob{
		Description: "configure TUN interface IPv6 address",
		Apply:       tunAddress6AddAction{Name: info.TUNName, Addr: tunULA},
		Reset:       tunAddress6DeleteAction{Name: info.TUNName, Addr: tunULA.Addr()},
	}
	fibDefault := routeJob("add FIB IPv6 default route", info.FIBID, info.IPv6FIBDefault)
	jobs := []NetworkJob{address, fibDefault}
	for i := range jobs {
		jobs[i].Optional = true
		jobs[i].Group = ipv6EgressGroup
	}
	return append(jobs, ipv6ForwardJob(sw))
}

// mainFIB is the FIB of the processes that do not set one, whose traffic
// the TUN captures.
const mainFIB = 0

// mainFIBTargetsV4 are the IPv4 destinations routed into the TUN in the
// main FIB. Together they cover all addresses, and each is longer than the
// default route, so they win over it without replacing it.
var mainFIBTargetsV4 = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/1"),
	netip.MustParsePrefix("128.0.0.0/1"),
}

// tunRoute returns the tagged route of dst through the TUN of info, as
// `route add -net dst -interface tun` adds it.
func tunRoute(dst netip.Prefix, info *tunNetworkInfoFreeBSD) tables.Route {
	return tables.Route{
		Dst:         dst,
		GatewayLink: info.TUNIndex,
		IfName:      info.TUNName,
		Flags:       routeTag,
	}
}

// routeJob returns the job that adds r to fib and deletes it again. It
// sets the FIB of r to fib, whatever r carries. The delete carries the
// gateway of r, so it removes only that route.
func routeJob(description string, fib int, r tables.Route) NetworkJob {
	r.FIB = fib
	return NetworkJob{
		Description: description,
		Apply:       routeAddAction{Route: r},
		Reset:       routeDeleteAction{Route: r},
	}
}

// routeAddAction adds Route to the routing table of its FIB.
type routeAddAction struct {
	Route tables.Route
}

func (a routeAddAction) Run() error {
	return tables.AddRoute(a.Route)
}

func (a routeAddAction) String() string {
	return fmt.Sprintf("add route %s to fib %d", a.Route, a.Route.FIB)
}

// routeDeleteAction deletes Route from the routing table of its FIB.
type routeDeleteAction struct {
	Route tables.Route
}

func (a routeDeleteAction) Run() error {
	return tables.DeleteRoute(a.Route)
}

func (a routeDeleteAction) String() string {
	return fmt.Sprintf("delete route %s from fib %d", a.Route, a.Route.FIB)
}

// tunAddressAddAction sets Addr on the interface Name and brings it up, as
// `ifconfig Name inet Addr up` does.
type tunAddressAddAction struct {
	Name string
	Addr netip.Prefix
}

func (a tunAddressAddAction) Run() error {
	if err := netif.AddAddress(netif.Address{Name: a.Name, Local: a.Addr}); err != nil {
		return err
	}
	return netif.SetUp(a.Name)
}

func (a tunAddressAddAction) String() string {
	return fmt.Sprintf("set address %s on %s and bring it up", a.Addr, a.Name)
}

// linkUpAction brings the interface Name up, as `ifconfig Name up` does.
type linkUpAction struct {
	Name string
}

func (a linkUpAction) Run() error {
	return netif.SetUp(a.Name)
}

func (a linkUpAction) String() string {
	return "bring " + a.Name + " up"
}

// linkDownAction brings the interface Name down, as `ifconfig Name down`
// does.
type linkDownAction struct {
	Name string
}

func (a linkDownAction) Run() error {
	return netif.SetDown(a.Name)
}

func (a linkDownAction) String() string {
	return "bring " + a.Name + " down"
}

// tunAddress6AddAction adds the IPv6 address Addr to the interface Name,
// as `ifconfig Name inet6 Addr alias` does.
type tunAddress6AddAction struct {
	Name string
	Addr netip.Prefix
}

func (a tunAddress6AddAction) Run() error {
	return netif.AddAddress(netif.Address{Name: a.Name, Local: a.Addr})
}

func (a tunAddress6AddAction) String() string {
	return fmt.Sprintf("add address %s to %s", a.Addr, a.Name)
}

// tunAddress6DeleteAction deletes the IPv6 address Addr from the interface
// Name.
type tunAddress6DeleteAction struct {
	Name string
	Addr netip.Addr
}

func (a tunAddress6DeleteAction) Run() error {
	return netif.DeleteAddress(netif.Address{
		Name:  a.Name,
		Local: netip.PrefixFrom(a.Addr, a.Addr.BitLen()),
	})
}

func (a tunAddress6DeleteAction) String() string {
	return fmt.Sprintf("delete address %s from %s", a.Addr, a.Name)
}

// tunAddressDeleteAction deletes Addr from the interface Name, which also
// removes the route to its subnet.
type tunAddressDeleteAction struct {
	Name string
	Addr netip.Addr
}

func (a tunAddressDeleteAction) Run() error {
	return netif.DeleteAddress(netif.Address{
		Name:  a.Name,
		Local: netip.PrefixFrom(a.Addr, a.Addr.BitLen()),
	})
}

func (a tunAddressDeleteAction) String() string {
	return fmt.Sprintf("delete address %s from %s", a.Addr, a.Name)
}

// needsFIBSubnetRoute reports whether the FIB needs a route to the
// physical interface's subnet, given whether the interface is
// point-to-point and its gateway, the zero Addr when there is none. A
// point-to-point interface without a gateway reaches the internet through
// the interface itself, so its subnet needs no route; with a gateway, the
// FIB keeps the subnet route that reaches that gateway.
func needsFIBSubnetRoute(physIfaceP2P bool, gateway netip.Addr) bool {
	return !physIfaceP2P || gateway.IsValid()
}

// TUNName is the name the TUN device is created with on FreeBSD.
const TUNName = tunIfName

// TUN is the network configuration of the TUN mode on FreeBSD. It builds
// the jobs that route traffic into the TUN interface of dev.
type TUN struct {
	logger  zerolog.Logger
	dev     TUNDevice
	egress4 *route.Egress
	// egress6 is nil when IPv6 is off.
	egress6 *route.Egress
	// nat64 are the NAT64 prefixes that IPv6 capture routes into the TUN.
	nat64 []netip.Prefix
	fibID int
	ipv6  ipv6Switch
}

// NewTUN returns the TUN network config for TUN mode on FreeBSD, for the
// TUN server dev, with the IPv4 and IPv6 egresses, which routes spoofdpi's
// own traffic through FIB fibID. It fails when the kernel has no such FIB.
// egress6 is nil when IPv6 is off; IPv6 is routed into the TUN only when
// it is not. nat64Prefixes are the NAT64 prefixes of the network that the
// IPv6 capture routes into the TUN besides 2000::/3.
func NewTUN(
	logger zerolog.Logger,
	dev TUNDevice,
	egress4, egress6 *route.Egress,
	nat64Prefixes []netip.Prefix,
	fibID int,
) (*TUN, error) {
	fibs, err := unix.SysctlUint32("net.fibs")
	if err != nil {
		return nil, fmt.Errorf("failed to read net.fibs: %w", err)
	}
	// security.jail.vnet is 1 only in a VNET jail; a failed read counts as
	// 0.
	vnetJail, _ := unix.SysctlUint32("security.jail.vnet")
	if err := checkFIBNumber(fibID, int(fibs), vnetJail == 1); err != nil {
		return nil, err
	}

	return &TUN{
		logger:  logger,
		dev:     dev,
		egress4: egress4,
		egress6: egress6,
		nat64:   nat64Prefixes,
		fibID:   fibID,
		ipv6:    ipv6Switch{dev: dev},
	}, nil
}

// checkFIBNumber returns an error unless fib is a FIB other than the main
// one among the fibs FIBs of the kernel (net.fibs). vnetJail reports that
// spoofdpi runs in a VNET jail (security.jail.vnet), whose net.fibs is its
// own; other jails share the host's.
func checkFIBNumber(fib, fibs int, vnetJail bool) error {
	if fib >= 1 && fib < fibs {
		return nil
	}
	need := max(fib+1, 2)
	err := fmt.Errorf(
		"freebsd-fib %d is not available: the kernel has %d FIBs (net.fibs), "+
			"and spoofdpi needs one of FIBs 1 to net.fibs-1 for itself alone; "+
			"to add FIBs, run 'sysctl net.fibs=%d' or set net.fibs in "+
			"/boot/loader.conf",
		fib, fibs, need,
	)
	if vnetJail {
		err = fmt.Errorf(
			"%w; net.fibs is per jail in a VNET jail, so raise it inside the "+
				"jail with 'sysctl net.fibs=%d'",
			err, need,
		)
	}
	return err
}

// EgressBinder pins the connections that TUN mode dials to FIB fibID, whose
// default route is the physical egress, so they do not loop back into the
// TUN.
type EgressBinder struct {
	egress4 *route.Egress
	// egress6 is nil when IPv6 is off.
	egress6 *route.Egress
	fibID   int
}

// NewEgressBinder returns the EgressBinder for the IPv4 and IPv6 egresses
// and FIB fibID. It binds nothing when fibID is not positive.
func NewEgressBinder(egress4, egress6 *route.Egress, fibID int) *EgressBinder {
	return &EgressBinder{egress4: egress4, egress6: egress6, fibID: fibID}
}

// EgressControl returns the socket control that puts a socket in FIB
// fibID with SO_SETFIB, whose default route is the physical one, as TUN
// mode needs: the main FIB's routes would otherwise carry the traffic into
// the TUN. The FIB applies to IPv4 and IPv6 sockets alike, so rt, of
// either family, is not used on FreeBSD. It returns nil when fibID is not
// positive. BindDialer pins the dialed connections with it, and TUN mode
// pins the raw sockets of fake packets with it too, so the two cannot
// diverge.
func EgressControl(
	rt *route.Egress,
	fibID int,
) func(network, address string, c syscall.RawConn) error {
	if fibID <= 0 {
		return nil
	}
	return func(_, _ string, c syscall.RawConn) error {
		var sockErr error
		err := c.Control(func(fd uintptr) {
			sockErr = syscall.SetsockoptInt(
				int(fd),
				syscall.SOL_SOCKET,
				syscall.SO_SETFIB,
				fibID,
			)
		})
		if err != nil {
			return fmt.Errorf("failed to control socket: %w", err)
		}
		if sockErr != nil {
			return setFIBError(fibID, sockErr)
		}
		return nil
	}
}

// setFIBError returns the error of setting SO_SETFIB to fib that failed
// with err. The kernel fails with EINVAL for a FIB it does not have, so the
// error then tells where to raise net.fibs, inside a jail too.
func setFIBError(fib int, err error) error {
	err = fmt.Errorf("failed to set SO_SETFIB to %d: %w", fib, err)
	if errors.Is(err, unix.EINVAL) {
		err = fmt.Errorf(
			"%w; FIB %d may not exist: raise net.fibs to at least %d, "+
				"inside the jail when spoofdpi runs in a VNET jail",
			err, fib, fib+1,
		)
	}
	return err
}

// BindDialer puts dialer, which dials targetIP over network, in FIB
// b.fibID with EgressControl, from the egress of targetIP's family. It
// does nothing when b.fibID is not positive, and fails when that family
// has no egress.
func (b *EgressBinder) BindDialer(
	dialer *net.Dialer,
	network string,
	targetIP net.IP,
) error {
	if b.fibID <= 0 {
		return nil
	}
	rt, err := egressFor(b.egress4, b.egress6, targetIP)
	if err != nil {
		return err
	}
	return bindEgress(dialer, network, targetIP, rt, EgressControl(rt, b.fibID))
}

// getInterfaceSubnet returns the subnet of the first IPv4 address of the
// interface ifaceName.
func getInterfaceSubnet(ifaceName string) (netip.Prefix, error) {
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("failed to get interface %s: %w", ifaceName, err)
	}

	addrs, err := iface.Addrs()
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("failed to get interface addresses: %w", err)
	}

	for _, addr := range addrs {
		if ipnet, ok := addr.(*net.IPNet); ok && ipnet.IP.To4() != nil {
			ip, _ := netip.AddrFromSlice(ipnet.IP.To4())
			ones, _ := ipnet.Mask.Size()
			return netip.PrefixFrom(ip, ones).Masked(), nil
		}
	}

	return netip.Prefix{}, fmt.Errorf("no IPv4 address found on interface %s", ifaceName)
}
