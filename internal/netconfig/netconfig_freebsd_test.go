//go:build freebsd

package netconfig

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/sysnet/route"
	"github.com/xvzc/spoofdpi/internal/sysnet/tables"
	"golang.org/x/sys/unix"
)

const (
	testTUNIndex  = 7
	testPhysIndex = 2
)

var (
	testDefaultDst = netip.MustParsePrefix("0.0.0.0/0")
	testTunAddr    = netip.MustParsePrefix("10.200.0.1/30")
)

// testRouteJob returns the job that adds r, with its FIB set to fib, to
// that FIB and deletes it again.
func testRouteJob(description string, fib int, r tables.Route) NetworkJob {
	r.FIB = fib
	return NetworkJob{
		Description: description,
		Apply:       routeAddAction{Route: r},
		Reset:       routeDeleteAction{Route: r},
	}
}

func testTunAddressJob() NetworkJob {
	return NetworkJob{
		Description: "configure TUN interface address",
		Apply:       tunAddressAddAction{Name: "tun-spoofdpi", Addr: testTunAddr},
		Reset:       tunAddressDeleteAction{Name: "tun-spoofdpi", Addr: testTunAddr.Addr()},
	}
}

func testTunRouteJobs() []NetworkJob {
	var jobs []NetworkJob
	for _, dst := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
		jobs = append(jobs, testRouteJob(
			"add CIDR route "+dst+" via TUN",
			0,
			tables.Route{
				Dst:         netip.MustParsePrefix(dst),
				GatewayLink: testTUNIndex,
				IfName:      "tun-spoofdpi",
				Flags:       unix.RTF_PROTO2,
			},
		))
	}
	return jobs
}

func testSubnetJob(subnet, ifName string) NetworkJob {
	return testRouteJob("add FIB subnet route", 3, tables.Route{
		Dst:         netip.MustParsePrefix(subnet),
		GatewayLink: testPhysIndex,
		IfName:      ifName,
		Flags:       unix.RTF_PROTO2,
	})
}

func testDefaultViaGatewayJob(gateway string) NetworkJob {
	return testRouteJob("add FIB default route", 3, tables.Route{
		Dst:     testDefaultDst,
		Gateway: netip.MustParseAddr(gateway),
		Flags:   unix.RTF_PROTO2,
	})
}

func testInfo() *tunNetworkInfoFreeBSD {
	return &tunNetworkInfoFreeBSD{
		FIBID:             3,
		Gateway:           netip.MustParseAddr("192.168.1.1"),
		PhysIfaceName:     "em0",
		PhysIfaceIndex:    testPhysIndex,
		PhysIfaceSubnet:   netip.MustParsePrefix("192.168.1.0/24"),
		PhysIfaceP2P:      false,
		FIBHasSubnetRoute: false,
		TUNName:           "tun-spoofdpi",
		TUNIndex:          testTUNIndex,
		TunAddr:           testTunAddr,
		RouteTargets:      mainFIBTargetsV4,
		IPv6Enabled:       false,
		HasIPv6Egress:     false,
		IPv6FIBDefault:    tables.Route{},
	}
}

var testDefaultDst6 = netip.MustParsePrefix("::/0")

// testIPv6CaptureJob returns the job that routes 2000::/3 into the TUN and
// logs with logger what the netstack does with it, as sw tells.
func testIPv6CaptureJob(sw *ipv6Switch, logger zerolog.Logger) NetworkJob {
	job := testRouteJob("add IPv6 route 2000::/3 via TUN", 0, tables.Route{
		Dst:         netip.MustParsePrefix("2000::/3"),
		GatewayLink: testTUNIndex,
		IfName:      "tun-spoofdpi",
		Flags:       unix.RTF_PROTO2,
	})
	job.Apply = ipv6CaptureStartAction{add: job.Apply, sw: sw, logger: logger}
	job.Optional = true
	job.Group = ipv6CaptureGroup
	return job
}

// testIPv6EgressJobs returns the jobs of ipv6EgressGroup with fibDefault as
// the FIB's IPv6 default route.
func testIPv6EgressJobs(
	sw *ipv6Switch,
	fibDefault tables.Route,
) []NetworkJob {
	address := NetworkJob{
		Description: "configure TUN interface IPv6 address",
		Apply: tunAddress6AddAction{
			Name: "tun-spoofdpi",
			Addr: netip.MustParsePrefix("fd53:7064::1/128"),
		},
		Reset: tunAddress6DeleteAction{
			Name: "tun-spoofdpi",
			Addr: netip.MustParseAddr("fd53:7064::1"),
		},
		Optional: true,
		Group:    ipv6EgressGroup,
	}
	fibJob := testRouteJob("add FIB IPv6 default route", 3, fibDefault)
	fibJob.Optional = true
	fibJob.Group = ipv6EgressGroup
	return []NetworkJob{address, fibJob, ipv6ForwardJob(sw)}
}

// testLinkLocalDefault6 is the FIB's IPv6 default route through fe80::1 on
// em0.
func testLinkLocalDefault6() tables.Route {
	return tables.Route{
		Dst:          testDefaultDst6,
		Gateway:      netip.MustParseAddr("fe80::1"),
		GatewayScope: testPhysIndex,
		Flags:        unix.RTF_PROTO2,
	}
}

func TestBuildJobs_FreeBSD(t *testing.T) {
	ipv4Jobs := append(
		[]NetworkJob{
			testTunAddressJob(),
			testSubnetJob("192.168.1.0/24", "em0"),
			testDefaultViaGatewayJob("192.168.1.1"),
		},
		testTunRouteJobs()...)
	sw := newTestIPv6Switch()
	logger := zerolog.Nop()
	ipv6Job := testIPv6CaptureJob(sw, logger)

	tcs := []struct {
		name          string
		ipv6Enabled   bool
		hasIPv6Egress bool
		want          []NetworkJob
	}{
		{"ipv6 off without IPv6 egress", false, false, ipv4Jobs},
		{"ipv6 off with IPv6 egress adds no IPv6 route", false, true, ipv4Jobs},
		{"ipv6 on without IPv6 egress", true, false, ipv4Jobs},
		{
			"ipv6 on with IPv6 egress but refused the IPv6 route goes last",
			true,
			true,
			append(ipv4Jobs, ipv6Job),
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			info := testInfo()
			info.IPv6Enabled = tc.ipv6Enabled
			info.HasIPv6Egress = tc.hasIPv6Egress

			assert.Equal(t, tc.want, buildJobs(info, sw, logger))
		})
	}
}

func TestBuildJobs_FreeBSD_NoGateway(t *testing.T) {
	fibDefaultJob := testRouteJob("add FIB default route", 3, tables.Route{
		Dst:         testDefaultDst,
		GatewayLink: testPhysIndex,
		IfName:      "ppp0",
		Flags:       unix.RTF_PROTO2,
	})

	tcs := []struct {
		name          string
		physIfaceCIDR string
		physIfaceP2P  bool
		want          []NetworkJob
	}{
		{
			"point-to-point uplink needs no FIB subnet route",
			"",
			true,
			append(
				[]NetworkJob{testTunAddressJob(), fibDefaultJob},
				testTunRouteJobs()...),
		},
		{
			"broadcast interface route keeps the FIB subnet route",
			"100.64.0.0/24",
			false,
			append(
				[]NetworkJob{
					testTunAddressJob(),
					testSubnetJob("100.64.0.0/24", "ppp0"),
					fibDefaultJob,
				},
				testTunRouteJobs()...),
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			info := testInfo()
			info.Gateway = netip.Addr{}
			info.PhysIfaceName = "ppp0"
			info.PhysIfaceSubnet = netip.Prefix{}
			if tc.physIfaceCIDR != "" {
				info.PhysIfaceSubnet = netip.MustParsePrefix(tc.physIfaceCIDR)
			}
			info.PhysIfaceP2P = tc.physIfaceP2P

			assert.Equal(t, tc.want, buildJobs(info, newTestIPv6Switch(), zerolog.Nop()))
		})
	}
}

// TestBuildJobs_FreeBSD_PointToPointGateway checks that a point-to-point
// uplink with a gateway keeps the FIB subnet route: its jobs are the same
// as those of any interface with a gateway.
func TestBuildJobs_FreeBSD_PointToPointGateway(t *testing.T) {
	info := testInfo()
	info.Gateway = netip.MustParseAddr("100.64.0.254")
	info.PhysIfaceName = "ppp0"
	info.PhysIfaceSubnet = netip.MustParsePrefix("100.64.0.1/32")
	info.PhysIfaceP2P = true

	want := append(
		[]NetworkJob{
			testTunAddressJob(),
			testSubnetJob("100.64.0.1/32", "ppp0"),
			testDefaultViaGatewayJob("100.64.0.254"),
		},
		testTunRouteJobs()...)
	assert.Equal(t, want, buildJobs(info, newTestIPv6Switch(), zerolog.Nop()))
}

// TestBuildJobs_FreeBSD_RoutesAreLeftovers checks that every route the jobs
// add is one CleanLeftovers would remove, once the kernel has added its own
// flags to it.
func TestBuildJobs_FreeBSD_RoutesAreLeftovers(t *testing.T) {
	for _, p2p := range []bool{false, true} {
		info := testInfo()
		info.IPv6Enabled, info.HasIPv6Egress = true, true
		info.IPv6FIBDefault = testLinkLocalDefault6()
		info.NAT64Prefixes = []netip.Prefix{netip.MustParsePrefix("64:ff9b::/96")}
		if p2p {
			info.Gateway, info.PhysIfaceP2P = netip.Addr{}, true
			info.IPv6FIBDefault = tables.Route{
				Dst:         testDefaultDst6,
				GatewayLink: testPhysIndex,
				IfName:      "ppp0",
				Flags:       unix.RTF_PROTO2,
			}
		}
		for _, job := range buildJobs(info, newTestIPv6Switch(), zerolog.Nop()) {
			apply := job.Apply
			if capture, ok := apply.(ipv6CaptureStartAction); ok {
				apply = capture.add
			}
			add, ok := apply.(routeAddAction)
			if !ok {
				continue
			}
			dumped := add.Route
			dumped.Flags |= unix.RTF_UP | unix.RTF_STATIC
			if dumped.Gateway.IsValid() {
				dumped.Flags |= unix.RTF_GATEWAY
			}
			assert.True(t, isTaggedRoute(dumped), job.Description)
			switch {
			case add.Route.FIB == mainFIB:
				assert.True(t, isMainFIBRouteShape(dumped, testTUNIndex), job.Description)
			case dumped.Dst.Addr().Is6():
				assert.True(t, isFIBRouteShape6(dumped), job.Description)
			default:
				assert.True(t, isFIBRouteShape(dumped), job.Description)
			}
			assert.Equal(t, add.Route, job.Reset.(routeDeleteAction).Route,
				"the reset deletes the route through the same gateway")
		}
	}
}

func TestCheckFIBUnused(t *testing.T) {
	loopback := tables.Route{
		Dst:         netip.MustParsePrefix("127.0.0.1/32"),
		GatewayLink: 1,
		Flags:       unix.RTF_UP | unix.RTF_HOST | unix.RTF_STATIC,
	}
	taggedDefault := tables.Route{
		Dst:     testDefaultDst,
		Gateway: netip.MustParseAddr("192.168.1.1"),
		Flags:   unix.RTF_UP | unix.RTF_GATEWAY | unix.RTF_STATIC | unix.RTF_PROTO2,
	}
	foreignDefault := taggedDefault
	foreignDefault.Flags &^= unix.RTF_PROTO2

	subnet := netip.MustParsePrefix("192.168.1.0/24")
	staticSubnet := tables.Route{
		Dst:         subnet,
		GatewayLink: testPhysIndex,
		Index:       testPhysIndex,
		Flags:       unix.RTF_UP | unix.RTF_STATIC,
	}
	kernelSubnet := staticSubnet
	kernelSubnet.Flags = unix.RTF_UP | unix.RTF_PINNED

	tcs := []struct {
		name   string
		routes []tables.Route
		subnet netip.Prefix

		wantErr string
	}{
		{"empty FIB", nil, subnet, ""},
		{"loopback route of the rc scripts", []tables.Route{loopback}, subnet, ""},
		{
			"tagged default route that the cleanup left",
			[]tables.Route{taggedDefault},
			subnet,
			"remove it with 'route -n delete default 192.168.1.1 -fib 3'",
		},
		{
			"untagged default route",
			[]tables.Route{loopback, foreignDefault},
			subnet,
			"FIB 3 is already in use",
		},
		{
			"static route to the physical subnet",
			[]tables.Route{loopback, staticSubnet},
			subnet,
			"FIB 3 is already in use: it has the route 192.168.1.0/24",
		},
		{
			"static route to the physical subnet names the delete command",
			[]tables.Route{staticSubnet},
			subnet,
			"route -n delete -net 192.168.1.0/24 -fib 3",
		},
		{
			"kernel route to the physical subnet",
			[]tables.Route{kernelSubnet},
			subnet,
			"",
		},
		{
			"static route to the subnet when no subnet job runs",
			[]tables.Route{staticSubnet},
			netip.Prefix{},
			"",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			err := checkFIBUnused(3, tc.routes, tc.subnet)
			if tc.wantErr != "" {
				assert.ErrorContains(t, err, tc.wantErr)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestHasKernelSubnetRoute(t *testing.T) {
	subnet := netip.MustParsePrefix("192.168.1.0/24")
	kernel := tables.Route{
		Dst:         subnet,
		GatewayLink: testPhysIndex,
		Index:       testPhysIndex,
		Flags:       unix.RTF_UP | unix.RTF_PINNED,
	}
	static := kernel
	static.Flags = unix.RTF_UP | unix.RTF_STATIC
	otherIface := kernel
	otherIface.Index = 9

	assert.True(
		t,
		hasKernelSubnetRoute([]tables.Route{kernel}, subnet, testPhysIndex),
	)
	assert.False(
		t,
		hasKernelSubnetRoute([]tables.Route{static}, subnet, testPhysIndex),
		"a static route is someone's, not the kernel's",
	)
	assert.False(
		t,
		hasKernelSubnetRoute([]tables.Route{otherIface}, subnet, testPhysIndex),
	)
	assert.False(t, hasKernelSubnetRoute(nil, subnet, testPhysIndex))
	assert.False(
		t,
		hasKernelSubnetRoute([]tables.Route{kernel}, netip.Prefix{}, testPhysIndex),
	)
}

// TestBuildJobs_FreeBSD_KernelSubnetRoute checks that with
// net.add_addr_allfibs=1, whose FIB already has the kernel's route to the
// subnet, the jobs neither add nor delete a subnet route.
func TestBuildJobs_FreeBSD_KernelSubnetRoute(t *testing.T) {
	info := testInfo()
	info.FIBHasSubnetRoute = true

	want := append(
		[]NetworkJob{testTunAddressJob(), testDefaultViaGatewayJob("192.168.1.1")},
		testTunRouteJobs()...)
	assert.Equal(t, want, buildJobs(info, newTestIPv6Switch(), zerolog.Nop()))
}

func TestCheckFIBNumber(t *testing.T) {
	assert.NoError(t, checkFIBNumber(1, 2, false))
	assert.NoError(t, checkFIBNumber(3, 16, false))
	assert.NoError(t, checkFIBNumber(3, 16, true))

	err := checkFIBNumber(1, 1, false)
	assert.ErrorContains(t, err, "net.fibs")
	assert.ErrorContains(t, err, "sysctl net.fibs=2")
	assert.NotContains(t, err.Error(), "jail")
	assert.ErrorContains(t, checkFIBNumber(4, 4, false), "sysctl net.fibs=5")
	assert.Error(t, checkFIBNumber(0, 16, false), "FIB 0 is the main FIB")
}

func TestCheckFIBNumber_VNETJail(t *testing.T) {
	err := checkFIBNumber(2, 1, true)
	assert.ErrorContains(t, err,
		"net.fibs is per jail in a VNET jail, so raise it inside the jail "+
			"with 'sysctl net.fibs=3'")
}

func TestSetFIBError(t *testing.T) {
	err := setFIBError(3, unix.EINVAL)
	assert.ErrorIs(t, err, unix.EINVAL)
	assert.ErrorContains(t, err, "failed to set SO_SETFIB to 3")
	assert.ErrorContains(t, err,
		"FIB 3 may not exist: raise net.fibs to at least 4, "+
			"inside the jail when spoofdpi runs in a VNET jail")
	assert.NotContains(t, err.Error(), "(")

	err = setFIBError(3, unix.EPERM)
	assert.ErrorIs(t, err, unix.EPERM)
	assert.EqualError(t, err, "failed to set SO_SETFIB to 3: "+unix.EPERM.Error())
}

// TestBuildJobs_FreeBSD_IPv6Egress checks the jobs with the FIB's IPv6
// default route: the IPv4 jobs, then the egress group in order, the switch
// last, then the capture route.
func TestBuildJobs_FreeBSD_IPv6Egress(t *testing.T) {
	ipv4Jobs := append(
		[]NetworkJob{
			testTunAddressJob(),
			testSubnetJob("192.168.1.0/24", "em0"),
			testDefaultViaGatewayJob("192.168.1.1"),
		},
		testTunRouteJobs()...)
	noGateway := tables.Route{
		Dst:         testDefaultDst6,
		GatewayLink: testPhysIndex,
		IfName:      "em0",
		Flags:       unix.RTF_PROTO2,
	}
	for name, fibDefault := range map[string]tables.Route{
		"link-local gateway": testLinkLocalDefault6(),
		"no gateway":         noGateway,
	} {
		t.Run(name, func(t *testing.T) {
			sw := newTestIPv6Switch()
			logger := zerolog.Nop()
			info := testInfo()
			info.IPv6Enabled, info.HasIPv6Egress = true, true
			info.IPv6FIBDefault = fibDefault

			want := slices.Concat(
				ipv4Jobs,
				testIPv6EgressJobs(sw, fibDefault),
				[]NetworkJob{testIPv6CaptureJob(sw, logger)},
			)
			assert.Equal(t, want, buildJobs(info, sw, logger))
		})
	}
	t.Run("ipv6 off adds no egress jobs", func(t *testing.T) {
		info := testInfo()
		info.HasIPv6Egress = true
		info.IPv6FIBDefault = testLinkLocalDefault6()

		assert.Equal(t, ipv4Jobs, buildJobs(info, newTestIPv6Switch(), zerolog.Nop()))
	})
}

// testNAT64Job returns the job that routes the NAT64 prefix dst into the
// TUN.
func testNAT64Job(dst string) NetworkJob {
	job := testRouteJob("add IPv6 route "+dst+" via TUN", 0, tables.Route{
		Dst:         netip.MustParsePrefix(dst),
		GatewayLink: testTUNIndex,
		IfName:      "tun-spoofdpi",
		Flags:       unix.RTF_PROTO2,
	})
	job.Optional = true
	job.RequiresGroup = ipv6CaptureGroup
	return job
}

// TestBuildJobs_FreeBSD_NAT64 checks that the NAT64 prefixes get a route
// each into the TUN in FIB 0, after the capture route and in its group,
// and only with the other IPv6 jobs.
func TestBuildJobs_FreeBSD_NAT64(t *testing.T) {
	ipv4Jobs := append(
		[]NetworkJob{
			testTunAddressJob(),
			testSubnetJob("192.168.1.0/24", "em0"),
			testDefaultViaGatewayJob("192.168.1.1"),
		},
		testTunRouteJobs()...)
	nat64 := []netip.Prefix{
		netip.MustParsePrefix("64:ff9b::/96"),
		netip.MustParsePrefix("2001:db8:64::/96"),
	}
	sw := newTestIPv6Switch()
	logger := zerolog.Nop()

	t.Run("with IPv6 egress", func(t *testing.T) {
		info := testInfo()
		info.IPv6Enabled, info.HasIPv6Egress = true, true
		info.IPv6FIBDefault = testLinkLocalDefault6()
		info.NAT64Prefixes = nat64

		want := slices.Concat(
			ipv4Jobs,
			testIPv6EgressJobs(sw, testLinkLocalDefault6()),
			[]NetworkJob{
				testIPv6CaptureJob(sw, logger),
				testNAT64Job("64:ff9b::/96"),
				testNAT64Job("2001:db8:64::/96"),
			},
		)
		assert.Equal(t, want, buildJobs(info, sw, logger))
	})
	t.Run("IPv6 refused", func(t *testing.T) {
		info := testInfo()
		info.IPv6Enabled, info.HasIPv6Egress = true, true
		info.NAT64Prefixes = nat64[:1]

		want := append(slices.Clone(ipv4Jobs),
			testIPv6CaptureJob(sw, logger), testNAT64Job("64:ff9b::/96"))
		assert.Equal(t, want, buildJobs(info, sw, logger))
	})
	t.Run("ipv6 off", func(t *testing.T) {
		info := testInfo()
		info.HasIPv6Egress = true
		info.NAT64Prefixes = nat64

		assert.Equal(t, ipv4Jobs, buildJobs(info, sw, logger))
	})
}

// TestApplyJobs_FreeBSD_NAT64Routes checks that a failed NAT64 route skips
// no other route, and that a failed capture route skips every NAT64 route.
func TestApplyJobs_FreeBSD_NAT64Routes(t *testing.T) {
	const (
		captureRoute = "add IPv6 route 2000::/3 via TUN"
		first        = "add IPv6 route 64:ff9b::/96 via TUN"
		second       = "add IPv6 route 2001:db8:64::/96 via TUN"
	)
	tcs := []struct {
		name string
		fail string
		want []string
	}{
		{"every route applies", "", []string{captureRoute, first, second}},
		{"the first NAT64 route fails", first, []string{captureRoute, second}},
		{"the capture route fails", captureRoute, nil},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			sw := newTestIPv6Switch()
			info := testInfo()
			info.IPv6Enabled, info.HasIPv6Egress = true, true
			info.IPv6FIBDefault = testLinkLocalDefault6()
			info.NAT64Prefixes = []netip.Prefix{
				netip.MustParsePrefix("64:ff9b::/96"),
				netip.MustParsePrefix("2001:db8:64::/96"),
			}
			jobs := buildJobs(info, sw, zerolog.Nop())

			var ran []string
			for i, job := range jobs {
				job.Apply = recordAction{desc: job.Description, ran: &ran, inner: job.Apply}
				if job.Description == tc.fail {
					job.Apply = failingAction{}
				}
				jobs[i] = job
			}
			_, err := ApplyJobs(zerolog.Nop(), jobs)

			require.NoError(t, err)
			assert.True(t, sw.on.Load(), "IPv6 is forwarded")
			var routes []string
			for _, j := range ran {
				if slices.Contains([]string{captureRoute, first, second}, j) {
					routes = append(routes, j)
				}
			}
			assert.Equal(t, tc.want, routes)
		})
	}
}

// TestBuildJobs_FreeBSD_IPv6EgressFailureRefuses applies the jobs with a
// failing FIB IPv6 default route and checks that the switch stays off and
// the capture route is still added, so that IPv6 is refused.
func TestBuildJobs_FreeBSD_IPv6EgressFailureRefuses(t *testing.T) {
	sw := newTestIPv6Switch()
	info := testInfo()
	info.IPv6Enabled, info.HasIPv6Egress = true, true
	info.IPv6FIBDefault = testLinkLocalDefault6()
	jobs := buildJobs(info, sw, zerolog.Nop())

	var ran []string
	for i, job := range jobs {
		job.Apply = recordAction{desc: job.Description, ran: &ran, inner: job.Apply}
		if job.Description == "add FIB IPv6 default route" {
			job.Apply = failingAction{}
		}
		jobs[i] = job
	}
	applied, err := ApplyJobs(zerolog.Nop(), jobs)

	require.NoError(t, err)
	assert.False(t, sw.on.Load(), "IPv6 is refused")
	assert.Contains(t, ran, "add IPv6 route 2000::/3 via TUN")
	assert.NotContains(t, ran, "forward IPv6 in the TUN netstack")
	assert.Len(t, applied, len(jobs)-2, "the failed job and the switch are left out")
}

// recordAction records desc in ran and runs inner only when it switches
// IPv6, so that no test touches the system.
type recordAction struct {
	desc  string
	ran   *[]string
	inner NetworkAction
}

func (a recordAction) Run() error {
	*a.ran = append(*a.ran, a.desc)
	if fwd, ok := a.inner.(ipv6ForwardAction); ok {
		return fwd.Run()
	}
	return nil
}

func (a recordAction) String() string { return a.desc }

type failingAction struct{}

func (failingAction) Run() error     { return unix.EINVAL }
func (failingAction) String() string { return "fail" }

func TestIPv6FIBDefault(t *testing.T) {
	em0 := net.Interface{Index: testPhysIndex, Name: "em0"}
	linkLocal := &route.Egress{
		Family:  netutil.FamilyV6,
		Iface:   em0,
		Gateway: net.ParseIP("fe80::1"),
		Zone:    "em0",
	}
	noGateway := &route.Egress{Family: netutil.FamilyV6, Iface: em0}
	global := &route.Egress{
		Family:  netutil.FamilyV6,
		Iface:   em0,
		Gateway: net.ParseIP("2001:db8::1"),
	}
	upGw := unix.RTF_UP | unix.RTF_GATEWAY | unix.RTF_STATIC
	foreignDefault := tables.Route{
		Dst:          testDefaultDst6,
		Gateway:      netip.MustParseAddr("fe80::1"),
		GatewayScope: testPhysIndex,
		IfName:       "em0",
		Flags:        upGw,
	}
	taggedDefault := foreignDefault
	taggedDefault.Flags |= unix.RTF_PROTO2
	otherRoute := tables.Route{
		Dst:         netip.MustParsePrefix("::1/128"),
		GatewayLink: 1,
		Flags:       unix.RTF_UP | unix.RTF_HOST | unix.RTF_STATIC,
	}

	tcs := []struct {
		name        string
		egress6     *route.Egress
		routes      []tables.Route
		ulaConflict string
		want        tables.Route
		wantErr     string
	}{
		{
			name:    "link-local gateway carries its scope without a zone",
			egress6: linkLocal,
			routes:  []tables.Route{otherRoute},
			want:    testLinkLocalDefault6(),
		},
		{
			name:    "no gateway leaves through the interface",
			egress6: noGateway,
			want: tables.Route{
				Dst:         testDefaultDst6,
				GatewayLink: testPhysIndex,
				IfName:      "em0",
				Flags:       unix.RTF_PROTO2,
			},
		},
		{
			name:    "global gateway is not supported",
			egress6: global,
			wantErr: "the IPv6 gateway 2001:db8::1 is not link-local, which is not supported",
		},
		{
			name:    "untagged IPv6 default route in the FIB",
			egress6: linkLocal,
			routes:  []tables.Route{foreignDefault},
			wantErr: "FIB 3 already has an IPv6 default route ::/0",
		},
		{
			name:    "tagged IPv6 default route of an earlier run",
			egress6: linkLocal,
			routes:  []tables.Route{taggedDefault},
			wantErr: "remove it with 'route -n delete -inet6 default fe80::1%",
		},
		{
			name:        "unique local address in use elsewhere",
			egress6:     linkLocal,
			ulaConflict: "em1",
			wantErr:     "interface em1 has an address in fd53:7064::/48",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ipv6FIBDefault(3, tc.egress6, tc.routes, tc.ulaConflict)
			if tc.wantErr != "" {
				assert.ErrorContains(t, err, tc.wantErr)
				assert.Equal(t, tables.Route{}, got)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

// testInfoIPv6Only returns the network info of a run on an IPv6-only
// network: no IPv4 egress, an IPv6 egress through em0 with a link-local
// gateway, and a NAT64 prefix.
func testInfoIPv6Only() *tunNetworkInfoFreeBSD {
	info := testInfo()
	info.Gateway, info.PhysIfaceName, info.PhysIfaceIndex = netip.Addr{}, "", 0
	info.PhysIfaceSubnet = netip.Prefix{}
	info.RouteTargets = nil
	info.TunAddr = netip.Prefix{}
	info.IPv6Enabled, info.HasIPv6Egress = true, true
	info.IPv6FIBDefault = testLinkLocalDefault6()
	info.NAT64Prefixes = []netip.Prefix{netip.MustParsePrefix("64:ff9b::/96")}
	info.IPv6Only = true
	return info
}

// TestBuildJobs_FreeBSD_IPv6Only checks that an IPv6-only network gets no
// IPv4 job, the tun brought up without an IPv4 address, and that its IPv6
// jobs, the NAT64 route included, are required.
func TestBuildJobs_FreeBSD_IPv6Only(t *testing.T) {
	sw := newTestIPv6Switch()
	logger := zerolog.Nop()

	want := slices.Concat(
		[]NetworkJob{{
			Description: "bring TUN interface up",
			Apply:       linkUpAction{Name: "tun-spoofdpi"},
			Reset:       linkDownAction{Name: "tun-spoofdpi"},
		}},
		testIPv6EgressJobs(sw, testLinkLocalDefault6()),
		[]NetworkJob{
			testIPv6CaptureJob(sw, logger),
			testNAT64Job("64:ff9b::/96"),
		},
	)
	for i := range want {
		want[i].Optional = false
	}
	jobs := buildJobs(testInfoIPv6Only(), sw, logger)

	assert.Equal(t, want, jobs)
	for _, j := range jobs {
		switch a := j.Apply.(type) {
		case routeAddAction:
			assert.True(t, a.Route.Dst.Addr().Is6(), "no IPv4 route: %s", a)
		case tunAddressAddAction:
			t.Errorf("no IPv4 address: %s", a)
		}
	}
}

// TestApplyJobs_FreeBSD_IPv6OnlyFailureIsFatal checks that a failed IPv6
// job fails an IPv6-only run.
func TestApplyJobs_FreeBSD_IPv6OnlyFailureIsFatal(t *testing.T) {
	for _, fail := range []string{
		"configure TUN interface IPv6 address",
		"add FIB IPv6 default route",
		"add IPv6 route 2000::/3 via TUN",
		"add IPv6 route 64:ff9b::/96 via TUN",
	} {
		t.Run(fail, func(t *testing.T) {
			sw := newTestIPv6Switch()
			jobs := buildJobs(testInfoIPv6Only(), sw, zerolog.Nop())
			var ran []string
			for i, job := range jobs {
				job.Apply = recordAction{desc: job.Description, ran: &ran, inner: job.Apply}
				if job.Description == fail {
					job.Apply = failingAction{}
				}
				job.Reset = recordAction{desc: "undo " + job.Description, ran: &ran}
				jobs[i] = job
			}

			applied, err := ApplyJobs(zerolog.Nop(), jobs)

			require.ErrorIs(t, err, unix.EINVAL)
			assert.Nil(t, applied)
			assert.Contains(t, ran, "undo bring TUN interface up",
				"the jobs before it are rolled back")
		})
	}
}

func TestCheckIPv6OnlyRoutable_FreeBSD(t *testing.T) {
	assert.NoError(t, checkIPv6OnlyRoutable(true, nil))
	assert.EqualError(t, checkIPv6OnlyRoutable(false, nil),
		"IPv6-only network: no IPv6 route to the internet was found")
	fibErr := errors.New("FIB 3 already has an IPv6 default route ::/0")
	err := checkIPv6OnlyRoutable(true, fibErr)
	require.ErrorIs(t, err, fibErr)
	assert.EqualError(t, err,
		"IPv6-only network: the TUN cannot forward IPv6: "+fibErr.Error())
}

func TestEgressControl_FreeBSD(t *testing.T) {
	rt := &route.Egress{Iface: net.Interface{Index: 1, Name: "em0"}}
	assert.Nil(t, EgressControl(rt, 0), "no FIB, nothing to pin to")
	assert.Nil(t, EgressControl(rt, -1))
	assert.NotNil(t, EgressControl(rt, 2))
	assert.NotNil(t, EgressControl(nil, 2), "only the FIB matters")
}

func TestBindDialer_FreeBSD(t *testing.T) {
	egress4 := &route.Egress{
		Family: netutil.FamilyV4,
		Iface:  net.Interface{Index: 999, Name: "em999"},
	}
	egress6 := &route.Egress{
		Family: netutil.FamilyV6,
		Iface:  net.Interface{Index: 998, Name: "em998"},
	}

	t.Run("ipv6", func(t *testing.T) {
		n := &EgressBinder{egress4: egress4, egress6: egress6, fibID: 2}
		var d net.Dialer
		require.NoError(t, n.BindDialer(&d, "tcp", net.ParseIP("2001:db8::1")))
		assert.Nil(t, d.LocalAddr, "the kernel picks the source address")
		assert.NotNil(t, d.Control)
	})

	t.Run("no ipv6 egress", func(t *testing.T) {
		n := &EgressBinder{egress4: egress4, fibID: 2}
		var d net.Dialer
		err := n.BindDialer(&d, "tcp", net.ParseIP("2001:db8::1"))
		require.EqualError(t, err, "no ipv6 egress for target 2001:db8::1")
		assert.Nil(t, d.Control)
	})
}
