//go:build darwin

package netconfig

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"syscall"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/sysnet/route"
	"github.com/xvzc/spoofdpi/internal/sysnet/tables"
	"golang.org/x/sys/unix"
)

// testInfoDarwin returns the network info of a TUN utun9 (index 30) on en0
// (index 4) with the gateway 192.168.1.1.
func testInfoDarwin() *tunNetworkInfoDarwin {
	return &tunNetworkInfoDarwin{
		Gateway:        netip.MustParseAddr("192.168.1.1"),
		PhysIfaceName:  "en0",
		PhysIfaceIndex: 4,
		TUNName:        "utun9",
		TUNIndex:       30,
		TunLocal:       netip.MustParsePrefix("10.200.0.1/30"),
		TunRemote:      netip.MustParseAddr("10.200.0.2"),
		RouteTargetCIDRs: []netip.Prefix{
			netip.MustParsePrefix("10.200.0.0/30"),
			netip.MustParsePrefix("0.0.0.0/1"),
			netip.MustParsePrefix("128.0.0.0/1"),
		},
	}
}

// utunJob returns the job of the route to dst through utun9.
func utunJob(desc, dst string) NetworkJob {
	r := tables.Route{
		Dst:         netip.MustParsePrefix(dst),
		GatewayLink: 30,
		IfName:      "utun9",
		Flags:       unix.RTF_PROTO2,
	}
	return NetworkJob{
		Description: desc,
		Apply:       addRouteAction{route: r},
		Reset:       deleteRouteAction{route: r},
	}
}

func TestBuildJobs_Darwin(t *testing.T) {
	scopedDefault := tables.Route{
		Dst:     netip.MustParsePrefix("0.0.0.0/0"),
		Gateway: netip.MustParseAddr("192.168.1.1"),
		Index:   4,
		IfName:  "en0",
		Flags:   unix.RTF_PROTO2 | unix.RTF_IFSCOPE,
	}
	ipv4Jobs := []NetworkJob{
		{
			Description: "configure TUN interface address",
			Apply: tunAddrAction{
				name:   "utun9",
				local:  netip.MustParsePrefix("10.200.0.1/30"),
				remote: netip.MustParseAddr("10.200.0.2"),
			},
			Reset: linkDownAction{name: "utun9"},
		},
		utunJob("add CIDR route 10.200.0.0/30 via TUN", "10.200.0.0/30"),
		utunJob("add CIDR route 0.0.0.0/1 via TUN", "0.0.0.0/1"),
		utunJob("add CIDR route 128.0.0.0/1 via TUN", "128.0.0.0/1"),
		{
			Description: "add scoped default route via physical interface",
			Apply:       addRouteAction{route: scopedDefault},
			Reset: resetScopedDefaultAction{
				logger: zerolog.Nop(),
				route:  scopedDefault,
			},
		},
	}
	sw := newTestIPv6Switch()
	wantIPv6 := ipv6Jobs(zerolog.Nop(), testInfoDarwinIPv6(sw),
		netip.MustParsePrefix("2000::/3"))

	tcs := []struct {
		name          string
		ipv6Enabled   bool
		hasIPv6Egress bool
		ulaConflict   string
		want          []NetworkJob
	}{
		{"ipv6 off without IPv6 egress", false, false, "", ipv4Jobs},
		{"ipv6 off with IPv6 egress adds no IPv6 jobs", false, true, "", ipv4Jobs},
		{"ipv6 on without IPv6 egress", true, false, "", ipv4Jobs},
		{
			"ipv6 on with IPv6 egress the IPv6 jobs go last",
			true,
			true,
			"",
			append(slices.Clone(ipv4Jobs), wantIPv6...),
		},
		{"ipv6 on with a ULA conflict adds no IPv6 jobs", true, true, "en5", ipv4Jobs},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			info := testInfoDarwinIPv6(sw)
			info.IPv6Enabled = tc.ipv6Enabled
			info.HasIPv6Egress = tc.hasIPv6Egress
			info.ULAConflictIface = tc.ulaConflict

			jobs := buildJobs(zerolog.Nop(), info)

			assert.Equal(t, tc.want, jobs)
			for _, job := range jobs {
				if r, ok := job.Apply.(addRouteAction); ok {
					assert.False(
						t,
						r.route.Dst.Addr().Is6() && r.route.Flags&unix.RTF_IFSCOPE != 0,
						"no IPv6 scoped default route: %s",
						job.Description,
					)
				}
			}
		})
	}
}

// testInfoDarwinIPv6 returns testInfoDarwin with IPv6 on and the switch sw.
func testInfoDarwinIPv6(sw *ipv6Switch) *tunNetworkInfoDarwin {
	info := testInfoDarwin()
	info.IPv6Enabled = true
	info.HasIPv6Egress = true
	info.IPv6Forwarding = sw
	return info
}

func TestBuildJobs_Darwin_ULACheckFailed(t *testing.T) {
	info := testInfoDarwinIPv6(newTestIPv6Switch())
	info.ULACheckErr = errors.New("interfaces unavailable")

	jobs := buildJobs(zerolog.Nop(), info)

	assert.Len(t, jobs, 5, "only the IPv4 jobs")
}

func TestBuildJobs_Darwin_IPv6Jobs(t *testing.T) {
	sw := newTestIPv6Switch()
	info := testInfoDarwinIPv6(sw)

	jobs := buildJobs(zerolog.Nop(), info)[5:]

	if !assert.Len(t, jobs, 3) {
		return
	}
	assert.Equal(t, ipv6CaptureGroup, jobs[0].Group)
	assert.Equal(t, ipv6EgressGroup, jobs[1].Group)
	assert.Equal(t, ipv6CaptureGroup, jobs[2].Group)
	assert.Equal(t, tunAddr6Action{name: "utun9", addr: tunULA}, jobs[0].Apply)
	assert.Equal(t,
		tunDelAddr6Action{name: "utun9", addr: tunULA.Addr()}, jobs[0].Reset)
	assert.Equal(t, ipv6ForwardJob(sw), jobs[1])
	for _, job := range jobs {
		assert.True(t, job.Optional, job.Description)
	}
	assert.Equal(t, []tables.Route{
		tunRoute(info, netip.MustParsePrefix("2000::/3")),
	}, addedRoutes(jobs), "the wrapped capture route is recorded")
}

// The NAT64 prefixes get a route each through the utun after the capture
// route, in its group, and only with the other IPv6 jobs.
func TestBuildJobs_Darwin_NAT64(t *testing.T) {
	sw := newTestIPv6Switch()
	info := testInfoDarwinIPv6(sw)
	info.NAT64Prefixes = []netip.Prefix{
		netip.MustParsePrefix("64:ff9b::/96"),
		netip.MustParsePrefix("2001:db8:64::/96"),
	}
	nat64Job := func(dst string) NetworkJob {
		job := utunJob("add IPv6 route "+dst+" via TUN", dst)
		job.Optional, job.RequiresGroup = true, ipv6CaptureGroup
		return job
	}
	withoutNAT64 := testInfoDarwinIPv6(sw)

	jobs := buildJobs(zerolog.Nop(), info)

	assert.Equal(t, append(
		buildJobs(zerolog.Nop(), withoutNAT64),
		nat64Job("64:ff9b::/96"),
		nat64Job("2001:db8:64::/96"),
	), jobs)
	assert.Equal(t, []tables.Route{
		tunRoute(info, netip.MustParsePrefix("2000::/3")),
		tunRoute(info, netip.MustParsePrefix("64:ff9b::/96")),
		tunRoute(info, netip.MustParsePrefix("2001:db8:64::/96")),
	}, addedRoutes(jobs[5:]), "the NAT64 routes are recorded")

	info.IPv6Enabled = false
	assert.Len(t, buildJobs(zerolog.Nop(), info), 5, "only the IPv4 jobs")
}

// recordAction is a NetworkAction that counts its runs and returns err.
type recordAction struct {
	runs *int
	err  error
}

func (a recordAction) Run() error {
	*a.runs++
	return a.err
}

func (recordAction) String() string { return "record" }

func TestApplyJobs_Darwin_FailedAddressSkipsRoute(t *testing.T) {
	sw := newTestIPv6Switch()
	jobs := ipv6Jobs(zerolog.Nop(), testInfoDarwinIPv6(sw),
		netip.MustParsePrefix("2000::/3"))
	var routeRuns, addrRuns int
	jobs[0].Apply = recordAction{runs: &addrRuns, err: errors.New("address failed")}
	jobs[2].Apply = ipv6CaptureStartAction{
		add: recordAction{runs: &routeRuns},
		sw:  sw,
	}

	applied, err := ApplyJobs(zerolog.Nop(), jobs)

	assert.NoError(t, err)
	assert.Equal(t, 1, addrRuns)
	assert.Zero(t, routeRuns, "the route is skipped")
	assert.Equal(t, []NetworkJob{jobs[1]}, applied)
}

// A failed NAT64 route skips no other route, and a failed ULA or capture
// route skips every NAT64 route.
func TestApplyJobs_Darwin_NAT64Routes(t *testing.T) {
	tcs := []struct {
		name                  string
		fail                  int
		wantRuns, wantApplied []int
	}{
		{"every job applies", -1, []int{0, 2, 3, 4}, []int{0, 1, 2, 3, 4}},
		{"the first NAT64 route fails", 3, []int{0, 2, 3, 4}, []int{0, 1, 2, 4}},
		{"the capture route fails", 2, []int{0, 2}, []int{0, 1}},
		{"the ULA fails", 0, []int{0}, []int{1}},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			sw := newTestIPv6Switch()
			info := testInfoDarwinIPv6(sw)
			info.NAT64Prefixes = []netip.Prefix{
				netip.MustParsePrefix("64:ff9b::/96"),
				netip.MustParsePrefix("2001:db8:64::/96"),
			}
			jobs := ipv6Jobs(zerolog.Nop(), info, netip.MustParsePrefix("2000::/3"))
			require.Len(t, jobs, 5)
			runs := make([]int, len(jobs))
			for i := range jobs {
				if i == 1 {
					continue // the switch
				}
				var err error
				if i == tc.fail {
					err = errors.New("failed")
				}
				var action NetworkAction = recordAction{runs: &runs[i], err: err}
				if i == 2 {
					action = ipv6CaptureStartAction{add: action, sw: sw}
				}
				jobs[i].Apply = action
			}

			applied, err := ApplyJobs(zerolog.Nop(), jobs)

			require.NoError(t, err)
			var ran []int
			for i, n := range runs {
				if n > 0 {
					ran = append(ran, i)
				}
			}
			assert.Equal(t, tc.wantRuns, ran)
			var want []NetworkJob
			for _, i := range tc.wantApplied {
				want = append(want, jobs[i])
			}
			assert.Equal(t, want, applied)
		})
	}
}

func TestBuildJobs_Darwin_NoGateway(t *testing.T) {
	info := testInfoDarwin()
	info.Gateway = netip.Addr{}
	info.PhysIfaceName = "ppp0"
	info.PhysIfaceIndex = 7

	jobs := buildJobs(zerolog.Nop(), info)

	r := tables.Route{
		Dst:         netip.MustParsePrefix("0.0.0.0/0"),
		GatewayLink: 7,
		Index:       7,
		IfName:      "ppp0",
		Flags:       unix.RTF_PROTO2 | unix.RTF_IFSCOPE,
	}
	assert.Len(t, jobs, 5)
	assert.Equal(t, NetworkJob{
		Description: "add scoped default route via physical interface",
		Apply:       addRouteAction{route: r},
		Reset:       resetScopedDefaultAction{logger: zerolog.Nop(), route: r},
	}, jobs[4])
	assert.True(t, isOwnScopedDefaultShape(tables.Route{
		Dst:         r.Dst,
		GatewayLink: 7,
		Index:       7,
		Flags: r.Flags | unix.RTF_UP | unix.RTF_STATIC |
			unix.RTF_PRCLONING | unix.RTF_GLOBAL,
	}), "the leftover search recognizes the route as the kernel dumps it")
}

func TestBuildJobs_Darwin_SystemScopedDefault(t *testing.T) {
	info := testInfoDarwin()
	info.SystemScopedDefault = &tables.Route{
		Dst:     netip.MustParsePrefix("0.0.0.0/0"),
		Gateway: netip.MustParseAddr("192.168.1.1"),
		Index:   4,
		Flags:   unix.RTF_UP | unix.RTF_GATEWAY | unix.RTF_STATIC | unix.RTF_IFSCOPE,
	}

	jobs := buildJobs(zerolog.Nop(), info)

	assert.Len(t, jobs, 4, "no scoped default route is added or reset")
	for _, job := range jobs {
		assert.NotEqual(t, "add scoped default route via physical interface",
			job.Description)
	}
}

func TestSystemScopedDefault(t *testing.T) {
	gw := netip.MustParseAddr("172.20.0.1")
	system := tables.Route{
		Dst:     netip.MustParsePrefix("0.0.0.0/0"),
		Gateway: gw,
		Index:   11,
		Flags:   scopedDefaultFlags,
	}
	tagged := system
	tagged.Flags |= unix.RTF_PROTO2
	unscoped := tables.Route{
		Dst:     netip.MustParsePrefix("0.0.0.0/0"),
		Gateway: gw,
		Index:   11,
		Flags:   scopedDefaultFlags &^ unix.RTF_IFSCOPE,
	}
	otherIface := system
	otherIface.Index = 21

	tcs := []struct {
		name   string
		routes []tables.Route
		want   *tables.Route
	}{
		{"none", []tables.Route{unscoped, otherIface}, nil},
		{"untagged scoped default of the interface", []tables.Route{system}, &system},
		{"tagged leftover", []tables.Route{tagged}, nil},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, systemScopedDefault(tc.routes, 11))
		})
	}
}

func TestAddedRoutes(t *testing.T) {
	info := testInfoDarwin()
	routes := addedRoutes(buildJobs(zerolog.Nop(), info))

	assert.Equal(t, []tables.Route{
		tunRoute(info, netip.MustParsePrefix("10.200.0.0/30")),
		tunRoute(info, netip.MustParsePrefix("0.0.0.0/1")),
		tunRoute(info, netip.MustParsePrefix("128.0.0.0/1")),
		scopedDefaultRoute(info),
	}, routes)
}

// testInfoDarwinIPv6Only returns the network info of a utun9 (index 30) on
// an IPv6-only network with the switch sw: no IPv4 egress, and a NAT64
// prefix.
func testInfoDarwinIPv6Only(sw *ipv6Switch) *tunNetworkInfoDarwin {
	return &tunNetworkInfoDarwin{
		TUNName:        "utun9",
		TUNIndex:       30,
		IPv6Enabled:    true,
		HasIPv6Egress:  true,
		IPv6Forwarding: sw,
		NAT64Prefixes:  []netip.Prefix{netip.MustParsePrefix("64:ff9b::/96")},
		IPv6Only:       true,
	}
}

// TestBuildJobs_Darwin_IPv6Only checks that an IPv6-only network gets no
// IPv4 job, the utun brought up without an IPv4 address, and that its IPv6
// jobs, the NAT64 route included, are required.
func TestBuildJobs_Darwin_IPv6Only(t *testing.T) {
	sw := newTestIPv6Switch()
	info := testInfoDarwinIPv6Only(sw)

	jobs := buildJobs(zerolog.Nop(), info)

	want := append([]NetworkJob{{
		Description: "bring TUN interface up",
		Apply:       linkUpAction{name: "utun9"},
		Reset:       linkDownAction{name: "utun9"},
	}}, ipv6Jobs(zerolog.Nop(), info, netip.MustParsePrefix("2000::/3"))...)
	assert.Equal(t, want, jobs)
	require.Len(t, jobs, 5)
	for _, job := range jobs {
		assert.False(t, job.Optional, job.Description)
	}
	assert.Equal(t, []tables.Route{
		tunRoute(info, netip.MustParsePrefix("2000::/3")),
		tunRoute(info, netip.MustParsePrefix("64:ff9b::/96")),
	}, addedRoutes(jobs), "only the IPv6 routes are added")
}

// TestApplyJobs_Darwin_IPv6OnlyFailureIsFatal checks that a failed IPv6 job
// fails an IPv6-only run and rolls back the jobs before it.
func TestApplyJobs_Darwin_IPv6OnlyFailureIsFatal(t *testing.T) {
	for _, fail := range []int{0, 1, 3, 4} {
		t.Run(fmt.Sprint(fail), func(t *testing.T) {
			sw := newTestIPv6Switch()
			jobs := buildJobs(zerolog.Nop(), testInfoDarwinIPv6Only(sw))
			runs := make([]int, len(jobs))
			resets := make([]int, len(jobs))
			for i := range jobs {
				if i == 2 {
					continue // the switch
				}
				var err error
				if i == fail {
					err = errors.New("failed")
				}
				jobs[i].Apply = recordAction{runs: &runs[i], err: err}
				jobs[i].Reset = recordAction{runs: &resets[i]}
			}

			applied, err := ApplyJobs(zerolog.Nop(), jobs)

			require.Error(t, err)
			assert.Nil(t, applied)
			for i := range fail {
				if i != 2 {
					assert.Equal(t, 1, resets[i], "job %d is rolled back", i)
				}
			}
			assert.False(t, sw.on.Load())
		})
	}
}

func TestIPv6OnlyRoutableDarwin(t *testing.T) {
	assert.NoError(t, ipv6OnlyRoutableDarwin(true, "", nil))
	assert.EqualError(t, ipv6OnlyRoutableDarwin(false, "", nil),
		"IPv6-only network: no IPv6 route to the internet was found")
	assert.EqualError(t, ipv6OnlyRoutableDarwin(true, "en5", nil),
		"IPv6-only network: interface en5 has an address in fd53:7064::/48, "+
			"which the TUN takes its IPv6 address from")
	assert.ErrorContains(t,
		ipv6OnlyRoutableDarwin(true, "", errors.New("interfaces unavailable")),
		"interfaces unavailable")
}

// internetRoute returns the IPv4 route of the interface the kernel routes
// the internet through, as TUN mode pins its sockets to, or skips the test
// when there is none.
func internetRoute(t *testing.T) *route.Egress {
	t.Helper()
	iface, localIP, err := route.InternetInterface()
	if err != nil {
		t.Skipf("no IPv4 default route: %v", err)
	}
	return &route.Egress{Family: netutil.FamilyV4, Iface: *iface, LocalIP: localIP}
}

// loopbackRoute returns a route of fam through the loopback interface.
func loopbackRoute(t *testing.T, fam netutil.Family) *route.Egress {
	t.Helper()
	lo, err := net.InterfaceByName("lo0")
	require.NoError(t, err)
	return &route.Egress{Family: fam, Iface: *lo}
}

// boundIf returns the IP_BOUND_IF of c's socket.
func boundIf(t *testing.T, c syscall.Conn) int {
	t.Helper()
	return getsockoptInt(t, c, unix.IPPROTO_IP, unix.IP_BOUND_IF)
}

// boundIf6 returns the IPV6_BOUND_IF of c's socket.
func boundIf6(t *testing.T, c syscall.Conn) int {
	t.Helper()
	return getsockoptInt(t, c, unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF)
}

// getsockoptInt returns the socket option opt at level of c's socket.
func getsockoptInt(t *testing.T, c syscall.Conn, level, opt int) int {
	t.Helper()
	raw, err := c.SyscallConn()
	require.NoError(t, err)
	var value int
	var sockErr error
	require.NoError(t, raw.Control(func(fd uintptr) {
		value, sockErr = unix.GetsockoptInt(int(fd), level, opt)
	}))
	require.NoError(t, sockErr)
	return value
}

// listenUDP opens a UDP socket on address with control.
func listenUDP(
	t *testing.T,
	network, address string,
	control func(network, address string, c syscall.RawConn) error,
) *net.UDPConn {
	t.Helper()
	lc := net.ListenConfig{Control: control}
	pc, err := lc.ListenPacket(context.Background(), network, address)
	require.NoError(t, err)
	t.Cleanup(func() { _ = pc.Close() })
	return pc.(*net.UDPConn)
}

// listenUDP6Loopback opens a UDP socket on [::1] with control, or skips
// the test when loopback IPv6 is unavailable.
func listenUDP6Loopback(
	t *testing.T,
	control func(network, address string, c syscall.RawConn) error,
) *net.UDPConn {
	t.Helper()
	probe, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 on lo0: %v", err)
	}
	_ = probe.Close()
	return listenUDP(t, "udp6", "[::1]:0", control)
}

func TestEgressControl_Darwin(t *testing.T) {
	assert.Nil(t, EgressControl(nil, 0))
	assert.Nil(t, EgressControl(&route.Egress{}, 0))

	t.Run("ipv4", func(t *testing.T) {
		rt := loopbackRoute(t, netutil.FamilyV4)
		control := EgressControl(rt, 0)
		require.NotNil(t, control)

		pc := listenUDP(t, "udp4", "127.0.0.1:0", control)
		assert.Equal(t, rt.Iface.Index, boundIf(t, pc))
	})

	t.Run("ipv6", func(t *testing.T) {
		rt := loopbackRoute(t, netutil.FamilyV6)
		control := EgressControl(rt, 0)
		require.NotNil(t, control)

		pc := listenUDP6Loopback(t, control)
		assert.Equal(t, rt.Iface.Index, boundIf6(t, pc))
	})

	// The socket's network decides the option, whatever rt's family.
	for _, fam := range []netutil.Family{0, netutil.FamilyV4} {
		t.Run("ipv6 socket, route family "+fam.String(), func(t *testing.T) {
			rt := loopbackRoute(t, fam)
			pc := listenUDP6Loopback(t, EgressControl(rt, 0))
			assert.Equal(t, rt.Iface.Index, boundIf6(t, pc))
		})
	}
}

func TestSocketFamily(t *testing.T) {
	tcs := []struct {
		network  string
		fallback netutil.Family
		want     netutil.Family
	}{
		{"tcp4", netutil.FamilyV6, netutil.FamilyV4},
		{"udp4", netutil.FamilyV6, netutil.FamilyV4},
		{"ip4", netutil.FamilyV6, netutil.FamilyV4},
		{"ip4:255", netutil.FamilyV6, netutil.FamilyV4},
		{"tcp6", netutil.FamilyV4, netutil.FamilyV6},
		{"udp6", netutil.FamilyV4, netutil.FamilyV6},
		{"ip6:tcp", netutil.FamilyV4, netutil.FamilyV6},
		{"tcp", netutil.FamilyV6, netutil.FamilyV6},
		{"", netutil.FamilyV4, netutil.FamilyV4},
		{"ip:6", 0, 0},
	}
	for _, tc := range tcs {
		t.Run(tc.network, func(t *testing.T) {
			assert.Equal(t, tc.want, socketFamily(tc.network, tc.fallback))
		})
	}
}

// TestBindDialer_UsesEgressControl checks that dialed connections are
// pinned exactly as EgressControl pins the raw sockets of fake packets. A
// UDP connect sends nothing.
func TestBindDialer_UsesEgressControl(t *testing.T) {
	rt := internetRoute(t)
	n := &EgressBinder{egress4: rt}

	var d net.Dialer
	require.NoError(t, n.BindDialer(&d, "udp4", net.IPv4(192, 0, 2, 1)))
	require.NotNil(t, d.Control)
	require.IsType(t, &net.UDPAddr{}, d.LocalAddr, "IPv4 pins the source address")

	c, err := d.Dial("udp4", "192.0.2.1:9")
	require.NoError(t, err)
	defer func() { _ = c.Close() }()
	assert.Equal(t, rt.Iface.Index, boundIf(t, c.(*net.UDPConn)))
}

// TestBindDialer_IPv6 checks that an IPv6 dial is pinned to the IPv6
// egress with IPV6_BOUND_IF and leaves the source address to the kernel.
// The control is checked on a socket of its own: this host may have no
// IPv6 route to dial through.
func TestBindDialer_IPv6(t *testing.T) {
	egress4 := &route.Egress{
		Family: netutil.FamilyV4,
		Iface:  net.Interface{Index: 999, Name: "en999"},
	}
	egress6 := loopbackRoute(t, netutil.FamilyV6)
	n := &EgressBinder{egress4: egress4, egress6: egress6}

	for _, network := range []string{"tcp", "tcp6", "udp6"} {
		t.Run(network, func(t *testing.T) {
			var d net.Dialer
			require.NoError(t, n.BindDialer(&d, network, net.ParseIP("2001:db8::1")))
			assert.Nil(t, d.LocalAddr, "the kernel picks the source address")
			require.NotNil(t, d.Control)

			pc := listenUDP6Loopback(t, d.Control)
			assert.Equal(t, egress6.Iface.Index, boundIf6(t, pc))
		})
	}
}

func TestBindDialer_NoEgressForFamily(t *testing.T) {
	n := &EgressBinder{egress4: loopbackRoute(t, netutil.FamilyV4)}
	var d net.Dialer
	err := n.BindDialer(&d, "tcp", net.ParseIP("2001:db8::1"))
	require.EqualError(t, err, "no ipv6 egress for target 2001:db8::1")
	assert.Nil(t, d.Control)
	assert.Nil(t, d.LocalAddr)
}
