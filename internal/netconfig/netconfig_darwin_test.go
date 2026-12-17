//go:build darwin

package netconfig

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/packetio/capture"
	"github.com/xvzc/spoofdpi/internal/packetio/inject"
	"github.com/xvzc/spoofdpi/internal/sysnet/netif"
	"github.com/xvzc/spoofdpi/internal/sysnet/route"
	"github.com/xvzc/spoofdpi/internal/sysnet/tables"
	"github.com/xvzc/spoofdpi/internal/testutil"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"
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
		"no IPv6 route to the internet was found")
	assert.EqualError(t, ipv6OnlyRoutableDarwin(true, "en5", nil),
		"interface en5 has an address in fd53:7064::/48, "+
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

// testNet1 is a TEST-NET-1 address (RFC 5737) that no host answers.
var testNet1 = netip.MustParseAddr("192.0.2.1")

// TestEgressControlLive_RawSocket_RequireRoot pins the raw IPv4 socket of fake packets
// with EgressControl, as TUN mode does, and checks that the pin holds:
//   - the socket's IP_BOUND_IF, read back, is the pinned interface;
//   - pinned to the interface of the default route, a TTL 1 packet to
//     TEST-NET-1 leaves on that interface.
//
// Run it while spoofdpi's TUN mode is up to check that pinned fakes escape
// the TUN's 0/1 and 128/1 routes.
//
// It does not pin to lo0 to see a send fail: darwin ignores IP_BOUND_IF
// set to the loopback interface, and the packet leaves by the default
// route.
func TestEgressControlLive_RawSocket_RequireRoot(t *testing.T) {
	testutil.RequireRoot(t)
	rt := internetRoute(t)
	src, ok := netip.AddrFromSlice(rt.LocalIP)
	require.True(t, ok)
	src = src.Unmap()

	t.Run("default interface", func(t *testing.T) {
		h, err := capture.NewHandleWithReadTimeout(&rt.Iface, 100*time.Millisecond)
		require.NoError(t, err)
		t.Cleanup(h.Close)
		require.NoError(t, h.SetFilter(capture.TCPHosts([]netip.Addr{testNet1})))

		s := openPinned(t, rt)
		require.NoError(t, s.Send(tcpPacket(t, src, testNet1, 47002)))

		seen := false
		for deadline := time.Now().Add(3 * time.Second); !seen && time.Now().Before(deadline); {
			data, _, err := h.ReadPacketData()
			if capture.IsReadTimeout(err) {
				continue
			}
			require.NoError(t, err)
			pkt := gopacket.NewPacket(data, h.LinkType(), gopacket.Default)
			ip4, ok := pkt.NetworkLayer().(*layers.IPv4)
			seen = ok && ip4.TTL == 1
		}
		assert.True(t, seen, "the pinned fake leaves on %s", rt.Iface.Name)
	})
}

// openPinned opens the IPv4 sender of fake packets pinned to rt's
// interface, and checks that the raw socket's IP_BOUND_IF is that
// interface.
func openPinned(t *testing.T, rt *route.Egress) inject.Sender {
	t.Helper()
	control := EgressControl(rt, 0)
	require.NotNil(t, control)

	boundIndex := -1
	readBack := func(network, address string, c syscall.RawConn) error {
		if err := control(network, address, c); err != nil {
			return err
		}
		var sockErr error
		err := c.Control(func(fd uintptr) {
			boundIndex, sockErr = syscall.GetsockoptInt(
				int(fd), syscall.IPPROTO_IP, syscall.IP_BOUND_IF,
			)
		})
		if err != nil {
			return err
		}
		return sockErr
	}

	s, err := inject.Open(netutil.FamilyV4, inject.Options{Control: readBack})
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })
	assert.Equal(t, rt.Iface.Index, boundIndex, "IP_BOUND_IF of the raw socket")
	return s
}

// tcpPacket returns a TTL 1 ACK segment from src:srcPort to dst:9.
func tcpPacket(t *testing.T, src, dst netip.Addr, srcPort uint16) inject.Packet {
	t.Helper()
	tcp := &layers.TCP{
		SrcPort: layers.TCPPort(srcPort),
		DstPort: 9,
		Seq:     0x5eed0001,
		Ack:     0x5eed0002,
		ACK:     true,
		Window:  12345,
	}
	require.NoError(t, tcp.SetNetworkLayerForChecksum(&layers.IPv4{
		SrcIP:    src.AsSlice(),
		DstIP:    dst.AsSlice(),
		Protocol: layers.IPProtocolTCP,
	}))
	buf := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buf,
		gopacket.SerializeOptions{ComputeChecksums: true, FixLengths: true}, tcp))
	return inject.Packet{Src: src, Dst: dst, Proto: 6, HopLimit: 1, L4: buf.Bytes()}
}

// testNetworkInfo returns the network info of TUN mode on a new utun, with
// two changes that keep the host's traffic where it is: the TUN takes
// TEST-NET-2 and TEST-NET-3 (RFC 5737) in place of the 0/1 and 128/1
// halves, and the physical interface is lo0 with the gateway 127.0.0.1,
// so the scoped default route serves only sockets bound to lo0. The utun
// is closed when the test ends.
func testNetworkInfo(t *testing.T) (*tunNetworkInfoDarwin, tun.Device) {
	t.Helper()
	dev, err := tun.CreateTUN("utun", 1500)
	require.NoError(t, err)
	var closeOnce sync.Once
	t.Cleanup(func() { closeOnce.Do(func() { _ = dev.Close() }) })
	tunName, err := dev.Name()
	require.NoError(t, err)
	tunIface, err := net.InterfaceByName(tunName)
	require.NoError(t, err)
	lo, err := net.InterfaceByName("lo0")
	require.NoError(t, err)

	cidr, err := route.FindSafeCIDR()
	require.NoError(t, err)
	tunCIDR := netip.MustParsePrefix(cidr).Masked()

	routes, err := tables.Routes(netutil.FamilyV4, 0)
	require.NoError(t, err)
	require.Nil(t, systemScopedDefault(routes, lo.Index),
		"lo0 has a scoped default route before the test")

	return &tunNetworkInfoDarwin{
		Gateway:        netip.MustParseAddr("127.0.0.1"),
		PhysIfaceName:  lo.Name,
		PhysIfaceIndex: lo.Index,
		TUNName:        tunName,
		TUNIndex:       tunIface.Index,
		TunLocal:       netip.PrefixFrom(tunCIDR.Addr().Next(), tunCIDR.Bits()),
		TunRemote:      tunCIDR.Addr().Next().Next(),
		RouteTargetCIDRs: []netip.Prefix{
			tunCIDR,
			netip.MustParsePrefix("198.51.100.0/24"),
			netip.MustParsePrefix("203.0.113.0/24"),
		},
	}, &closingDevice{Device: dev, once: &closeOnce}
}

// closingDevice closes its utun once, however often Close is called.
type closingDevice struct {
	tun.Device
	once *sync.Once
}

func (d *closingDevice) Close() error {
	d.once.Do(func() { _ = d.Device.Close() })
	return nil
}

// dumpedRoute returns the route of the dump that a, a route of the jobs,
// added, and whether there is one.
func dumpedRoute(t *testing.T, a tables.Route) (tables.Route, bool) {
	t.Helper()
	routes, err := tables.Routes(netutil.FamilyV4, 0)
	require.NoError(t, err)
	for _, r := range routes {
		if isAddedRoute(r, a) {
			return r, true
		}
	}
	return tables.Route{}, false
}

// applyTestJobs applies the jobs of info and resets them when the test
// ends, unless the test reset them.
func applyTestJobs(t *testing.T, info *tunNetworkInfoDarwin) []tables.Route {
	t.Helper()
	jobs := buildJobs(zerolog.Nop(), info)
	applied, err := ApplyJobs(zerolog.New(io.Discard), jobs)
	require.NoError(t, err)
	require.Len(t, applied, len(jobs))
	added := addedRoutes(jobs)
	require.Len(t, added, len(info.RouteTargetCIDRs)+1)
	t.Cleanup(func() {
		for _, a := range slices.Backward(added) {
			if _, there := dumpedRoute(t, a); there {
				assert.NoError(t, deleteRouteAction{route: a}.Run(), "clean up %s", a)
			}
		}
	})
	return added
}

// testRouteTable returns the host's routing table as the leftover search
// of a test sees it: the routes on the interface with index, which the
// test configures, and the routes through utuns, which show running
// instances. A leftover of the host elsewhere stays out of the test's
// reach.
func testRouteTable(t *testing.T, index int) routeTable {
	t.Helper()
	table := systemRouteTable
	table.dump = func(fam netutil.Family) ([]tables.Route, error) {
		routes, err := systemRouteTable.dump(fam)
		if err != nil {
			return nil, err
		}
		names, err := systemRouteTable.interfaceNames()
		if err != nil {
			return nil, err
		}
		return slices.DeleteFunc(routes, func(r tables.Route) bool {
			onIndex := r.Index == index || r.GatewayLink == index
			throughUTUN := isUTUN(names[r.Index]) || isUTUN(names[r.GatewayLink]) ||
				isUTUN(r.IfName)
			return !onIndex && !throughUTUN
		}), nil
	}
	return table
}

// TestJobs_RequireRoot applies the TUN mode jobs on a new utun, checks
// that their routes are tagged and that the leftover search takes them
// for a running instance, then resets them and checks that none is left.
func TestJobs_RequireRoot(t *testing.T) {
	testutil.RequireRoot(t)
	info, _ := testNetworkInfo(t)
	table := testRouteTable(t, info.PhysIfaceIndex)
	var resetLogs bytes.Buffer
	jobs := buildJobs(zerolog.New(&resetLogs), info)
	applied, err := ApplyJobs(zerolog.New(io.Discard), jobs)
	require.NoError(t, err)
	reset := sync.OnceFunc(func() { ResetJobs(zerolog.New(io.Discard), applied) })
	t.Cleanup(reset)

	flags, err := netif.Flags(info.TUNName)
	require.NoError(t, err)
	assert.NotZero(t, flags&unix.IFF_UP, "%s is up", info.TUNName)
	for _, a := range addedRoutes(jobs) {
		r, ok := dumpedRoute(t, a)
		if assert.True(t, ok, "%s is in the table", a) {
			t.Logf("dumped: %s", r)
			assert.NotZero(t, r.Flags&unix.RTF_STATIC, "%s is static", r)
		}
		if isScopedDefault4(a) {
			assert.True(t, isOwnScopedDefaultShape(r),
				"%s has the shape of a TUN mode leftover", r)
		} else {
			assert.True(t, isLiveTUNRoute(r, map[int]string{info.TUNIndex: info.TUNName}),
				"%s shows a running instance", r)
		}
	}

	var logs bytes.Buffer
	cleanLeftovers(zerolog.New(&logs), table)
	assert.Contains(t, logs.String(), "another spoofdpi instance is running")
	_, ok := dumpedRoute(t, scopedDefaultRoute(info))
	assert.True(t, ok, "the scoped default route of a running instance stays")

	reset()
	assert.Empty(t, resetLogs.String(), "the reset deletes the scoped default route")
	logs.Reset()
	checkLeftoversAfterReset(zerolog.New(&logs), table, addedRoutes(jobs))
	assert.Empty(t, logs.String(), "no route is left after the reset")
}

// TestIPv6Jobs_RequireRoot applies the IPv6 jobs on a new utun, with a
// documentation prefix in place of 2000::/3 so that the host's IPv6 traffic
// stays where it is. It checks that the TUN has the ULA and the route is in
// the table, then resets the jobs and checks that both are gone.
func TestIPv6Jobs_RequireRoot(t *testing.T) {
	testutil.RequireRoot(t)
	info, _ := testNetworkInfo(t)
	sw := newTestIPv6Switch()
	info.IPv6Forwarding = sw
	require.NoError(t, netif.SetUp(info.TUNName))
	capture := netip.MustParsePrefix("2001:db8:7064::/48")
	jobs := ipv6Jobs(zerolog.Nop(), info, capture)
	applied, err := ApplyJobs(zerolog.New(io.Discard), jobs)
	require.NoError(t, err)
	reset := sync.OnceFunc(func() { ResetJobs(zerolog.New(io.Discard), applied) })
	t.Cleanup(reset)
	require.Len(t, applied, len(jobs))

	hasULA := func() bool {
		iface, err := net.InterfaceByName(info.TUNName)
		require.NoError(t, err)
		addrs, err := iface.Addrs()
		require.NoError(t, err)
		return slices.ContainsFunc(addrs, func(a net.Addr) bool {
			ipNet, ok := a.(*net.IPNet)
			return ok && ipNet.IP.Equal(tunULA.Addr().AsSlice())
		})
	}
	hasRoute := func() bool {
		routes, err := tables.Routes(netutil.FamilyV6, 0)
		require.NoError(t, err)
		return slices.ContainsFunc(routes, func(r tables.Route) bool {
			return r.Dst == capture && r.GatewayLink == info.TUNIndex
		})
	}
	assert.True(t, hasULA(), "%s has %s", info.TUNName, tunULA)
	assert.True(t, hasRoute(), "the route to %s is in the table", capture)
	assert.True(t, sw.on.Load(), "the TUN netstack forwards IPv6")

	reset()
	assert.False(t, hasRoute(), "the reset deletes the route")
	assert.False(t, hasULA(), "the reset deletes the ULA")
	assert.False(t, sw.on.Load(), "the TUN netstack refuses IPv6 again")
}

// TestIPv6OnlyJobs_RequireRoot applies the jobs of an IPv6-only network on a
// new utun, with documentation prefixes in place of 2000::/3 and the NAT64
// prefix so that the host's IPv6 traffic stays where it is. It checks that
// the utun is up without an IPv4 address, that only IPv6 routes are added,
// and that the routes go with the utun when it closes, as at the end of a
// crashed process, so that nothing is left to clean up.
func TestIPv6OnlyJobs_RequireRoot(t *testing.T) {
	testutil.RequireRoot(t)
	ipv4Info, dev := testNetworkInfo(t)
	sw := newTestIPv6Switch()
	info := &tunNetworkInfoDarwin{
		TUNName:        ipv4Info.TUNName,
		TUNIndex:       ipv4Info.TUNIndex,
		IPv6Enabled:    true,
		HasIPv6Egress:  true,
		IPv6Forwarding: sw,
		NAT64Prefixes:  []netip.Prefix{netip.MustParsePrefix("2001:db8:64::/96")},
		IPv6Only:       true,
	}
	jobs := buildJobs(zerolog.Nop(), info)
	// buildJobs routes 2000::/3 into the TUN, which would take the host's
	// IPv6: the test routes a documentation prefix instead.
	jobs = append(jobs[:1], ipv6Jobs(zerolog.Nop(), info,
		netip.MustParsePrefix("2001:db8:7064::/48"))...)
	applied, err := ApplyJobs(zerolog.New(io.Discard), jobs)
	require.NoError(t, err)
	reset := sync.OnceFunc(func() { ResetJobs(zerolog.New(io.Discard), applied) })
	t.Cleanup(reset)
	require.Len(t, applied, len(jobs))

	flags, err := netif.Flags(info.TUNName)
	require.NoError(t, err)
	assert.NotZero(t, flags&unix.IFF_UP, "%s is up", info.TUNName)
	iface, err := net.InterfaceByName(info.TUNName)
	require.NoError(t, err)
	addrs, err := iface.Addrs()
	require.NoError(t, err)
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		assert.False(t, ok && ipNet.IP.To4() != nil, "no IPv4 address on the utun: %s", a)
	}
	assert.True(t, sw.on.Load(), "the TUN netstack forwards IPv6")
	routes6 := func() []tables.Route {
		routes, err := tables.Routes(netutil.FamilyV6, 0)
		require.NoError(t, err)
		return slices.DeleteFunc(routes, func(r tables.Route) bool {
			return r.GatewayLink != info.TUNIndex || r.Flags&routeTag == 0
		})
	}
	assert.Len(t, routes6(), 2, "the capture and NAT64 routes are in the table")
	for _, a := range addedRoutes(jobs) {
		assert.True(t, a.Dst.Addr().Is6(), "only IPv6 routes are added: %s", a)
	}

	require.NoError(t, dev.Close())
	require.Eventually(t, func() bool {
		_, err := net.InterfaceByName(info.TUNName)
		return err != nil
	}, 2*time.Second, 10*time.Millisecond, "%s goes away", info.TUNName)
	assert.Empty(t, routes6(), "the routes go with the utun")
	var logs bytes.Buffer
	checkLeftoversAfterReset(zerolog.New(&logs), systemRouteTable, addedRoutes(jobs))
	assert.Empty(t, logs.String(), "nothing is left after the crash")
}

// TestCollectNetworkInfo_IPv4Excluded runs collectNetworkInfo on the
// host's IPv6 egress with ipv4 left out of ip-families, with lo0 standing in
// for the TUN, and changes nothing. A host without an IPv6 route stands
// in its loopback for the egress. It collects no IPv4 information, so
// that buildJobs routes no IPv4 into the TUN, or refuses the host's IPv6
// with the cause and the hint to add ipv4 back.
func TestCollectNetworkInfo_IPv4Excluded(t *testing.T) {
	egress6, err := route.DiscoverEgress(netutil.FamilyV6)
	if err != nil {
		// Without an IPv6 route, the run must fail with the cause.
		lo, err := net.InterfaceByName("lo0")
		require.NoError(t, err)
		egress6 = &route.Egress{Family: netutil.FamilyV6, Iface: *lo}
	}
	n := &TUN{opts: TUNOptions{Egress6: egress6, IPv4Excluded: true}}

	info, err := collectNetworkInfo(n, "lo0")
	if err != nil {
		assert.True(
			t,
			strings.HasPrefix(
				err.Error(),
				"TUN mode captures IPv6 only (ip-families has no ipv4): ",
			),
			err,
		)
		assert.True(
			t,
			strings.HasSuffix(
				err.Error(),
				"; add ipv4 to ip-families (--conn-ip-families ipv4,ipv6)",
			),
			err,
		)
		return
	}
	assert.True(t, info.IPv6Only)
	assert.Empty(t, info.PhysIfaceName)
	assert.Empty(t, info.RouteTargetCIDRs)
	assert.Nil(t, info.SystemScopedDefault)
	for _, r := range addedRoutes(buildJobs(zerolog.Nop(), info)) {
		assert.True(t, r.Dst.Addr().Is6(), "no IPv4 route: %s", r)
	}
}
