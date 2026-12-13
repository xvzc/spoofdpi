//go:build e2e && unix

package e2e

import (
	"net"
	"reflect"
	"testing"
)

func TestIPRouteDev_NonRoot(t *testing.T) {
	tcs := []struct {
		name string
		out  string
		want string
	}{
		{
			"ipv4",
			"1.1.1.1 via 192.168.1.1 dev eth0 src 192.168.1.2 uid 1000 \n    cache \n",
			"eth0",
		},
		{
			"ipv6 with src, metric and pref",
			"2001:4860:4860::8888 from :: via fe80::1 dev wlan0 proto ra " +
				"src 2001:db8::2 metric 600 pref medium\n",
			"wlan0",
		},
		{
			"ipv6 without gateway",
			"2001:4860:4860::8888 from :: dev ppp0 src 2001:db8::2 metric 1024\n",
			"ppp0",
		},
		{
			"ipv6 with expires",
			"2001:4860:4860::8888 from :: via fe80::1 dev eth0 proto ra src 2001:db8::5 " +
				"metric 100 expires 1797sec pref high\n",
			"eth0",
		},
		{"no route", "RTNETLINK answers: Network is unreachable\n", ""},
		{"empty", "", ""},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			if got := ipRouteDev(tc.out); got != tc.want {
				t.Errorf("ipRouteDev = %q, want %q", got, tc.want)
			}
		})
	}
}

// routeGet4 is the output of "route -n get default" on darwin, routeGet6 that
// of "route -n get -inet6 2001:4860:4860::8888" on FreeBSD, and
// routeGet6Darwin the same on darwin.
const (
	routeGet4 = `   route to: default
destination: default
       mask: default
    gateway: 172.20.0.1
  interface: en0
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
 recvpipe  sendpipe  ssthresh  rtt,msec    rttvar  hopcount      mtu     expire
       0         0         0         0         0         0      1500         0
`
	routeGet6 = `   route to: 2001:4860:4860::8888
destination: ::
       mask: ::
    gateway: fe80::1%vtnet1
        fib: 0
  interface: vtnet1
      flags: <UP,GATEWAY,DONE,STATIC>
 recvpipe  sendpipe  ssthresh  rtt,msec    mtu        weight    expire
       0         0         0         0      1500         1         0
`
	routeGet6Darwin = `   route to: 2001:4860:4860::8888
destination: default
       mask: default
    gateway: fe80::1%en0
  interface: en0
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
 recvpipe  sendpipe  ssthresh  rtt,msec    rttvar  hopcount      mtu     expire
       0         0         0         0         0         0      1500         0
`
)

func TestRouteGetField_NonRoot(t *testing.T) {
	tcs := []struct {
		name  string
		out   string
		field string
		want  string
	}{
		{"ipv4 interface", routeGet4, "interface:", "en0"},
		{"ipv4 gateway", routeGet4, "gateway:", "172.20.0.1"},
		{"ipv6 interface", routeGet6, "interface:", "vtnet1"},
		{"ipv6 gateway", routeGet6, "gateway:", "fe80::1%vtnet1"},
		{"darwin ipv6 interface", routeGet6Darwin, "interface:", "en0"},
		{"darwin ipv6 gateway", routeGet6Darwin, "gateway:", "fe80::1%en0"},
		{"no route", "route: writing to routing socket: not in table\n", "interface:", ""},
		{"empty", "", "interface:", ""},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			if got := routeGetField(tc.out, tc.field); got != tc.want {
				t.Errorf("routeGetField(%q) = %q, want %q", tc.field, got, tc.want)
			}
		})
	}
}

func TestIsIPv6EgressSource_NonRoot(t *testing.T) {
	tcs := []struct {
		ip   string
		want bool
	}{
		{"2001:4860::1", true},
		{"2a00:1450::5", true},
		{"fd00::1", true},
		{"fc00::1", true},
		{"fe80::1", false},
		{"::1", false},
		{"192.0.2.1", false},
		{"::ffff:192.0.2.1", false},
	}
	for _, tc := range tcs {
		t.Run(tc.ip, func(t *testing.T) {
			if got := isIPv6EgressSource(net.ParseIP(tc.ip)); got != tc.want {
				t.Errorf("isIPv6EgressSource(%s) = %v, want %v", tc.ip, got, tc.want)
			}
		})
	}
}

func TestCaptureIfaces_NonRoot(t *testing.T) {
	tcs := []struct {
		name     string
		phys     physicalIfaces
		want     []string
		wantV6   bool
		wantText string
	}{
		{
			name:     "dual-stack, one interface",
			phys:     physicalIfaces{v4: "en0", v6: "en0"},
			want:     []string{"en0"},
			wantText: "ipv4=en0 ipv6=en0",
		},
		{
			name:     "dual-stack, two interfaces",
			phys:     physicalIfaces{v4: "eth0", v6: "wlan0"},
			want:     []string{"eth0", "wlan0"},
			wantText: "ipv4=eth0 ipv6=wlan0",
		},
		{
			name:     "ipv4 only",
			phys:     physicalIfaces{v4: "en0"},
			want:     []string{"en0"},
			wantText: "ipv4=en0 ipv6=-",
		},
		{
			name:     "ipv6 only",
			phys:     physicalIfaces{v6: "ens5"},
			want:     []string{"ens5"},
			wantV6:   true,
			wantText: "ipv4=- ipv6=ens5",
		},
		{name: "none", phys: physicalIfaces{}, wantText: "ipv4=- ipv6=-"},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.phys.captureIfaces(); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("captureIfaces = %v, want %v", got, tc.want)
			}
			if got := tc.phys.ipv6Only(); got != tc.wantV6 {
				t.Errorf("ipv6Only = %v, want %v", got, tc.wantV6)
			}
			if got := tc.phys.String(); got != tc.wantText {
				t.Errorf("String = %q, want %q", got, tc.wantText)
			}
		})
	}
}

// fibTable6 is the "netstat -rn -f inet6" table of a FIB without a default
// route, and fibTable6Default the same with one.
const (
	fibTable6 = `Routing tables

Internet6:
Destination                       Gateway                       Flags     Netif Expire
::1                               link#2                        UHS         lo0
`
	fibTable6Default = `Routing tables

Internet6:
Destination                       Gateway                       Flags     Netif Expire
default                           fe80::1%vtnet1                UGS      vtnet1
::1                               link#2                        UHS         lo0
`
)

func TestFreeBSDIPv6Refusal_NonRoot(t *testing.T) {
	tcs := []struct {
		name    string
		table   string
		gateway string
		want    string
	}{
		{"link-local gateway", fibTable6, "fe80::1%vtnet1", ""},
		{"link-local gateway without a zone", fibTable6, "fe80::1", ""},
		{
			"unique local gateway",
			fibTable6,
			"fd00::1",
			"the IPv6 gateway fd00::1 is not link-local",
		},
		{"no gateway", fibTable6, "", ""},
		{"interface as gateway", fibTable6, "ppp0", ""},
		{
			"global gateway",
			fibTable6,
			"2001:db8::1",
			"the IPv6 gateway 2001:db8::1 is not link-local",
		},
		{
			"fib default route",
			fibTable6Default,
			"fe80::1%vtnet1",
			"FIB 3 already has an IPv6 default route",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			if got := freebsdIPv6Refusal("3", tc.table, tc.gateway); got != tc.want {
				t.Errorf("freebsdIPv6Refusal = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestHasDefaultRoute_NonRoot(t *testing.T) {
	if hasDefaultRoute(fibTable6) {
		t.Error("a table without a default route has one")
	}
	if !hasDefaultRoute(fibTable6Default) {
		t.Error("a table with a default route has none")
	}
	if hasDefaultRoute("") {
		t.Error("an empty table has a default route")
	}
}

func TestSelectPhysicalIfaces_NonRoot(t *testing.T) {
	tcs := []struct {
		name          string
		route4        string
		route6        string
		tun           bool
		egressSource6 bool
		want          physicalIfaces
	}{
		{
			name:   "proxy, dual-stack",
			route4: "en0",
			route6: "en1",
			want:   physicalIfaces{v4: "en0", v6: "en1"},
		},
		{
			name:   "proxy, unique local source",
			route4: "en0",
			route6: "en0",
			want:   physicalIfaces{v4: "en0", v6: "en0"},
		},
		{name: "proxy, ipv6 only", route6: "ens5", want: physicalIfaces{v6: "ens5"}},
		{name: "proxy, ipv4 only", route4: "en0", want: physicalIfaces{v4: "en0"}},
		{
			name:          "tun, global source",
			route4:        "eth0",
			route6:        "wlan0",
			tun:           true,
			egressSource6: true,
			want:          physicalIfaces{v4: "eth0", v6: "wlan0"},
		},
		{
			name:   "tun, link-local source only",
			route4: "en0",
			route6: "en0",
			tun:    true,
			want:   physicalIfaces{v4: "en0"},
		},
		{name: "tun, ipv6 only, link-local source only", route6: "ens5", tun: true},
		{
			name:          "tun, ipv6 only, global source",
			route6:        "ens5",
			tun:           true,
			egressSource6: true,
			want:          physicalIfaces{v6: "ens5"},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			got := selectPhysicalIfaces(tc.route4, tc.route6, tc.tun, tc.egressSource6)
			if got != tc.want {
				t.Errorf("selectPhysicalIfaces = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestMisroutedFakes_NonRoot(t *testing.T) {
	tcs := []struct {
		name   string
		phys   physicalIfaces
		iface  string
		fakes4 int
		fakes6 int
		want   []string
	}{
		{
			name:   "one interface",
			phys:   physicalIfaces{v4: "en0", v6: "en0"},
			iface:  "en0",
			fakes4: 3,
			fakes6: 2,
		},
		{
			name:   "two interfaces, each family on its own",
			phys:   physicalIfaces{v4: "eth0", v6: "wlan0"},
			iface:  "wlan0",
			fakes6: 4,
		},
		{
			name:   "ipv4 fakes on the ipv6 interface",
			phys:   physicalIfaces{v4: "eth0", v6: "wlan0"},
			iface:  "wlan0",
			fakes4: 2,
			fakes6: 1,
			want:   []string{"2 IPv4 fakes on wlan0, not on eth0"},
		},
		{
			name:   "ipv6 fakes on the ipv4 interface",
			phys:   physicalIfaces{v4: "eth0", v6: "wlan0"},
			iface:  "eth0",
			fakes4: 1,
			fakes6: 5,
			want:   []string{"5 IPv6 fakes on eth0, not on wlan0"},
		},
		{
			name:   "ipv4 only host",
			phys:   physicalIfaces{v4: "en0"},
			iface:  "en0",
			fakes4: 1,
			fakes6: 1,
		},
		{
			name:   "ipv6 only host",
			phys:   physicalIfaces{v6: "ens5"},
			iface:  "ens5",
			fakes4: 1,
			fakes6: 1,
		},
		{name: "no fakes", phys: physicalIfaces{v4: "eth0", v6: "wlan0"}, iface: "wlan0"},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			got := misroutedFakes(tc.phys, tc.iface, tc.fakes4, tc.fakes6)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("misroutedFakes = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestIPv6OnlyRefusal_NonRoot(t *testing.T) {
	const started = "application failed to start\n"
	tcs := []struct {
		name string
		log  string
		want string
	}{
		{
			name: "darwin unique local conflict",
			log: started + "set system network config: IPv6-only network: interface en5 " +
				"has an address in fd53:7064::/48, which the TUN takes its IPv6 address from\n",
			want: "set system network config: IPv6-only network: interface en5 " +
				"has an address in fd53:7064::/48, which the TUN takes its IPv6 address from",
		},
		{
			name: "freebsd fib default route",
			log: started + "set system network config: IPv6-only network: the TUN cannot " +
				"forward IPv6: FIB 3 already has an IPv6 default route ::/0\n",
			want: "set system network config: IPv6-only network: the TUN cannot " +
				"forward IPv6: FIB 3 already has an IPv6 default route ::/0",
		},
		{
			name: "linux ipv6 disabled",
			log: started + "set system network config: IPv6-only network: IPv6 is " +
				"disabled on tun-spoofdpi (disable_ipv6 is 1)\n",
			want: "set system network config: IPv6-only network: IPv6 is " +
				"disabled on tun-spoofdpi (disable_ipv6 is 1)",
		},
		{
			name: "no ipv6 route is no refusal",
			log: started + "set system network config: IPv6-only network: no IPv6 " +
				"route to the internet was found\n",
		},
		{
			name: "nothing to capture is no refusal",
			log: started + "create server: failed to create sysnet: TUN mode captures " +
				"nothing: no family of ip-families has an egress to route its traffic " +
				"out through\n",
		},
		{name: "empty", log: ""},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			if got := ipv6OnlyRefusal(tc.log); got != tc.want {
				t.Errorf("ipv6OnlyRefusal = %q, want %q", got, tc.want)
			}
		})
	}
}
