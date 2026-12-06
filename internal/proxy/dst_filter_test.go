package proxy

import (
	"context"
	"net"
	"net/netip"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/ipv6/nat64"
	"github.com/xvzc/spoofdpi/internal/netutil"
)

func TestValidateRecursiveDestinations(t *testing.T) {
	const listenPort = 8080
	listen := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: listenPort}

	tcs := []struct {
		name  string
		addrs []string
		port  int
		want  bool
	}{
		{"ipv4 unspecified on the listen port", []string{"0.0.0.0"}, listenPort, false},
		{"ipv4 unspecified on another port", []string{"0.0.0.0"}, 443, false},
		{"ipv6 unspecified on the listen port", []string{"::"}, listenPort, false},
		{"ipv6 unspecified on another port", []string{"::"}, 443, false},
		{"ipv4-mapped unspecified", []string{"::ffff:0.0.0.0"}, 443, false},
		{"unspecified among others", []string{"192.0.2.1", "::"}, 443, false},
		{"loopback on the listen port", []string{"127.0.0.1"}, listenPort, false},
		{
			"ipv4-mapped loopback on the listen port",
			[]string{"::ffff:127.0.0.1"},
			listenPort,
			false,
		},
		{"ipv6 loopback on the listen port", []string{"::1"}, listenPort, false},
		{"loopback on another port", []string{"127.0.0.1"}, 443, true},
		{"public address on the listen port", []string{"192.0.2.1"}, listenPort, true},
		{"public address on another port", []string{"2001:db8::1"}, 443, true},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var addrs []netip.Addr
			for _, a := range tc.addrs {
				addrs = append(addrs, netip.MustParseAddr(a))
			}

			err := ValidateRecursiveDestinations(addrs, tc.port, listen)
			if tc.want {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
		})
	}
}

func TestValidateRecursiveDestinations_InterfaceAddr(t *testing.T) {
	const listenPort = 8080
	listen := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: listenPort}

	ifAddrs, err := net.InterfaceAddrs()
	require.NoError(t, err)

	var ifaceAddr netip.Addr
	for _, addr := range ifAddrs {
		ipnet, ok := addr.(*net.IPNet)
		if !ok {
			continue
		}
		a, ok := netip.AddrFromSlice(ipnet.IP)
		if ok && !a.Unmap().IsLoopback() {
			ifaceAddr = a.Unmap()
			break
		}
	}
	if !ifaceAddr.IsValid() {
		t.Skip("no non-loopback interface address")
	}

	// A zone on the destination does not hide the interface address.
	dstAddr := netutil.NormalizeAddr(ifaceAddr.WithZone("lo0"))

	err = ValidateRecursiveDestinations([]netip.Addr{dstAddr}, listenPort, listen)
	require.ErrorContains(t, err, "interface addr detected")

	err = ValidateRecursiveDestinations([]netip.Addr{dstAddr}, 443, listen)
	require.NoError(t, err)
}

func TestValidateRecursiveDestinations_Errors(t *testing.T) {
	const listenPort = 8080
	listen := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: listenPort}

	tcs := []struct {
		name    string
		addrs   []netip.Addr
		port    int
		wantErr string // "" for no error
	}{
		{"loopback off the listen port", ips("127.0.0.1"), 443, ""},
		{
			"loopback on the listen port",
			ips("127.0.0.1"),
			listenPort,
			"loopback addr detected 127.0.0.1",
		},
		{
			"unspecified on any port",
			ips("192.0.2.1", "::"),
			443,
			"unspecified addr detected ::",
		},
		{
			"own IPv6 literal",
			ips("::1"),
			listenPort,
			"loopback addr detected ::1",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateRecursiveDestinations(tc.addrs, tc.port, listen)
			if tc.wantErr == "" {
				assert.NoError(t, err)
			} else {
				assert.EqualError(t, err, tc.wantErr)
			}
		})
	}
}

// A connection is validated on all the addresses of its host, before the
// connection rule's ipv6 = false filter drops any: an address of the proxy itself or
// an unspecified one is refused as such, not as IPv4-only. HTTP and SOCKS5
// CONNECT call the two in this order; their SelfBeforeIPv6Off tests pin it.
func TestValidateRecursiveDestinations_BeforeFilterIPv6Destinations(t *testing.T) {
	ipv4Only := &config.ConnSettings{IPv4Only: true}
	const listenPort = 8080
	listen := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: listenPort}
	hosts := &HostResolver{}

	tcs := []struct {
		name    string
		addrs   []netip.Addr
		port    int
		wantErr string
		// wantFilterErr is the error that the filter alone would give.
		wantFilterErr error
	}{
		{
			"own IPv6 literal",
			ips("::1"),
			listenPort,
			"loopback addr detected ::1",
			ErrIPv4Only,
		},
		{
			"an unspecified AAAA that the filter drops",
			ips("::", "192.0.2.1"),
			443,
			"unspecified addr detected ::",
			nil,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			resolved := ResolvedHost{Conn: ipv4Only, Addrs: tc.addrs}

			err := ValidateRecursiveDestinations(resolved.Addrs, tc.port, listen)
			assert.EqualError(t, err, tc.wantErr)

			_, err = hosts.FilterIPv6Destinations(resolved)
			assert.ErrorIs(t, err, tc.wantFilterErr)
		})
	}
}

func TestFilterIPv6Destinations_Rules(t *testing.T) {
	ipv4Only := &config.ConnSettings{IPv4Only: true}

	tcs := []struct {
		name    string
		conn    *config.ConnSettings
		addrs   []netip.Addr
		want    []netip.Addr
		wantErr error
	}{
		{
			"base settings",
			&config.ConnSettings{},
			ips("2001:db8::1", "192.0.2.1"),
			ips("2001:db8::1", "192.0.2.1"),
			nil,
		},
		{
			"rule on",
			&config.ConnSettings{IPv6: true},
			ips("2001:db8::1"),
			ips("2001:db8::1"),
			nil,
		},
		{
			"rule off drops IPv6",
			ipv4Only,
			ips("2001:db8::1", "192.0.2.1", "2001:db8::2", "192.0.2.2"),
			ips("192.0.2.1", "192.0.2.2"),
			nil,
		},
		{
			"rule off keeps an IPv4-mapped address",
			ipv4Only,
			ips("::ffff:192.0.2.1"),
			ips("::ffff:192.0.2.1"),
			nil,
		},
		{"rule off without IPv4", ipv4Only, ips("2001:db8::1"), nil, ErrIPv4Only},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			hosts := &HostResolver{}
			got, err := hosts.FilterIPv6Destinations(
				ResolvedHost{Conn: tc.conn, Addrs: tc.addrs},
			)
			assert.ErrorIs(t, err, tc.wantErr)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestFilterIPv6Destinations_NAT64(t *testing.T) {
	ipv4Only := &config.ConnSettings{IPv4Only: true}
	translator := wellKnownTranslator(t)

	hosts := &HostResolver{Translator: translator}
	got, err := hosts.FilterIPv6Destinations(ResolvedHost{
		Conn:  ipv4Only,
		Addrs: ips("2001:db8::1", "64:ff9b::102:304", "192.0.2.1"),
	})
	require.NoError(t, err)
	assert.Equal(t, ips("64:ff9b::102:304", "192.0.2.1"), got,
		"a NAT64 address counts as IPv4")

	hosts = &HostResolver{}
	_, err = hosts.FilterIPv6Destinations(
		ResolvedHost{Conn: ipv4Only, Addrs: ips("64:ff9b::102:304")},
	)
	assert.ErrorIs(t, err, ErrIPv4Only, "without a translator it is IPv6")
}

// The addresses of a host that an IPv4-only connection rule matches are
// its IPv4 ones, NAT64 addresses of the translator included.
func TestHostResolver_FilterIPv6Destinations(t *testing.T) {
	ipv4Only := &config.ConnSettings{IPv4Only: true}
	addrs := ips("2001:db8::1", "64:ff9b::102:304", "192.0.2.1")

	tcs := []struct {
		name       string
		conn       *config.ConnSettings
		translator *nat64.Translator
		addrs      []netip.Addr
		want       []netip.Addr
		wantErr    error
	}{
		{"no rule: all", &config.ConnSettings{}, nil, addrs, addrs, nil},
		{
			"ipv6 = false with a translator",
			ipv4Only,
			wellKnownTranslator(t),
			addrs,
			ips("64:ff9b::102:304", "192.0.2.1"),
			nil,
		},
		{
			"ipv6 = false without a translator",
			ipv4Only,
			nil,
			addrs,
			ips("192.0.2.1"),
			nil,
		},
		{"ipv6 = false without IPv4", ipv4Only, nil, ips("2001:db8::1"), nil, ErrIPv4Only},
		{
			// A zoned link-local literal is an IPv6 address like any other.
			"ipv6 = false refuses a zoned link-local literal",
			ipv4Only,
			nil,
			[]netip.Addr{netip.MustParseAddr("fe80::1%lo0")},
			nil,
			ErrIPv4Only,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			hosts := &HostResolver{Translator: tc.translator}
			resolved := ResolvedHost{
				Conn:  tc.conn,
				Addrs: tc.addrs,
			}

			got, err := hosts.FilterIPv6Destinations(resolved)

			assert.ErrorIs(t, err, tc.wantErr)
			if tc.wantErr != nil {
				assert.Same(t, tc.wantErr, err, "ErrIPv4Only is not wrapped")
			}
			assert.Equal(t, tc.want, got)
		})
	}
}

// A connection rule with ipv6 = false filters the IPv6 addresses of the
// hosts it matches, by name or by address, as Resolve selects it.
func TestHostResolver_FilterIPv6Destinations_ConnRule(t *testing.T) {
	answer := ips("2001:db8::1", "192.0.2.1")
	tcs := []struct {
		name    string
		match   config.KindRule[config.ConnSettings]
		host    string
		want    []netip.Addr
		wantErr error
	}{
		{
			name:  "matched by name",
			match: connRule(0, 10, []string{"a.test"}, nil, true),
			host:  "a.test",
			want:  ips("192.0.2.1"),
		},
		{
			name:  "matched by an address of the answer",
			match: connRule(0, 10, nil, []string{"2001:db8::/32"}, true),
			host:  "a.test",
			want:  ips("192.0.2.1"),
		},
		{
			name:    "an IPv6 literal matched by address",
			match:   connRule(0, 10, nil, []string{"2001:db8::/32"}, true),
			host:    "2001:db8::1",
			wantErr: ErrIPv4Only,
		},
		{
			name:  "another name keeps IPv6",
			match: connRule(0, 10, []string{"a.test"}, nil, true),
			host:  "b.test",
			want:  answer,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			policy, err := NewPolicy(
				&config.RuntimeConfig{},
				config.RuleSets{Conn: []config.KindRule[config.ConnSettings]{tc.match}},
				nil,
			)
			require.NoError(t, err)
			hosts := &HostResolver{Policy: policy, Names: &fakeResolver{addrs: answer}}

			resolved, err := hosts.Resolve(context.Background(), zerolog.Nop(), tc.host)
			require.NoError(t, err)
			got, err := hosts.FilterIPv6Destinations(resolved)

			assert.ErrorIs(t, err, tc.wantErr)
			assert.Equal(t, tc.want, got)
		})
	}
}
