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
// ip-family filter drops any: an address of the proxy itself or an
// unspecified one is refused as such, not as an address of another family.
// HTTP and SOCKS5 CONNECT call the two in this order; their
// SelfBeforeIPv6Off tests pin it.
func TestValidateRecursiveDestinations_BeforeFilterByIPFamily(t *testing.T) {
	ipv4Only := &config.ConnOptions{IPFamily: config.IPFamilyIPv4}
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
			ErrNoAvailableAddrs,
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

			_, err = hosts.FilterByIPFamily(resolved)
			assert.ErrorIs(t, err, tc.wantFilterErr)
		})
	}
}

// A connection uses the addresses of its host whose family is in its
// ip-family. An IPv4-mapped address counts as IPv4, and so does a NAT64
// address of the translator.
func TestHostResolver_FilterByIPFamily(t *testing.T) {
	addrs := ips(
		"2001:db8::1", "64:ff9b::102:304", "::ffff:192.0.2.9", "192.0.2.1", "2001:db8::2",
	)
	zoned := []netip.Addr{netip.MustParseAddr("fe80::1%lo0")}

	tcs := []struct {
		name       string
		families   config.IPFamily
		translator *nat64.Translator
		addrs      []netip.Addr
		want       []netip.Addr
		wantErr    error
	}{
		{"both: all", bothFamilies, nil, addrs, addrs, nil},
		{
			"both with a translator: all",
			bothFamilies,
			wellKnownTranslator(t),
			addrs,
			addrs,
			nil,
		},
		{
			"ipv4 with a translator",
			config.IPFamilyIPv4,
			wellKnownTranslator(t),
			addrs,
			ips("64:ff9b::102:304", "::ffff:192.0.2.9", "192.0.2.1"),
			nil,
		},
		{
			"ipv4 without a translator: a NAT64 address is IPv6",
			config.IPFamilyIPv4,
			nil,
			addrs,
			ips("::ffff:192.0.2.9", "192.0.2.1"),
			nil,
		},
		{
			"ipv6 with a translator",
			config.IPFamilyIPv6,
			wellKnownTranslator(t),
			addrs,
			ips("2001:db8::1", "2001:db8::2"),
			nil,
		},
		{
			"ipv6 without a translator: a NAT64 address is IPv6",
			config.IPFamilyIPv6,
			nil,
			addrs,
			ips("2001:db8::1", "64:ff9b::102:304", "2001:db8::2"),
			nil,
		},
		{
			"ipv4 without IPv4",
			config.IPFamilyIPv4,
			nil,
			ips("2001:db8::1"),
			nil,
			ErrNoAvailableAddrs,
		},
		{
			"ipv6 without IPv6",
			config.IPFamilyIPv6,
			wellKnownTranslator(t),
			ips("192.0.2.1", "::ffff:192.0.2.9", "64:ff9b::102:304"),
			nil,
			ErrNoAvailableAddrs,
		},
		{
			"empty: none",
			0,
			nil,
			addrs,
			nil,
			ErrNoAvailableAddrs,
		},
		{
			// A zoned link-local literal is an IPv6 address like any other.
			"ipv4 refuses a zoned link-local literal",
			config.IPFamilyIPv4,
			nil,
			zoned,
			nil,
			ErrNoAvailableAddrs,
		},
		{
			"ipv6 keeps a zoned link-local literal",
			config.IPFamilyIPv6,
			nil,
			zoned,
			zoned,
			nil,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			hosts := &HostResolver{Translator: tc.translator}
			resolved := ResolvedHost{
				Conn:  &config.ConnOptions{IPFamily: tc.families},
				Addrs: tc.addrs,
			}

			got, err := hosts.FilterByIPFamily(resolved)

			assert.ErrorIs(t, err, tc.wantErr)
			if tc.wantErr != nil {
				assert.Same(t, tc.wantErr, err, "ErrNoAvailableAddrs is not wrapped")
			}
			assert.Equal(t, tc.want, got)
		})
	}
}

// The ip-family of a connection rule filters the addresses of the hosts it
// matches, by name or by address, as Resolve selects it; the global
// ip-family filters the others.
func TestHostResolver_FilterByIPFamily_ConnRule(t *testing.T) {
	answer := ips("2001:db8::1", "192.0.2.1")
	tcs := []struct {
		name    string
		base    config.IPFamily
		match   config.Rule[config.ConnOptions]
		host    string
		want    []netip.Addr
		wantErr error
	}{
		{
			name:  "matched by name",
			base:  bothFamilies,
			match: connRule(0, []string{"a.test"}, nil, config.IPFamilyIPv4),
			host:  "a.test",
			want:  ips("192.0.2.1"),
		},
		{
			name:  "matched by an address of the answer",
			base:  bothFamilies,
			match: connRule(0, nil, []string{"2001:db8::/32"}, config.IPFamilyIPv4),
			host:  "a.test",
			want:  ips("192.0.2.1"),
		},
		{
			name:    "an IPv6 literal matched by address",
			base:    bothFamilies,
			match:   connRule(0, nil, []string{"2001:db8::/32"}, config.IPFamilyIPv4),
			host:    "2001:db8::1",
			wantErr: ErrNoAvailableAddrs,
		},
		{
			name:  "a rule with ipv6 alone",
			base:  bothFamilies,
			match: connRule(0, []string{"a.test"}, nil, config.IPFamilyIPv6),
			host:  "a.test",
			want:  ips("2001:db8::1"),
		},
		{
			name:  "another name keeps both",
			base:  bothFamilies,
			match: connRule(0, []string{"a.test"}, nil, config.IPFamilyIPv4),
			host:  "b.test",
			want:  answer,
		},
		{
			name:  "a rule widens the global ipv4",
			base:  config.IPFamilyIPv4,
			match: connRule(0, []string{"a.test"}, nil, bothFamilies),
			host:  "a.test",
			want:  answer,
		},
		{
			name:  "the global ipv4 filters another name",
			base:  config.IPFamilyIPv4,
			match: connRule(0, []string{"a.test"}, nil, bothFamilies),
			host:  "b.test",
			want:  ips("192.0.2.1"),
		},
		{
			name:    "the global ipv4 refuses an IPv6 literal",
			base:    config.IPFamilyIPv4,
			match:   connRule(0, []string{"a.test"}, nil, bothFamilies),
			host:    "2001:db8::1",
			wantErr: ErrNoAvailableAddrs,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			policy, err := NewPolicy(
				&config.RuntimeConfig{Conn: config.ConnOptions{IPFamily: tc.base}},
				config.RuleSets{Conn: []config.Rule[config.ConnOptions]{tc.match}},
				nil,
			)
			require.NoError(t, err)
			hosts := &HostResolver{Policy: policy, Names: &fakeResolver{addrs: answer}}

			resolved, err := hosts.Resolve(context.Background(), zerolog.Nop(), tc.host)
			require.NoError(t, err)
			got, err := hosts.FilterByIPFamily(resolved)

			assert.ErrorIs(t, err, tc.wantErr)
			assert.Equal(t, tc.want, got)
		})
	}
}
