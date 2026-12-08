package serve

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"syscall"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/sysnet/route"
)

// fakeRouteFinder answers the calls of a routeFinder with fixed results per
// family and records them.
type fakeRouteFinder struct {
	egress4    *route.Egress
	err4       error
	egress6    *route.Egress
	err6       error
	ipv6Egress bool
	calls      []string // family
}

func (f *fakeRouteFinder) finder() routeFinder {
	return routeFinder{
		egress: func(fam netutil.Family) (*route.Egress, error) {
			f.calls = append(f.calls, fam.String())
			if fam == netutil.FamilyV6 {
				return f.egress6, f.err6
			}
			return f.egress4, f.err4
		},
		hasIPv6Egress: func() bool { return f.ipv6Egress },
	}
}

// logLines returns the logs in buf as "level: message" lines.
func logLines(t *testing.T, buf *bytes.Buffer) []string {
	t.Helper()
	var lines []string
	sc := bufio.NewScanner(buf)
	for sc.Scan() {
		var entry struct {
			Level   string `json:"level"`
			Message string `json:"message"`
		}
		require.NoError(t, json.Unmarshal(sc.Bytes(), &entry))
		lines = append(lines, entry.Level+": "+entry.Message)
	}
	return lines
}

// Egresses through an interface with a gateway, a point-to-point
// interface without one, and the tunnel interface of a VPN.
var (
	directEgress = &route.Egress{
		Family:  netutil.FamilyV4,
		Iface:   net.Interface{Index: 4, Name: "en0"},
		LocalIP: net.IPv4(192, 168, 1, 11).To4(),
		Gateway: net.IPv4(192, 168, 1, 1).To4(),
	}
	pppEgress = &route.Egress{
		Family:  netutil.FamilyV4,
		Iface:   net.Interface{Index: 9, Name: "ppp0"},
		LocalIP: net.IPv4(100, 64, 0, 2).To4(),
	}
	tunnelEgress = &route.Egress{
		Family:  netutil.FamilyV4,
		Iface:   net.Interface{Index: 12, Name: "utun4"},
		LocalIP: net.IPv4(10, 8, 0, 2).To4(),
	}
)

// egress6 returns a copy of e as an IPv6 egress.
func egress6(e *route.Egress) *route.Egress {
	c := *e
	c.Family = netutil.FamilyV6
	c.LocalIP = net.ParseIP("2001:db8:1::11")
	if c.Gateway != nil {
		c.Gateway = net.ParseIP("fe80::1")
		c.Zone = c.Iface.Name
	}
	return &c
}

const (
	egressInfo    = "info: egress"
	fallback6Warn = "warn: no usable IPv6 route was found; removing ipv6 " +
		"from ip-family, so connections without another family fail"
	callV4 = "ipv4"
	callV6 = "ipv6"
)

type startupMode string

const (
	proxyNoFakes startupMode = "proxy without fakes"
	proxyFakes   startupMode = "proxy with fakes"
	tunMode      startupMode = "tun"
)

// startupConfig returns the default config in mode, with IPv6 on when ipv6
// is set and off otherwise.
func startupConfig(mode startupMode, ipv6 bool) *config.Config {
	cfg := config.DefaultConfig()
	switch mode {
	case proxyFakes:
		cfg.Desync.TLSFakePreflight = 1
	case tunMode:
		cfg.App.Mode = config.AppModeTUN
	}
	cfg.Conn.IPFamily = config.IPFamilyIPv4
	if ipv6 {
		cfg.Conn.IPFamily |= config.IPFamilyIPv6
	}
	cfg.DNS.QType = config.DNSQueryTypeOf(cfg.Conn.IPFamily)
	return cfg
}

func TestDiscoverEgresses_IPv4Matrix(t *testing.T) {
	type tc struct {
		name      string
		egress    *route.Egress
		mode      startupMode
		wantV4    bool
		wantLogs  []string
		wantCalls []string
	}
	var tcs []tc

	// Without fake packets or TUN mode, the IPv4 egress is logged but not
	// used. With them, the egress is used whatever its interface is.
	for _, e := range []*route.Egress{directEgress, pppEgress, tunnelEgress} {
		name := e.Iface.Name
		tcs = append(tcs,
			tc{
				name:      name + "/" + string(proxyNoFakes),
				egress:    e,
				mode:      proxyNoFakes,
				wantLogs:  []string{egressInfo},
				wantCalls: []string{callV4},
			},
			tc{
				name:      name + "/" + string(proxyFakes),
				egress:    e,
				mode:      proxyFakes,
				wantV4:    true,
				wantLogs:  []string{egressInfo},
				wantCalls: []string{callV4},
			},
			tc{
				name:      name + "/" + string(tunMode),
				egress:    e,
				mode:      tunMode,
				wantV4:    true,
				wantLogs:  []string{egressInfo},
				wantCalls: []string{callV4},
			},
		)
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			finder := fakeRouteFinder{egress4: tc.egress}
			cfg := startupConfig(tc.mode, false)

			got, err := discoverEgresses(zerolog.New(&buf), cfg, finder.finder())

			require.NoError(t, err)
			if tc.wantV4 {
				assert.Same(t, tc.egress, got.V4)
			} else {
				assert.Nil(t, got.V4)
			}
			assert.Nil(t, got.V6)
			assert.Equal(t, ipv6StayedOn, got.IPv6Off)
			assert.Equal(t, tc.wantLogs, logLines(t, &buf))
			assert.Equal(t, tc.wantCalls, finder.calls)
		})
	}
}

func TestDiscoverEgresses_IPv4Errors(t *testing.T) {
	noRoute := fmt.Errorf(
		"discover egress: route lookup 192.0.2.1: %w",
		route.ErrNoIPv4,
	)
	noRoute6 := fmt.Errorf(
		"discover egress: route lookup 2001:4860:4860::8888: %w",
		route.ErrNoIPv6,
	)
	tcs := []struct {
		name      string
		err       error
		wantErr   string
		wantNoV4  bool
		wantCalls []string
	}{
		{
			name: "no route of either family",
			err:  noRoute,
			wantErr: "no IPv4 or IPv6 route to the internet; fake packets and TUN mode " +
				"need one: discover egress: route lookup 192.0.2.1: no IPv4 default " +
				"route; discover egress: route lookup 2001:4860:4860::8888: " +
				route.ErrNoIPv6.Error() +
				"; disable fake packets and use HTTP or SOCKS5 mode to run without it",
			wantNoV4:  true,
			wantCalls: []string{callV4, callV6},
		},
		{
			name: "discovery fails",
			err:  errors.New("discover egress: route lookup 192.0.2.1: permission denied"),
			wantErr: "failed to find default route: discover egress: route lookup 192.0.2.1: " +
				"permission denied; disable fake packets and use HTTP or SOCKS5 mode to run without it",
			wantCalls: []string{callV4},
		},
	}
	for _, tc := range tcs {
		for _, ipv6 := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/ipv6=%v", tc.name, ipv6), func(t *testing.T) {
				finder := fakeRouteFinder{err4: tc.err, err6: noRoute6}
				cfg := startupConfig(tunMode, ipv6)

				_, err := discoverEgresses(zerolog.Nop(), cfg, finder.finder())

				require.Error(t, err)
				assert.Equal(t, tc.wantErr, err.Error())
				assert.Equal(t, tc.wantNoV4, errors.Is(err, route.ErrNoIPv4))
				assert.Equal(t, tc.wantCalls, finder.calls)
			})
		}
	}
}

// TestDiscoverEgresses_ProxyIPv4Lookup checks that a failed IPv4 lookup is
// no error without fake packets or TUN mode, and is logged at debug level.
// Without an IPv4 default route, the IPv6 egress is looked up as well,
// whatever the ip-family option says.
func TestDiscoverEgresses_ProxyIPv4Lookup(t *testing.T) {
	for _, tc := range []struct {
		err4      error
		wantCalls []string
	}{
		{fmt.Errorf("discover egress: %w", route.ErrNoIPv4), []string{callV4, callV6}},
		{errors.New("discover egress: permission denied"), []string{callV4}},
	} {
		var buf bytes.Buffer
		finder := fakeRouteFinder{err4: tc.err4, err6: route.ErrNoIPv6}

		got, err := discoverEgresses(
			zerolog.New(&buf),
			startupConfig(proxyNoFakes, false),
			finder.finder(),
		)

		require.NoError(t, err)
		assert.Equal(t, startupNet{}, got)
		assert.Equal(t, []string{"debug: no IPv4 egress was found"}, logLines(t, &buf))
		assert.Equal(t, tc.wantCalls, finder.calls)
	}
}

// TestDiscoverEgresses_NoRouteProxy checks that the proxy modes without
// fake packets run as before without a route of either family: IPv6 is
// turned off with the usual warning.
func TestDiscoverEgresses_NoRouteProxy(t *testing.T) {
	var buf bytes.Buffer
	finder := fakeRouteFinder{err4: route.ErrNoIPv4, err6: route.ErrNoIPv6}
	cfg := startupConfig(proxyNoFakes, true)

	got, err := discoverEgresses(zerolog.New(&buf), cfg, finder.finder())

	require.NoError(t, err)
	assert.Equal(t, startupNet{IPv6Off: ipv6OffNoRoute}, got)
	assert.Equal(t,
		[]string{"debug: no IPv4 egress was found", fallback6Warn},
		logLines(t, &buf))
	assert.Equal(t, []string{callV4, callV6}, finder.calls)
	assert.False(t, cfg.IPv6Enabled())
}

// TestDiscoverEgresses_IPv6Only checks that a network with an IPv6 egress
// and no IPv4 default route is IPv6-only in every mode, with IPv6 on, and
// that fake packets and TUN mode use its IPv6 egress.
func TestDiscoverEgresses_IPv6Only(t *testing.T) {
	noRoute := fmt.Errorf("discover egress: %w", route.ErrNoIPv4)
	for _, mode := range []startupMode{proxyNoFakes, proxyFakes, tunMode} {
		t.Run(string(mode), func(t *testing.T) {
			var buf bytes.Buffer
			e6 := egress6(directEgress)
			finder := fakeRouteFinder{err4: noRoute, egress6: e6}
			cfg := startupConfig(mode, true)

			got, err := discoverEgresses(zerolog.New(&buf), cfg, finder.finder())

			require.NoError(t, err)
			assert.Equal(t, netIPv6Only, got.Kind)
			assert.Nil(t, got.V4)
			assert.Same(t, e6, got.V6)
			assert.Equal(t, ipv6StayedOn, got.IPv6Off)
			assert.Equal(t, netutil.FamilyV6, got.requiredFamily())
			assert.True(t, cfg.IPv6Enabled())
			assert.Equal(t, []string{callV4, callV6}, finder.calls)
			assert.Equal(t, []string{egressInfo, "info: network"}, logLines(t, &buf))
		})
	}

	t.Run("network line", func(t *testing.T) {
		var buf bytes.Buffer
		finder := fakeRouteFinder{err4: noRoute, egress6: egress6(directEgress)}

		_, err := discoverEgresses(
			zerolog.New(&buf), startupConfig(tunMode, true), finder.finder(),
		)

		require.NoError(t, err)
		lines := bytes.Split(bytes.TrimSpace(buf.Bytes()), []byte("\n"))
		require.Len(t, lines, 2)
		var entry map[string]string
		require.NoError(t, json.Unmarshal(lines[1], &entry))
		assert.Equal(t, map[string]string{
			"level":   "info",
			"kind":    "ipv6-only",
			"egress6": "en0",
			"message": "network",
		}, entry)
	})
}

// TestDiscoverEgresses_IPv6OnlyIPv6Off checks that IPv6 off on an
// IPv6-only network fails fake packets and TUN mode, and lets the proxy
// modes without fake packets run, which newNAT64Translator warns about, with
// the same network line as with IPv6 on.
func TestDiscoverEgresses_IPv6OnlyIPv6Off(t *testing.T) {
	noRoute := fmt.Errorf("discover egress: %w", route.ErrNoIPv4)
	for _, mode := range []startupMode{proxyFakes, tunMode} {
		t.Run(string(mode), func(t *testing.T) {
			finder := fakeRouteFinder{err4: noRoute, egress6: egress6(directEgress)}

			_, err := discoverEgresses(
				zerolog.Nop(), startupConfig(mode, false), finder.finder(),
			)

			require.ErrorIs(t, err, errIPv6OnlyNeedsIPv6)
			assert.EqualError(t, err,
				"IPv6-only network detected (no IPv4 default route); spoofdpi "+
					"needs IPv6 here: add ipv6 to ip-family (--ip-family ipv4,ipv6)")
		})
	}

	t.Run(string(proxyNoFakes), func(t *testing.T) {
		var buf bytes.Buffer
		finder := fakeRouteFinder{err4: noRoute, egress6: egress6(directEgress)}
		cfg := startupConfig(proxyNoFakes, false)

		got, err := discoverEgresses(zerolog.New(&buf), cfg, finder.finder())

		require.NoError(t, err)
		assert.Equal(t, startupNet{Kind: netIPv6Only}, got)
		var entry map[string]string
		require.NoError(t, json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &entry))
		assert.Equal(t, map[string]string{
			"level":   "info",
			"kind":    "ipv6-only",
			"egress6": "en0",
			"message": "network",
		}, entry)
		assert.False(t, cfg.IPv6Enabled())
	})
}

// TestDiscoverEgresses_DualStackKind checks that a network with an IPv4
// egress is dual-stack, with or without IPv6.
func TestDiscoverEgresses_DualStackKind(t *testing.T) {
	for _, finder := range []fakeRouteFinder{
		{egress4: directEgress, egress6: egress6(directEgress)},
		{egress4: directEgress, err6: route.ErrNoIPv6},
	} {
		got, err := discoverEgresses(
			zerolog.Nop(),
			startupConfig(tunMode, true),
			finder.finder(),
		)
		require.NoError(t, err)
		assert.Equal(t, netDualStack, got.Kind)
		assert.Equal(t, netutil.FamilyV4, got.requiredFamily())
	}
}

// TestDiscoverEgresses_EgressLine checks the fields of the egress line,
// for a route with a gateway and one without.
func TestDiscoverEgresses_EgressLine(t *testing.T) {
	tcs := []struct {
		name   string
		egress *route.Egress
		want   map[string]string
	}{
		{
			name:   "gateway",
			egress: directEgress,
			want: map[string]string{
				"family":    "ipv4",
				"interface": "en0",
				"gateway":   "192.168.1.1",
				"src":       "192.168.1.11",
				"message":   "egress",
			},
		},
		{
			name:   "no gateway",
			egress: pppEgress,
			want: map[string]string{
				"family":    "ipv4",
				"interface": "ppp0",
				"gateway":   "-",
				"src":       "100.64.0.2",
				"message":   "egress",
			},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			finder := fakeRouteFinder{egress4: tc.egress}

			_, err := discoverEgresses(
				zerolog.New(&buf),
				startupConfig(tunMode, false),
				finder.finder(),
			)

			require.NoError(t, err)
			var entry map[string]string
			require.NoError(t, json.Unmarshal(buf.Bytes(), &entry))
			delete(entry, "level")
			assert.Equal(t, tc.want, entry)
		})
	}
}

func TestDiscoverEgresses_IPv6(t *testing.T) {
	noRoute6 := fmt.Errorf(
		"discover egress: route lookup 2001:4860:4860::8888: %w",
		route.ErrNoIPv6,
	)
	eafnosupport := fmt.Errorf(
		"discover egress: route lookup 2001:4860:4860::8888: %w",
		syscall.EAFNOSUPPORT,
	)
	tcs := []struct {
		name      string
		mode      startupMode
		ipv6      bool
		egress6   *route.Egress
		err6      error
		wantV6    bool
		wantOff   ipv6OffCause
		wantLogs  []string
		wantCalls []string
	}{
		{
			name:      "direct",
			mode:      proxyNoFakes,
			ipv6:      true,
			egress6:   egress6(directEgress),
			wantV6:    true,
			wantLogs:  []string{egressInfo, egressInfo},
			wantCalls: []string{callV4, callV6},
		},
		{
			name:      "no route",
			mode:      proxyNoFakes,
			ipv6:      true,
			err6:      noRoute6,
			wantOff:   ipv6OffNoRoute,
			wantLogs:  []string{egressInfo, fallback6Warn},
			wantCalls: []string{callV4, callV6},
		},
		{
			name:      "address family not supported",
			mode:      proxyFakes,
			ipv6:      true,
			err6:      eafnosupport,
			wantOff:   ipv6OffNoRoute,
			wantLogs:  []string{egressInfo, fallback6Warn},
			wantCalls: []string{callV4, callV6},
		},
		{
			name:      "tunnel in tun",
			mode:      tunMode,
			ipv6:      true,
			egress6:   egress6(tunnelEgress),
			wantV6:    true,
			wantLogs:  []string{egressInfo, egressInfo},
			wantCalls: []string{callV4, callV6},
		},
		{
			name:      "tunnel in proxy",
			mode:      proxyNoFakes,
			ipv6:      true,
			egress6:   egress6(tunnelEgress),
			wantV6:    true,
			wantLogs:  []string{egressInfo, egressInfo},
			wantCalls: []string{callV4, callV6},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			finder := fakeRouteFinder{
				egress4: directEgress,
				egress6: tc.egress6,
				err6:    tc.err6,
			}
			cfg := startupConfig(tc.mode, tc.ipv6)

			got, err := discoverEgresses(zerolog.New(&buf), cfg, finder.finder())

			assert.Equal(t, tc.wantLogs, logLines(t, &buf))
			assert.Equal(t, tc.wantCalls, finder.calls)
			require.NoError(t, err)
			if tc.wantV6 {
				assert.Same(t, tc.egress6, got.V6)
			} else {
				assert.Nil(t, got.V6)
			}
			assert.Equal(t, tc.wantOff, got.IPv6Off)
			assert.Equal(
				t,
				tc.ipv6 && tc.wantOff == ipv6StayedOn,
				cfg.IPv6Enabled(),
				"IPv6Enabled",
			)
		})
	}
}

// TestDiscoverEgresses_RuleEnablesIPv6 checks that a rule's ip-family makes
// the proxy modes discover the IPv6 egress, and that the fallback turns IPv6
// off in the whole config, rules included, before the servers read it. A
// rule left without a family stays empty.
func TestDiscoverEgresses_RuleEnablesIPv6(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Rules.Conn = []config.Rule[config.ConnOptions]{
		{
			Name:     "both",
			Settings: config.ConnOptions{IPFamily: config.IPFamilyIPv4 | config.IPFamilyIPv6},
		},
		{Name: "ipv4", Settings: config.ConnOptions{IPFamily: config.IPFamilyIPv4}},
		{Name: "ipv6", Settings: config.ConnOptions{IPFamily: config.IPFamilyIPv6}},
	}
	// Only the rules turn IPv6 on.
	cfg.Conn.IPFamily = config.IPFamilyIPv4
	require.True(t, cfg.IPv6Enabled())
	finder := fakeRouteFinder{egress4: directEgress, err6: route.ErrNoIPv6}

	got, err := discoverEgresses(zerolog.Nop(), cfg, finder.finder())

	require.NoError(t, err)
	assert.Equal(t, ipv6OffNoRoute, got.IPv6Off)
	assert.Equal(t, []string{callV4, callV6}, finder.calls)
	assert.False(t, cfg.IPv6Enabled())
	assert.Equal(t, config.IPFamilyIPv4, cfg.Conn.IPFamily)
	want := []config.IPFamily{config.IPFamilyIPv4, config.IPFamilyIPv4, 0}
	for i, r := range cfg.Rules.Conn {
		assert.Equal(t, want[i], r.Settings.IPFamily, r.Name)
	}
}

// TestDiscoverEgresses_DefaultIPv6 checks that the default config, with
// ipv6 on, looks for the IPv6 route and runs IPv4-only with a warning when
// there is none, and that ip-family ipv4 never looks for it. The IPv4 egress
// is looked up in every case, for the log.
func TestDiscoverEgresses_DefaultIPv6(t *testing.T) {
	t.Run("no IPv6 route", func(t *testing.T) {
		var buf bytes.Buffer
		cfg := config.DefaultConfig()
		require.Equal(t, config.IPFamilyIPv4|config.IPFamilyIPv6, cfg.Conn.IPFamily)
		require.Equal(t, config.DNSQueryAll, cfg.DNS.QType)
		finder := fakeRouteFinder{egress4: directEgress, err6: route.ErrNoIPv6}

		got, err := discoverEgresses(zerolog.New(&buf), cfg, finder.finder())

		require.NoError(t, err)
		assert.Nil(t, got.V6)
		assert.Equal(t, ipv6OffNoRoute, got.IPv6Off)
		assert.Equal(t, []string{callV4, callV6}, finder.calls)
		assert.Equal(t, []string{egressInfo, fallback6Warn}, logLines(t, &buf))
		assert.False(t, cfg.IPv6Enabled())
		assert.Equal(t, config.IPFamilyIPv4, cfg.Conn.IPFamily)
		assert.Equal(t, config.DNSQueryIPv4, cfg.DNS.QType)
	})

	t.Run("IPv6 route", func(t *testing.T) {
		cfg := config.DefaultConfig()
		finder := fakeRouteFinder{egress4: directEgress, egress6: egress6(directEgress)}

		got, err := discoverEgresses(zerolog.Nop(), cfg, finder.finder())

		require.NoError(t, err)
		assert.Same(t, finder.egress6, got.V6)
		assert.True(t, cfg.IPv6Enabled())
	})

	t.Run("ipv6 off", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.DisableIPv6()
		finder := fakeRouteFinder{egress4: directEgress, err6: route.ErrNoIPv6}

		got, err := discoverEgresses(zerolog.Nop(), cfg, finder.finder())

		require.NoError(t, err)
		assert.Nil(t, got.V6)
		assert.Equal(t, ipv6StayedOn, got.IPv6Off)
		assert.Equal(t, []string{callV4}, finder.calls)
	})
}

func TestNoRouteError(t *testing.T) {
	err4 := fmt.Errorf("discover egress: %w", route.ErrNoIPv4)
	err6 := fmt.Errorf("discover egress: %w", route.ErrNoIPv6)

	err := noRouteError(err4, err6)

	assert.ErrorIs(t, err, route.ErrNoIPv4)
	assert.ErrorIs(t, err, route.ErrNoIPv6)
	assert.Equal(t,
		"no IPv4 or IPv6 route to the internet; fake packets and TUN mode need one: "+
			"discover egress: no IPv4 default route; "+
			"discover egress: "+route.ErrNoIPv6.Error()+
			"; disable fake packets and use HTTP or SOCKS5 mode to run without it",
		err.Error())
	assert.NotContains(
		t,
		err.Error(),
		"gateway",
		"no hint at the removed --gateway option",
	)
}
