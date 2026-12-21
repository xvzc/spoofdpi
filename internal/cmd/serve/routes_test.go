package serve

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/packetio/inject"
	"github.com/xvzc/spoofdpi/internal/sysnet/egress"
	"github.com/xvzc/spoofdpi/internal/sysnet/route"
)

// fakeRouteFinder answers the calls of a routeFinder with fixed results per
// family and records them.
type fakeRouteFinder struct {
	egress4    *egress.Egress
	err4       error
	egress6    *egress.Egress
	err6       error
	ipv6Egress bool
	calls      []string // family
}

func (f *fakeRouteFinder) finder() routeFinder {
	return routeFinder{
		egress: func(fam netutil.Family) (*egress.Egress, error) {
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
	directEgress = &egress.Egress{
		Family:  netutil.FamilyV4,
		Iface:   net.Interface{Index: 4, Name: "en0"},
		LocalIP: net.IPv4(192, 168, 1, 11).To4(),
		Gateway: net.IPv4(192, 168, 1, 1).To4(),
	}
	pppEgress = &egress.Egress{
		Family:  netutil.FamilyV4,
		Iface:   net.Interface{Index: 9, Name: "ppp0"},
		LocalIP: net.IPv4(100, 64, 0, 2).To4(),
	}
	tunnelEgress = &egress.Egress{
		Family:  netutil.FamilyV4,
		Iface:   net.Interface{Index: 12, Name: "utun4"},
		LocalIP: net.IPv4(10, 8, 0, 2).To4(),
	}
)

// egress6 returns a copy of e as an IPv6 egress.
func egress6(e *egress.Egress) *egress.Egress {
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
	egressInfo  = "info: egress"
	networkInfo = "info: network"
	callV4      = "ipv4"
	callV6      = "ipv6"
)

var (
	errNoRoute4 = fmt.Errorf(
		"discover egress: route lookup 192.0.2.1: %w",
		route.ErrNoIPv4,
	)
	errNoRoute6 = fmt.Errorf(
		"discover egress: route lookup 2001:4860:4860::8888: %w",
		route.ErrNoIPv6,
	)
	both = config.IPFamilyIPv4 | config.IPFamilyIPv6
)

type startupMode string

const (
	proxyNoFakes startupMode = "proxy without fakes"
	proxyFakes   startupMode = "proxy with fakes"
	tunMode      startupMode = "tun"
)

// familyConfig returns the default config in mode with the global
// ip-families global, and a connection rule that sets its own ip-families for
// each of rules, named conn.rules[i] after its index.
func familyConfig(
	mode startupMode,
	global config.IPFamily,
	rules ...config.IPFamily,
) *config.Config {
	cfg := config.DefaultConfig()
	switch mode {
	case proxyFakes:
		cfg.Desync.TLSFakePreflight = 1
	case tunMode:
		cfg.App.Mode = config.AppModeTUN
	}
	cfg.Conn.IPFamilies = global
	for i, f := range rules {
		cfg.Rules.Conn = append(cfg.Rules.Conn, config.Rule[config.ConnPatch]{
			Origin: fmt.Sprintf("conn.rules[%d]", i),
			Patch:  config.ConnPatch{IPFamilies: &f},
		})
	}
	return cfg
}

// TestDiscoverEgresses checks that both egresses are looked up and kept
// whatever families are in use, the kind of the network, and which missing
// egress gets a warning.
func TestDiscoverEgresses(t *testing.T) {
	dual := fakeRouteFinder{egress4: directEgress, egress6: egress6(directEgress)}
	ipv4Only := fakeRouteFinder{egress4: directEgress, err6: errNoRoute6}
	ipv6Only := fakeRouteFinder{err4: errNoRoute4, egress6: egress6(directEgress)}
	offline := fakeRouteFinder{err4: errNoRoute4, err6: errNoRoute6}
	lookupFailed := fakeRouteFinder{
		err4: errors.New("route socket closed"),
		err6: errNoRoute6,
	}
	const (
		noIPv4Warn  = "warn: no usable IPv4 route was found"
		noIPv6Warn  = "warn: no usable IPv6 route was found"
		noIPv4Debug = "debug: no usable IPv4 route was found"
		noIPv6Debug = "debug: no usable IPv6 route was found"
	)

	tcs := []struct {
		name   string
		inUse  config.IPFamily
		finder fakeRouteFinder
		// wantV4 and wantV6 tell whether the egresses are kept.
		wantV4, wantV6 bool
		wantKind       netKind
		wantLogs       []string
	}{
		{
			name:     "dual-stack",
			inUse:    both,
			finder:   dual,
			wantV4:   true,
			wantV6:   true,
			wantLogs: []string{egressInfo, egressInfo},
		},
		{
			name:     "a family used nowhere is looked up too",
			inUse:    config.IPFamilyIPv4,
			finder:   dual,
			wantV4:   true,
			wantV6:   true,
			wantLogs: []string{egressInfo, egressInfo},
		},
		{
			name:     "ipv4-only host warns about ipv6 in use",
			inUse:    both,
			finder:   ipv4Only,
			wantV4:   true,
			wantLogs: []string{egressInfo, noIPv6Warn},
		},
		{
			name:     "ipv4-only host with ipv6 used nowhere",
			inUse:    config.IPFamilyIPv4,
			finder:   ipv4Only,
			wantV4:   true,
			wantLogs: []string{egressInfo, noIPv6Debug},
		},
		{
			name:     "ipv6-only host",
			inUse:    both,
			finder:   ipv6Only,
			wantV6:   true,
			wantKind: netIPv6Only,
			wantLogs: []string{networkInfo, egressInfo},
		},
		{
			name:     "ipv6-only host with ipv4 alone in use",
			inUse:    config.IPFamilyIPv4,
			finder:   ipv6Only,
			wantV6:   true,
			wantKind: netIPv6Only,
			wantLogs: []string{networkInfo, egressInfo},
		},
		{
			name:     "offline host",
			inUse:    both,
			finder:   offline,
			wantLogs: []string{noIPv4Warn, noIPv6Warn},
		},
		{
			name:     "offline host with ipv6 alone in use",
			inUse:    config.IPFamilyIPv6,
			finder:   offline,
			wantLogs: []string{noIPv4Debug, noIPv6Warn},
		},
		{
			name:     "a failed ipv4 lookup is no ipv6-only network",
			inUse:    config.IPFamilyIPv4,
			finder:   lookupFailed,
			wantLogs: []string{noIPv4Warn, noIPv6Debug},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			finder := tc.finder

			got := discoverEgresses(zerolog.New(&buf), finder.finder(), tc.inUse)

			assert.Equal(t, tc.wantV4, got.V4 != nil, "IPv4 egress")
			assert.Equal(t, tc.wantV6, got.V6 != nil, "IPv6 egress")
			assert.Equal(t, tc.wantKind, got.Kind)
			assert.Equal(t, []string{callV4, callV6}, finder.calls)
			assert.Equal(t, tc.wantLogs, logLines(t, &buf))
		})
	}
}

// TestDiscoverEgresses_EgressLine checks the fields of the egress line,
// for a route with a gateway and one without.
func TestDiscoverEgresses_EgressLine(t *testing.T) {
	tcs := []struct {
		name   string
		egress *egress.Egress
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
		{
			name:   "tunnel",
			egress: tunnelEgress,
			want: map[string]string{
				"family":    "ipv4",
				"interface": "utun4",
				"gateway":   "-",
				"src":       "10.8.0.2",
				"message":   "egress",
			},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			finder := fakeRouteFinder{egress4: tc.egress, err6: errNoRoute6}

			// IPv6 is used nowhere, so its missing egress is logged below
			// the info level.
			_ = discoverEgresses(
				zerolog.New(&buf).Level(zerolog.InfoLevel),
				finder.finder(),
				config.IPFamilyIPv4,
			)

			var entry map[string]string
			require.NoError(t, json.Unmarshal(buf.Bytes(), &entry))
			delete(entry, "level")
			assert.Equal(t, tc.want, entry)
		})
	}
}

// TestDiscoverEgresses_NetworkLine checks the network line of an IPv6-only
// network.
func TestDiscoverEgresses_NetworkLine(t *testing.T) {
	var buf bytes.Buffer
	finder := fakeRouteFinder{err4: errNoRoute4, egress6: egress6(directEgress)}

	_ = discoverEgresses(zerolog.New(&buf), finder.finder(), config.IPFamilyIPv4)

	line, _, _ := bytes.Cut(buf.Bytes(), []byte("\n"))
	var entry map[string]string
	require.NoError(t, json.Unmarshal(line, &entry))
	assert.Equal(t, map[string]string{
		"level": "info", "kind": "ipv6-only", "egress6": "en0", "message": "network",
	}, entry)
}

// TestPrepareNetwork checks that startup never edits the ip-families sets,
// and fails only when the senders need root: senders open only with fake
// packets or in intercept mode, and a family whose sender fails otherwise
// is warned about and keeps its egress.
func TestPrepareNetwork(t *testing.T) {
	dual := fakeRouteFinder{egress4: directEgress, egress6: egress6(tunnelEgress)}
	failed := errors.New("open raw socket: protocol not available")
	const fakesOffWarn = "warn: fake packets are disabled for this family; " +
		"restart spoofdpi to enable them"

	t.Run("without fake packets no sender opens", func(t *testing.T) {
		opener := &senderOpener{}
		finder := dual

		got, err := prepareNetwork(zerolog.Nop(), finder.finder(), opener.open,
			familyConfig(proxyNoFakes, both))

		require.NoError(t, err)
		assert.Empty(t, opener.opened)
		assert.Equal(t, inject.Senders{}, got.Senders)
		assert.NoError(t, got.FakesOffV4)
		assert.NoError(t, got.FakesOffV6)
	})

	t.Run("intercept mode opens the senders without fake packets", func(t *testing.T) {
		opener := &senderOpener{}
		finder := dual
		cfg := familyConfig(proxyNoFakes, both)
		cfg.App.Mode = config.AppModeIntercept

		got, err := prepareNetwork(zerolog.Nop(), finder.finder(), opener.open, cfg)

		require.NoError(t, err)
		assert.Equal(t, []netutil.Family{netutil.FamilyV4, netutil.FamilyV6}, opener.opened)
		assert.NotNil(t, got.Senders.V4)
		assert.NotNil(t, got.Senders.V6)
		assert.NoError(t, got.FakesOffV4)
		assert.NoError(t, got.FakesOffV6)
	})

	t.Run("failed senders leave the run and ip-families as they are", func(t *testing.T) {
		var buf bytes.Buffer
		opener := &senderOpener{fail: map[netutil.Family]error{
			netutil.FamilyV4: failed, netutil.FamilyV6: failed,
		}}
		finder := dual
		cfg := familyConfig(proxyFakes, both, config.IPFamilyIPv6)

		got, err := prepareNetwork(zerolog.New(&buf), finder.finder(), opener.open, cfg)

		require.NoError(t, err)
		assert.Equal(t, both, cfg.Conn.IPFamilies)
		assert.Equal(t, config.IPFamilyIPv6, *cfg.Rules.Conn[0].Patch.IPFamilies)
		assert.NotNil(t, got.V4)
		assert.NotNil(t, got.V6)
		assert.Equal(t, inject.Senders{}, got.Senders)
		assert.EqualError(t, got.FakesOffV4,
			"fake packet sender: open raw socket: protocol not available")
		assert.ErrorIs(t, got.FakesOffV6, failed)
		assert.Equal(t, []string{egressInfo, egressInfo, fakesOffWarn, fakesOffWarn},
			logLines(t, &buf))
	})

	t.Run("failed intercept senders warn that the family is not desynchronized",
		func(t *testing.T) {
			var buf bytes.Buffer
			opener := &senderOpener{fail: map[netutil.Family]error{
				netutil.FamilyV6: failed,
			}}
			finder := dual
			cfg := familyConfig(proxyNoFakes, both)
			cfg.App.Mode = config.AppModeIntercept

			got, err := prepareNetwork(zerolog.New(&buf), finder.finder(), opener.open, cfg)

			require.NoError(t, err)
			assert.NotNil(t, got.Senders.V4)
			assert.Nil(t, got.Senders.V6)
			assert.ErrorIs(t, got.FakesOffV6, failed)
			assert.Equal(t, []string{
				egressInfo, egressInfo,
				"warn: connections of this family are not desynchronized; " +
					"restart spoofdpi to desynchronize them",
			},
				logLines(t, &buf))
		})

	t.Run("senders that need root fail the run", func(t *testing.T) {
		opener := &senderOpener{fail: map[netutil.Family]error{
			netutil.FamilyV4: fmt.Errorf("open raw socket: %w", inject.ErrNeedsRoot),
		}}
		finder := dual

		_, err := prepareNetwork(zerolog.Nop(), finder.finder(), opener.open,
			familyConfig(proxyFakes, both))

		require.ErrorIs(t, err, inject.ErrNeedsRoot)
		assert.True(t, strings.HasPrefix(err.Error(),
			"fake packet sender: open raw socket: fake packets need root; "+runAsPrivileged),
			err)
	})

	t.Run("intercept senders that need root fail the run", func(t *testing.T) {
		opener := &senderOpener{fail: map[netutil.Family]error{
			netutil.FamilyV4: fmt.Errorf("open raw socket: %w", inject.ErrNeedsRoot),
		}}
		finder := dual
		cfg := familyConfig(proxyNoFakes, both)
		cfg.App.Mode = config.AppModeIntercept

		_, err := prepareNetwork(zerolog.Nop(), finder.finder(), opener.open, cfg)

		require.ErrorIs(t, err, inject.ErrNeedsRoot)
		assert.EqualError(t, err,
			"fake packet sender: open raw socket: fake packets need root; "+runAsPrivileged)
	})

	t.Run("an offline host starts with fake packets off", func(t *testing.T) {
		opener := &senderOpener{}
		finder := fakeRouteFinder{err4: errNoRoute4, err6: errNoRoute6}

		got, err := prepareNetwork(zerolog.Nop(), finder.finder(), opener.open,
			familyConfig(proxyFakes, both))

		require.NoError(t, err)
		assert.Nil(t, got.V4)
		assert.Nil(t, got.V6)
		assert.Empty(t, opener.opened)
		assert.EqualError(t, got.FakesOffV4, "no usable IPv4 route was found")
		assert.EqualError(t, got.FakesOffV6, "no usable IPv6 route was found")
	})
}
