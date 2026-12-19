package serve

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/desync"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/packetio/capture"
	"github.com/xvzc/spoofdpi/internal/packetio/inject"
	"github.com/xvzc/spoofdpi/internal/packetio/inject/injecttest"
	"github.com/xvzc/spoofdpi/internal/sysnet/egress"
)

func TestFakeSenderOptions(t *testing.T) {
	rt := &egress.Egress{Iface: net.Interface{Index: 1, Name: "lo0"}}

	for _, mode := range []config.AppModeType{config.AppModeHTTP, config.AppModeSOCKS5} {
		t.Run(mode.String(), func(t *testing.T) {
			cfg := config.DefaultConfig()
			cfg.App.Mode = mode
			assert.Nil(t, fakeSenderOptions(zerolog.Nop(), cfg, rt).Control,
				"the proxy modes leave the route to the kernel")
		})
	}

	t.Run("tun", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("TUN mode is rejected on Windows, which has no egress control")
		}
		cfg := config.DefaultConfig()
		cfg.App.Mode = config.AppModeTUN
		cfg.App.FreebsdFIB = 2
		assert.NotNil(t, fakeSenderOptions(zerolog.Nop(), cfg, rt).Control,
			"TUN mode pins the raw sockets like the dialed connections")
		rt6 := &egress.Egress{
			Family: netutil.FamilyV6,
			Iface:  net.Interface{Index: 1, Name: "lo0"},
		}
		assert.NotNil(t, fakeSenderOptions(zerolog.Nop(), cfg, rt6).Control,
			"TUN mode returns a control for an IPv6 route as well")
	})

	t.Run("intercept", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.App.Mode = config.AppModeIntercept
		control := fakeSenderOptions(zerolog.Nop(), cfg, rt).Control
		if runtime.GOOS != "linux" {
			assert.Nil(t, control, "only Linux marks the sockets")
			return
		}
		assert.NotNil(t, control,
			"intercept mode marks the raw sockets, so the interceptor lets them pass")
	})
}

func TestFakeSenderOptions_IfIndex(t *testing.T) {
	rt := &egress.Egress{Iface: net.Interface{Index: 7, Name: "eth0"}}

	for _, mode := range []config.AppModeType{config.AppModeHTTP, config.AppModeSOCKS5} {
		t.Run(mode.String(), func(t *testing.T) {
			cfg := config.DefaultConfig()
			cfg.App.Mode = mode
			assert.Equal(t, 7, fakeSenderOptions(zerolog.Nop(), cfg, rt).IfIndex)
		})
	}

	for _, mode := range []config.AppModeType{config.AppModeTUN, config.AppModeIntercept} {
		t.Run(mode.String(), func(t *testing.T) {
			cfg := config.DefaultConfig()
			cfg.App.Mode = mode
			assert.Equal(t, 7, fakeSenderOptions(zerolog.Nop(), cfg, rt).IfIndex)
		})
	}
}

func TestFakeSenderError(t *testing.T) {
	needsRoot := fmt.Errorf("%w: listen ip4:255: %w", inject.ErrNeedsRoot, syscall.EPERM)
	other := errors.New("on eth0: network is unreachable")

	for _, mode := range []config.AppModeType{
		config.AppModeHTTP, config.AppModeSOCKS5, config.AppModeTUN,
	} {
		t.Run(mode.String(), func(t *testing.T) {
			err := fakeSenderError(needsRoot, mode)
			assert.ErrorIs(t, err, inject.ErrNeedsRoot)
			assert.Equal(
				t,
				"fake packet sender: fake packets need root: listen ip4:255: "+
					syscall.EPERM.Error()+"; "+runAsPrivileged+
					", or set desync.tls-fake-preflight, "+
					"desync.tls-fake-stutter, desync.udp-fake-preflight and "+
					"desync.quic-fake-preflight to 0, globally and in every "+
					"[[desync.rules]] entry that sets them",
				err.Error(),
			)

			err = fakeSenderError(other, mode)
			assert.ErrorIs(t, err, other)
			assert.Equal(
				t,
				"fake packet sender: on eth0: network is unreachable",
				err.Error(),
			)
		})
	}

	t.Run("intercept", func(t *testing.T) {
		err := fakeSenderError(needsRoot, config.AppModeIntercept)
		assert.ErrorIs(t, err, inject.ErrNeedsRoot)
		assert.Equal(
			t,
			"fake packet sender: fake packets need root: listen ip4:255: "+
				syscall.EPERM.Error()+"; "+runAsPrivileged,
			err.Error(),
			"intercept mode needs the senders without fake packets",
		)

		err = fakeSenderError(other, config.AppModeIntercept)
		assert.ErrorIs(t, err, other)
		assert.Equal(
			t,
			"fake packet sender: on eth0: network is unreachable",
			err.Error(),
		)
	})
}

func TestFakesPinning(t *testing.T) {
	rt := &egress.Egress{Iface: net.Interface{Index: 4, Name: "en0"}}
	withMode := func(mode config.AppModeType) *config.Config {
		cfg := config.DefaultConfig()
		cfg.App.Mode = mode
		cfg.App.FreebsdFIB = 3
		return cfg
	}

	tcs := []struct {
		name string
		goos string
		cfg  *config.Config
		want string
	}{
		{"http", "darwin", withMode(config.AppModeHTTP), "none"},
		{"socks5", "linux", withMode(config.AppModeSOCKS5), "none"},
		{"tun on darwin", "darwin", withMode(config.AppModeTUN), "en0"},
		{"tun on linux", "linux", withMode(config.AppModeTUN), "en0"},
		{"tun on freebsd", "freebsd", withMode(config.AppModeTUN), "fib 3"},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, fakesPinning(tc.goos, tc.cfg, rt))
		})
	}
}

func TestFakesPinningV6(t *testing.T) {
	en0 := &egress.Egress{Iface: net.Interface{Index: 4, Name: "en0"}}
	gif0 := &egress.Egress{
		Family: netutil.FamilyV6,
		Iface:  net.Interface{Index: 7, Name: "gif0"},
	}
	en0v6 := &egress.Egress{Family: netutil.FamilyV6, Iface: en0.Iface}
	withMode := func(mode config.AppModeType) *config.Config {
		cfg := config.DefaultConfig()
		cfg.App.Mode = mode
		cfg.App.FreebsdFIB = 3
		return cfg
	}
	off := errors.New("the IPv6 sender did not open")

	tcs := []struct {
		name       string
		goos       string
		cfg        *config.Config
		rt6        *egress.Egress
		fakesOffV6 error
		want       string
		wantOK     bool
	}{
		{
			"tun, ipv6 on another interface",
			"darwin",
			withMode(config.AppModeTUN),
			gif0,
			nil,
			"gif0",
			true,
		},
		{
			"tun, ipv6 on the ipv4 interface",
			"linux",
			withMode(config.AppModeTUN),
			en0v6,
			nil,
			"",
			false,
		},
		{
			"tun on freebsd shares the fib",
			"freebsd",
			withMode(config.AppModeTUN),
			gif0,
			nil,
			"",
			false,
		},
		{
			"tun, ipv6 fakes off",
			"darwin",
			withMode(config.AppModeTUN),
			gif0,
			off,
			"",
			false,
		},
		{"tun, no ipv6 egress", "darwin", withMode(config.AppModeTUN), nil, nil, "", false},
		{
			"proxy mode pins neither",
			"darwin",
			withMode(config.AppModeSOCKS5),
			gif0,
			nil,
			"",
			false,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := fakesPinningV6(tc.goos, tc.cfg, en0, tc.rt6, tc.fakesOffV6)
			assert.Equal(t, tc.wantOK, ok)
			if ok {
				assert.Equal(t, tc.want, got)
			}
		})
	}
}

func TestFakesState(t *testing.T) {
	assert.Equal(t, "on", fakesState(nil))
	assert.Equal(
		t,
		"off: IPv6 is not enabled",
		fakesState(errors.New("IPv6 is not enabled")),
	)
	assert.Equal(t, "off: boom", fakesState(errors.New("boom")))
}

func TestEgressIfaces(t *testing.T) {
	en0 := net.Interface{Index: 4, Name: "en0"}
	gif0 := net.Interface{Index: 7, Name: "gif0"}
	egressOn := func(iface net.Interface) *egress.Egress {
		return &egress.Egress{Iface: iface}
	}
	sender := &injecttest.Sender{}
	v4 := netutil.NewFamilySet(netutil.FamilyV4)
	v6 := netutil.NewFamilySet(netutil.FamilyV6)

	tcs := []struct {
		name    string
		startup startupNet
		want    []desync.EgressIface
	}{
		{
			"ipv4 only",
			startupNet{V4: egressOn(en0), Senders: inject.Senders{V4: sender}},
			[]desync.EgressIface{{Iface: en0, Fams: v4}},
		},
		{
			"both families on one interface",
			startupNet{
				V4:      egressOn(en0),
				V6:      egressOn(en0),
				Senders: inject.Senders{V4: sender, V6: sender},
			},
			[]desync.EgressIface{{
				Iface: en0,
				Fams:  netutil.NewFamilySet(netutil.FamilyV4, netutil.FamilyV6),
			}},
		},
		{
			"ipv6 on another interface",
			startupNet{
				V4:      egressOn(en0),
				V6:      egressOn(gif0),
				Senders: inject.Senders{V4: sender, V6: sender},
			},
			[]desync.EgressIface{{Iface: en0, Fams: v4}, {Iface: gif0, Fams: v6}},
		},
		{
			"ipv6-only network",
			startupNet{
				Kind:    netIPv6Only,
				V6:      egressOn(gif0),
				Senders: inject.Senders{V6: sender},
			},
			[]desync.EgressIface{{Iface: gif0, Fams: v6}},
		},
		{
			"an egress without a sender is not captured",
			startupNet{
				V4:      egressOn(en0),
				V6:      egressOn(gif0),
				Senders: inject.Senders{V6: sender},
			},
			[]desync.EgressIface{{Iface: gif0, Fams: v6}},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, egressIfaces(tc.startup))
		})
	}
}

// senderOpener records the families it opens senders for, and, for each
// open, failed or not, whether it was given a socket control and the
// interface of the route its options were built for; it fails for the
// families in fail.
type senderOpener struct {
	fail   map[netutil.Family]error
	opened []netutil.Family
	// senders are the senders opened, in the order of opened.
	senders []*injecttest.Sender
	pinned  map[netutil.Family]bool
	ifaces  map[netutil.Family]string

	// optionsIface is the interface of the route of the last options call.
	optionsIface string
}

// options builds the options of a sender with fakeSenderOptions, and
// records the interface of rt for the open that follows.
func (o *senderOpener) options(
	logger zerolog.Logger,
	cfg *config.Config,
	rt *egress.Egress,
) inject.Options {
	o.optionsIface = rt.Iface.Name
	return fakeSenderOptions(logger, cfg, rt)
}

func (o *senderOpener) open(
	fam netutil.Family,
	opts inject.Options,
) (inject.Sender, error) {
	if o.pinned == nil {
		o.pinned = map[netutil.Family]bool{}
		o.ifaces = map[netutil.Family]string{}
	}
	o.pinned[fam] = opts.Control != nil
	o.ifaces[fam] = o.optionsIface
	if err := o.fail[fam]; err != nil {
		return nil, err
	}
	o.opened = append(o.opened, fam)
	sender := &injecttest.Sender{}
	o.senders = append(o.senders, sender)
	return sender, nil
}

func TestOpenFakeSenders(t *testing.T) {
	egress4 := &egress.Egress{
		Iface: net.Interface{Index: 1, Name: "en0"},
	}
	// The IPv6 egress is another interface, so that the options of each
	// sender can be told apart.
	egress6 := &egress.Egress{
		Family: netutil.FamilyV6,
		Iface:  net.Interface{Index: 7, Name: "gif0"},
	}
	withMode := func(
		mode config.AppModeType,
		families config.IPFamily,
		rules ...config.IPFamily,
	) *config.Config {
		cfg := config.DefaultConfig()
		cfg.App.Mode = mode
		cfg.Conn.IPFamilies = families
		for _, f := range rules {
			cfg.Rules.Conn = append(cfg.Rules.Conn, config.Rule[config.ConnPatch]{
				Patch: config.ConnPatch{IPFamilies: &f},
			})
		}
		// FreeBSD pins TUN mode's senders to this FIB, and to none when it
		// is not set.
		cfg.App.FreebsdFIB = 2
		return cfg
	}
	both := config.IPFamilyIPv4 | config.IPFamilyIPv6
	failed := errors.New("protocol not available")
	const (
		senderErr   = "fake packet sender: protocol not available"
		notInUse4   = "ipv4 is not in ip-families"
		notInUse6   = "ipv6 is not in ip-families"
		ipv6OnlyNet = "no IPv4 route (IPv6-only network)"
		noRoute6    = "no usable IPv6 route was found"
	)

	tcs := []struct {
		name     string
		cfg      *config.Config
		startup  startupNet
		fail     map[netutil.Family]error
		wantOpen []netutil.Family
		// wantOff4 and wantOff6 are why fake packets are off for each
		// family, "" when its sender is open.
		wantOff4, wantOff6 string
		// wantWarned are the families warned about, in order.
		wantWarned []string
		// wantPinned is whether the opens of the senders get a socket
		// control, which pins them to the egress of their family.
		wantPinned bool
	}{
		{
			name:     "ipv4 only",
			cfg:      withMode(config.AppModeHTTP, config.IPFamilyIPv4),
			startup:  startupNet{V4: egress4, V6: egress6},
			wantOpen: []netutil.Family{netutil.FamilyV4},
			wantOff6: notInUse6,
		},
		{
			name:     "a rule puts ipv6 in use",
			cfg:      withMode(config.AppModeHTTP, config.IPFamilyIPv4, config.IPFamilyIPv6),
			startup:  startupNet{V4: egress4, V6: egress6},
			wantOpen: []netutil.Family{netutil.FamilyV4, netutil.FamilyV6},
		},
		{
			name:     "TUN mode ignores the rules",
			cfg:      withMode(config.AppModeTUN, config.IPFamilyIPv6, config.IPFamilyIPv4),
			startup:  startupNet{V4: egress4, V6: egress6},
			wantOpen: []netutil.Family{netutil.FamilyV6},
			wantOff4: notInUse4,
			// The only open is pinned.
			wantPinned: true,
		},
		{
			name:     "both in a proxy mode",
			cfg:      withMode(config.AppModeSOCKS5, both),
			startup:  startupNet{V4: egress4, V6: egress6},
			wantOpen: []netutil.Family{netutil.FamilyV4, netutil.FamilyV6},
		},
		{
			name:       "both in TUN mode",
			cfg:        withMode(config.AppModeTUN, both),
			startup:    startupNet{V4: egress4, V6: egress6},
			wantOpen:   []netutil.Family{netutil.FamilyV4, netutil.FamilyV6},
			wantPinned: true,
		},
		{
			name:       "ipv6 sender failure turns ipv6 fakes off",
			cfg:        withMode(config.AppModeHTTP, both),
			startup:    startupNet{V4: egress4, V6: egress6},
			fail:       map[netutil.Family]error{netutil.FamilyV6: failed},
			wantOpen:   []netutil.Family{netutil.FamilyV4},
			wantOff6:   senderErr,
			wantWarned: []string{"ipv6"},
		},
		{
			name:       "ipv4 sender failure turns ipv4 fakes off",
			cfg:        withMode(config.AppModeHTTP, both),
			startup:    startupNet{V4: egress4, V6: egress6},
			fail:       map[netutil.Family]error{netutil.FamilyV4: failed},
			wantOpen:   []netutil.Family{netutil.FamilyV6},
			wantOff4:   senderErr,
			wantWarned: []string{"ipv4"},
		},
		{
			name:    "both senders fail",
			cfg:     withMode(config.AppModeHTTP, both),
			startup: startupNet{V4: egress4, V6: egress6},
			fail: map[netutil.Family]error{
				netutil.FamilyV4: failed, netutil.FamilyV6: failed,
			},
			wantOff4:   senderErr,
			wantOff6:   senderErr,
			wantWarned: []string{"ipv4", "ipv6"},
		},
		{
			name:       "ipv6-only network in TUN mode",
			cfg:        withMode(config.AppModeTUN, both),
			startup:    startupNet{Kind: netIPv6Only, V6: egress6},
			wantOpen:   []netutil.Family{netutil.FamilyV6},
			wantOff4:   ipv6OnlyNet,
			wantWarned: []string{"ipv4"},
			wantPinned: true,
		},
		{
			name:     "ipv6-only network with ipv6 alone",
			cfg:      withMode(config.AppModeSOCKS5, config.IPFamilyIPv6),
			startup:  startupNet{Kind: netIPv6Only, V6: egress6},
			wantOpen: []netutil.Family{netutil.FamilyV6},
			wantOff4: notInUse4,
		},
		{
			name:       "ipv4-only host",
			cfg:        withMode(config.AppModeHTTP, both),
			startup:    startupNet{V4: egress4},
			wantOpen:   []netutil.Family{netutil.FamilyV4},
			wantOff6:   noRoute6,
			wantWarned: []string{"ipv6"},
		},
		{
			name:       "no egress: only the family in use is warned about",
			cfg:        withMode(config.AppModeHTTP, config.IPFamilyIPv4),
			startup:    startupNet{},
			wantOff4:   "no usable IPv4 route was found",
			wantOff6:   notInUse6,
			wantWarned: []string{"ipv4"},
		},
	}
	errString := func(err error) string {
		if err == nil {
			return ""
		}
		return err.Error()
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			if tc.cfg.App.Mode == config.AppModeTUN && runtime.GOOS == "windows" {
				t.Skip("TUN mode is rejected on Windows, which has no egress control")
			}
			var logs bytes.Buffer
			opener := &senderOpener{fail: tc.fail}
			n := tc.startup

			err := openFakeSenders(
				zerolog.New(&logs),
				&n,
				opener.open,
				opener.options,
				tc.cfg,
			)

			require.NoError(t, err, "only a sender that needs root is fatal")
			assert.Equal(t, tc.wantOpen, opener.opened)
			for fam, pinned := range opener.pinned {
				assert.Equal(t, tc.wantPinned, pinned, "control of the %v sender", fam)
			}
			for fam, iface := range opener.ifaces {
				want := "en0"
				if fam == netutil.FamilyV6 {
					want = "gif0"
				}
				assert.Equal(t, want, iface,
					"each sender's options are built from the egress of its family")
			}
			assert.Equal(t, tc.wantOff4 == "", n.Senders.V4 != nil)
			assert.Equal(t, tc.wantOff6 == "", n.Senders.V6 != nil)
			assert.Equal(t, tc.wantOff4, errString(n.FakesOffV4))
			assert.Equal(t, tc.wantOff6, errString(n.FakesOffV6))
			if tc.wantOff6 == senderErr {
				assert.ErrorIs(t, n.FakesOffV6, failed)
			}
			assert.Equal(t, tc.startup.V4, n.V4, "the egresses are kept")
			assert.Equal(t, tc.startup.V6, n.V6, "the egresses are kept")

			var warned []string
			for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
				if line == "" {
					continue
				}
				var entry map[string]string
				require.NoError(t, json.Unmarshal([]byte(line), &entry))
				assert.Equal(t, "warn", entry["level"])
				assert.Equal(t, "fake packets are disabled for this family; "+
					"restart spoofdpi to enable them", entry["message"])
				warned = append(warned, entry["family"])
			}
			assert.Equal(t, tc.wantWarned, warned, "one warning per family in use")
		})
	}
}

// A sender that needs root fails the startup with the remedy, as no
// sender opens without it, and leaves no sender open.
func TestOpenFakeSenders_NeedsRoot(t *testing.T) {
	egress4 := &egress.Egress{Iface: net.Interface{Index: 1, Name: "en0"}}
	egress6 := &egress.Egress{
		Family: netutil.FamilyV6,
		Iface:  net.Interface{Index: 7, Name: "gif0"},
	}
	needsRoot := fmt.Errorf("open raw socket: %w", inject.ErrNeedsRoot)
	cfg := config.DefaultConfig()
	cfg.Conn.IPFamilies = config.IPFamilyIPv4 | config.IPFamilyIPv6

	tcs := []struct {
		name     string
		fail     map[netutil.Family]error
		wantOpen []netutil.Family
	}{
		{
			name:     "ipv4 needs root",
			fail:     map[netutil.Family]error{netutil.FamilyV4: needsRoot},
			wantOpen: nil,
		},
		{
			name:     "ipv6 needs root after ipv4 opened",
			fail:     map[netutil.Family]error{netutil.FamilyV6: needsRoot},
			wantOpen: []netutil.Family{netutil.FamilyV4},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			opener := &senderOpener{fail: tc.fail}
			n := startupNet{V4: egress4, V6: egress6}

			err := openFakeSenders(zerolog.New(&logs), &n, opener.open, opener.options, cfg)

			require.ErrorIs(t, err, inject.ErrNeedsRoot)
			assert.Contains(
				t,
				err.Error(),
				runAsPrivileged+", or set desync.tls-fake-preflight",
			)
			assert.Equal(t, tc.wantOpen, opener.opened)
			for _, s := range opener.senders {
				assert.True(t, s.Closed(), "an opened sender is closed")
			}
			assert.Equal(t, inject.Senders{}, n.Senders)
			assert.NotContains(t, logs.String(), "fake packets are disabled",
				"the error replaces the warning")
		})
	}
}

// A startup that fails after it opened the senders closes them.
func TestCloseSenders(t *testing.T) {
	v4, v6 := &injecttest.Sender{}, &injecttest.Sender{}

	closeSenders(inject.Senders{V4: v4, V6: v6})

	assert.True(t, v4.Closed())
	assert.True(t, v6.Closed())
	assert.NotPanics(t, func() { closeSenders(inject.Senders{V6: v6}) },
		"a family without a sender is skipped")
}

func TestLogFakePackets(t *testing.T) {
	en0 := &egress.Egress{Iface: net.Interface{Index: 4, Name: "en0"}}
	gif0 := &egress.Egress{
		Family: netutil.FamilyV6,
		Iface:  net.Interface{Index: 7, Name: "gif0"},
	}
	tunCfg := config.DefaultConfig()
	tunCfg.App.Mode = config.AppModeTUN
	ipv4Off := errors.New("no IPv4 route (IPv6-only network)")

	tcs := []struct {
		name    string
		cfg     *config.Config
		rt, rt6 *egress.Egress
		fakesV4 error
		want    map[string]string
	}{
		{
			name: "dual-stack, ipv6 on another interface",
			cfg:  tunCfg,
			rt:   en0,
			rt6:  gif0,
			want: map[string]string{
				"v4": "on", "v6": "on", "pinned": "en0", "pinned-v6": "gif0",
			},
		},
		{
			name: "dual-stack proxy",
			cfg:  config.DefaultConfig(),
			rt:   en0,
			rt6:  gif0,
			want: map[string]string{"v4": "on", "v6": "on", "pinned": "none"},
		},
		{
			name:    "ipv6-only tun pins to the ipv6 egress",
			cfg:     tunCfg,
			rt6:     gif0,
			fakesV4: ipv4Off,
			want: map[string]string{
				"v4":     "off: no IPv4 route (IPv6-only network)",
				"v6":     "on",
				"pinned": "gif0",
			},
		},
		{
			name:    "ipv6-only proxy",
			cfg:     config.DefaultConfig(),
			rt6:     gif0,
			fakesV4: ipv4Off,
			want: map[string]string{
				"v4":     "off: no IPv4 route (IPv6-only network)",
				"v6":     "on",
				"pinned": "none",
			},
		},
		{
			name:    "ipv4 fakes off with an ipv4 egress pins to the ipv6 egress",
			cfg:     tunCfg,
			rt:      en0,
			rt6:     gif0,
			fakesV4: errors.New("ipv4 is not in ip-families"),
			want: map[string]string{
				"v4":     "off: ipv4 is not in ip-families",
				"v6":     "on",
				"pinned": "gif0",
			},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer

			logFakePackets(zerolog.New(&buf), "linux", tc.cfg, tc.rt, tc.rt6, tc.fakesV4, nil)

			var entry map[string]string
			require.NoError(t, json.Unmarshal(buf.Bytes(), &entry))
			assert.Equal(t, "fake packets", entry["message"])
			delete(entry, "message")
			delete(entry, "level")
			assert.Equal(t, tc.want, entry)
		})
	}
}

// fakeCapture is a capture that records the families of each start asked
// of it, and fails each with the next of startErrs, if any is left.
type fakeCapture struct {
	startErrs []error
	starts    []netutil.FamilySet
	closed    bool
}

func (c *fakeCapture) start(fams netutil.FamilySet) error {
	c.starts = append(c.starts, fams)
	if len(c.startErrs) == 0 {
		return nil
	}
	err := c.startErrs[0]
	c.startErrs = c.startErrs[1:]
	return err
}

func (c *fakeCapture) StartSynAcks(
	fams netutil.FamilySet,
	_ func(capture.SynAck),
) error {
	return c.start(fams)
}

func (c *fakeCapture) StartUDP(
	fams netutil.FamilySet,
	_ func(capture.UDPPacket),
) error {
	return c.start(fams)
}

func (c *fakeCapture) Close() { c.closed = true }

// fakeCaptures opens fake captures and records them. The nth open fails
// with openErrs[n], when it is not nil, and each capture opened on an
// interface fails its starts with startErrs of the interface's name.
type fakeCaptures struct {
	openErrs  []error
	startErrs map[string][]error
	// opened are the names of the interfaces of each open, in order, and
	// lives the captures opened.
	opened []string
	lives  []*fakeCapture
}

func (c *fakeCaptures) open(iface *net.Interface) (liveCapture, error) {
	n := len(c.opened)
	c.opened = append(c.opened, iface.Name)
	if n < len(c.openErrs) && c.openErrs[n] != nil {
		return nil, c.openErrs[n]
	}
	l := &fakeCapture{startErrs: slices.Clone(c.startErrs[iface.Name])}
	c.lives = append(c.lives, l)
	return l, nil
}

// withSenders returns startup with a test sender for each of its
// egresses, as openFakeSenders opens them, and the senders, IPv4 first.
func withSenders(startup startupNet) (startupNet, []*injecttest.Sender) {
	var senders []*injecttest.Sender
	if startup.V4 != nil {
		s := &injecttest.Sender{}
		startup.Senders.V4 = s
		senders = append(senders, s)
	}
	if startup.V6 != nil {
		s := &injecttest.Sender{}
		startup.Senders.V6 = s
		senders = append(senders, s)
	}
	return startup, senders
}

// errRejected is the error of a capture that the system rejects.
var errRejected = errors.New("program rejected")

// errUnsupportedLink is the error of a start on a link type the capture
// filters do not support.
var errUnsupportedLink = fmt.Errorf(
	"build capture filter: %w: 113",
	capture.ErrUnsupportedLinkType,
)

func TestSetupNetworkStack(t *testing.T) {
	en0 := net.Interface{Index: 4, Name: "en0"}
	startup := startupNet{
		V4: &egress.Egress{Iface: en0},
		V6: &egress.Egress{Family: netutil.FamilyV6, Iface: en0},
	}
	gif0 := net.Interface{Index: 7, Name: "gif0"}
	twoIfaces := startupNet{
		V4: startup.V4,
		V6: &egress.Egress{Family: netutil.FamilyV6, Iface: gif0},
	}
	withStacks := func() *config.Config {
		cfg := config.DefaultConfig()
		cfg.Desync.TLSFakePreflight = 1
		cfg.Desync.UDPFakePreflight = 1
		return cfg
	}
	both := netutil.NewFamilySet(netutil.FamilyV4, netutil.FamilyV6)
	v4Only := netutil.NewFamilySet(netutil.FamilyV4)
	v6Only := netutil.NewFamilySet(netutil.FamilyV6)

	t.Run("logs the families of each interface", func(t *testing.T) {
		captures := &fakeCaptures{}
		var logs bytes.Buffer

		started, senders := withSenders(startup)
		tcp, udp, fakesV4, fakesV6 := setupNetworkStack(
			context.Background(),
			zerolog.New(&logs),
			started,
			captures.open,
			withStacks(),
		)

		assert.NotNil(t, tcp)
		assert.NotNil(t, udp)
		assert.NotNil(t, tcp.Hops)
		assert.Same(t, tcp.Hops, udp.Hops, "the stacks share one hop estimator")
		assert.NoError(t, fakesV4)
		assert.NoError(t, fakesV6, "fakes are on for IPv6 in a proxy mode")
		require.Len(t, senders, 2, "both senders open in a proxy mode")
		assert.Equal(t, inject.Senders{V4: senders[0], V6: senders[1]}, tcp.Writer)
		assert.Equal(t, inject.Senders{V4: senders[0], V6: senders[1]}, udp.Writer)
		assert.Equal(t, []string{"en0", "en0"}, captures.opened,
			"each stack opens one capture of both families")
		require.Len(t, captures.lives, 2)
		for _, l := range captures.lives {
			assert.Equal(t, []netutil.FamilySet{both}, l.starts)
		}
		assert.Len(t, tcp.Sniffers, 1)
		assert.Len(t, udp.Sniffers, 1)
		assert.Contains(t, logs.String(),
			`"name":"en0","families":["ipv4","ipv6"],"message":" interface"`)
		assert.NotContains(t, logs.String(), `"level":"error"`)
	})

	t.Run(
		"tun mode sends ipv6 fakes and captures on the ipv6 egress",
		func(t *testing.T) {
			captures := &fakeCaptures{}
			cfg := withStacks()
			cfg.App.Mode = config.AppModeTUN

			started, senders := withSenders(startup)
			_, _, fakesV4, fakesV6 := setupNetworkStack(
				context.Background(),
				zerolog.Nop(),
				started,
				captures.open,
				cfg,
			)

			assert.NoError(t, fakesV4)
			assert.NoError(t, fakesV6, "fakes are on for IPv6 in TUN mode")
			assert.Len(t, senders, 2, "both senders open in TUN mode")
			assert.Equal(t, []string{"en0", "en0"}, captures.opened)
			require.Len(t, captures.lives, 2)
			for _, l := range captures.lives {
				assert.Equal(t, []netutil.FamilySet{both}, l.starts)
			}
		},
	)

	t.Run("ipv6-only stacks capture ipv6", func(t *testing.T) {
		captures := &fakeCaptures{}
		cfg := withStacks()
		cfg.App.Mode = config.AppModeTUN

		started, senders := withSenders(startupNet{
			Kind:       netIPv6Only,
			V6:         startup.V6,
			FakesOffV4: errors.New("no IPv4 route (IPv6-only network)"),
		})
		tcp, udp, fakesV4, fakesV6 := setupNetworkStack(
			context.Background(),
			zerolog.Nop(),
			started,
			captures.open,
			cfg,
		)

		assert.NotNil(t, tcp)
		assert.NotNil(t, udp)
		assertFakesOff(t, fakesV4, "no IPv4 route (IPv6-only network)")
		assert.NoError(t, fakesV6)
		assert.Len(t, senders, 1, "only the ipv6 sender opens")
		assert.Equal(t, []string{"en0", "en0"}, captures.opened)
		require.Len(t, captures.lives, 2)
		for _, l := range captures.lives {
			assert.Equal(t, []netutil.FamilySet{v6Only}, l.starts)
		}
	})

	t.Run("a failure of either stack turns the family off for both", func(t *testing.T) {
		// The tcp and udp stacks each open en0, then gif0: only the udp
		// capture of gif0 fails.
		captures := &fakeCaptures{openErrs: []error{nil, nil, nil, errRejected}}
		var logs bytes.Buffer

		started, _ := withSenders(twoIfaces)
		tcp, udp, fakesV4, fakesV6 := setupNetworkStack(
			context.Background(),
			zerolog.New(&logs),
			started,
			captures.open,
			withStacks(),
		)

		assert.Len(t, tcp.Sniffers, 2)
		assert.Len(t, udp.Sniffers, 1)
		assert.NoError(t, fakesV4)
		assertFakesOff(t, fakesV6, "capture failed on gif0: program rejected")
		assert.Equal(t, 1, bytes.Count(logs.Bytes(), []byte(`"level":"error"`)))
		assert.Contains(t, logs.String(), `"level":"error","stack":"udp",`+
			`"interface":"gif0","families":["ipv6"],"error":"program rejected"`)
	})

	t.Run("the first stack's reason is kept", func(t *testing.T) {
		udpErr := errors.New("udp program rejected")
		captures := &fakeCaptures{openErrs: []error{nil, errRejected, nil, udpErr}}
		var logs bytes.Buffer

		started, _ := withSenders(twoIfaces)
		_, _, _, fakesV6 := setupNetworkStack(
			context.Background(),
			zerolog.New(&logs),
			started,
			captures.open,
			withStacks(),
		)

		assertFakesOff(t, fakesV6, "capture failed on gif0: program rejected")
		assert.Equal(t, 2, bytes.Count(logs.Bytes(), []byte(`"level":"error"`)),
			"each failure is logged")
		assert.Contains(t, logs.String(), `"error":"udp program rejected"`)
	})

	t.Run("ipv6 without a sender keeps its reason", func(t *testing.T) {
		captures := &fakeCaptures{
			startErrs: map[string][]error{"en0": {errRejected}},
		}
		cfg := withStacks()
		cfg.Desync.UDPFakePreflight = 0
		started, _ := withSenders(startupNet{V4: startup.V4})
		// The IPv6 egress stays, but its sender did not open.
		started.V6 = startup.V6
		started.FakesOffV6 = errors.New("fake packet sender: no ipv6 raw socket")

		tcp, _, fakesV4, fakesV6 := setupNetworkStack(
			context.Background(),
			zerolog.Nop(),
			started,
			captures.open,
			cfg,
		)

		require.NotNil(t, tcp)
		require.Len(t, captures.lives, 1)
		assert.Equal(t, []netutil.FamilySet{v4Only}, captures.lives[0].starts,
			"ipv6 is not captured without its sender")
		assertFakesOff(t, fakesV4, "capture failed on en0: program rejected")
		assertFakesOff(t, fakesV6, "fake packet sender: no ipv6 raw socket")
	})
}

// assertFakesOff asserts that fakesOff says fake packets are off for reason.
func assertFakesOff(t *testing.T, fakesOff error, reason string) {
	t.Helper()
	assert.EqualError(t, fakesOff, reason)
}

// TestSetupNetworkStack_CaptureFailures checks that, for each stack and
// family, a capture that fails turns fake packets off for the family it
// costs, with an error logged and in the startup line, and leaves the
// other family on, without failing the setup.
func TestSetupNetworkStack_CaptureFailures(t *testing.T) {
	en0 := net.Interface{Index: 4, Name: "en0"}
	gif0 := net.Interface{Index: 7, Name: "gif0"}
	twoIfaces := startupNet{
		V4: &egress.Egress{Iface: en0},
		V6: &egress.Egress{Family: netutil.FamilyV6, Iface: gif0},
	}
	shared := startupNet{
		V4: &egress.Egress{Iface: en0},
		V6: &egress.Egress{Family: netutil.FamilyV6, Iface: en0},
	}
	ipv6Only := startupNet{
		Kind:       netIPv6Only,
		V6:         &egress.Egress{Family: netutil.FamilyV6, Iface: en0},
		FakesOffV4: errors.New("no IPv4 route (IPv6-only network)"),
	}
	const v4Unavailable = "off: no IPv4 route (IPv6-only network)"

	tcs := []struct {
		name      string
		startup   startupNet
		openErrs  []error
		startErrs map[string][]error
		// wantLog is the part of the error line after its stack field.
		wantLog string
		// wantV4 and wantV6 are the states of the startup line.
		wantV4, wantV6 string
	}{
		{
			name:     "ipv4 open failure",
			startup:  twoIfaces,
			openErrs: []error{errRejected},
			wantLog: `"interface":"en0","families":["ipv4"],` +
				`"error":"program rejected"`,
			wantV4: "off: capture failed on en0: program rejected",
			wantV6: "on",
		},
		{
			name:     "ipv6 open failure",
			startup:  twoIfaces,
			openErrs: []error{nil, errRejected},
			wantLog: `"interface":"gif0","families":["ipv6"],` +
				`"error":"program rejected"`,
			wantV4: "on",
			wantV6: "off: capture failed on gif0: program rejected",
		},
		{
			name:      "ipv4 unsupported link",
			startup:   twoIfaces,
			startErrs: map[string][]error{"en0": {errUnsupportedLink}},
			wantLog: `"interface":"en0","families":["ipv4"],` +
				`"error":"build capture filter: unsupported link type: 113"`,
			wantV4: "off: capture failed on en0: " +
				"build capture filter: unsupported link type: 113",
			wantV6: "on",
		},
		{
			name:      "ipv6 unsupported link",
			startup:   twoIfaces,
			startErrs: map[string][]error{"gif0": {errUnsupportedLink}},
			wantLog: `"interface":"gif0","families":["ipv6"],` +
				`"error":"build capture filter: unsupported link type: 113"`,
			wantV4: "on",
			wantV6: "off: capture failed on gif0: " +
				"build capture filter: unsupported link type: 113",
		},
		{
			name:      "ipv4 start failure",
			startup:   twoIfaces,
			startErrs: map[string][]error{"en0": {errRejected}},
			wantLog: `"interface":"en0","families":["ipv4"],` +
				`"error":"program rejected"`,
			wantV4: "off: capture failed on en0: program rejected",
			wantV6: "on",
		},
		{
			name:      "ipv6 start failure",
			startup:   twoIfaces,
			startErrs: map[string][]error{"gif0": {errRejected}},
			wantLog: `"interface":"gif0","families":["ipv6"],` +
				`"error":"program rejected"`,
			wantV4: "on",
			wantV6: "off: capture failed on gif0: program rejected",
		},
		{
			name:      "shared interface falls back to ipv4",
			startup:   shared,
			startErrs: map[string][]error{"en0": {errRejected}},
			wantLog: `"interface":"en0","families":["ipv6"],` +
				`"error":"program rejected"`,
			wantV4: "on",
			wantV6: "off: capture failed on en0: program rejected",
		},
		{
			name:      "shared interface fails after the fallback",
			startup:   shared,
			startErrs: map[string][]error{"en0": {errRejected, errRejected}},
			wantLog: `"interface":"en0","families":["ipv4","ipv6"],` +
				`"error":"program rejected"`,
			wantV4: "off: capture failed on en0: program rejected",
			wantV6: "off: capture failed on en0: program rejected",
		},
		{
			name:     "shared interface open failure",
			startup:  shared,
			openErrs: []error{errRejected},
			wantLog: `"interface":"en0","families":["ipv4","ipv6"],` +
				`"error":"program rejected"`,
			wantV4: "off: capture failed on en0: program rejected",
			wantV6: "off: capture failed on en0: program rejected",
		},
		{
			name:      "ipv6-only start failure keeps the ipv4 reason",
			startup:   ipv6Only,
			startErrs: map[string][]error{"en0": {errRejected}},
			wantLog: `"interface":"en0","families":["ipv6"],` +
				`"error":"program rejected"`,
			wantV4: v4Unavailable,
			wantV6: "off: capture failed on en0: program rejected",
		},
		{
			name:     "ipv6-only open failure keeps the ipv4 reason",
			startup:  ipv6Only,
			openErrs: []error{errRejected},
			wantLog: `"interface":"en0","families":["ipv6"],` +
				`"error":"program rejected"`,
			wantV4: v4Unavailable,
			wantV6: "off: capture failed on en0: program rejected",
		},
	}
	stacks := []struct {
		name string
		cfg  func() *config.Config
	}{
		{"tcp", func() *config.Config {
			cfg := config.DefaultConfig()
			cfg.Desync.TLSFakePreflight = 1
			return cfg
		}},
		{"udp", func() *config.Config {
			cfg := config.DefaultConfig()
			cfg.Desync.UDPFakePreflight = 1
			return cfg
		}},
	}
	for _, stack := range stacks {
		for _, tc := range tcs {
			t.Run(stack.name+"/"+tc.name, func(t *testing.T) {
				captures := &fakeCaptures{
					openErrs:  tc.openErrs,
					startErrs: tc.startErrs,
				}
				cfg := stack.cfg()
				var logs bytes.Buffer
				logger := zerolog.New(&logs)

				started, senders := withSenders(tc.startup)
				tcp, udp, fakesV4, fakesV6 := setupNetworkStack(
					context.Background(),
					logger,
					started,
					captures.open,
					cfg,
				)

				if stack.name == "tcp" {
					assert.NotNil(t, tcp)
				} else {
					assert.NotNil(t, udp)
				}
				for _, s := range senders {
					assert.False(t, s.Closed(), "the senders stay open")
				}
				assert.Equal(t, 1, bytes.Count(logs.Bytes(), []byte(`"level":"error"`)))
				assert.Contains(t, logs.String(), `"level":"error",`+
					`"stack":"`+stack.name+`",`+tc.wantLog+`,`+
					`"message":"failed to capture packets; `+
					`fake packets are off for these families"`)
				assert.NotContains(t, logs.String(), `"level":"warn"`)

				logs.Reset()
				logFakePackets(logger, "linux", cfg, tc.startup.V4, tc.startup.V6,
					fakesV4, fakesV6)
				var entry map[string]string
				require.NoError(t, json.Unmarshal(logs.Bytes(), &entry))
				assert.Equal(t, "fake packets", entry["message"])
				assert.Equal(t, tc.wantV4, entry["v4"])
				assert.Equal(t, tc.wantV6, entry["v6"])
			})
		}
	}
}

func TestCaptureEgresses(t *testing.T) {
	v4Only := netutil.NewFamilySet(netutil.FamilyV4)
	v6Only := netutil.NewFamilySet(netutil.FamilyV6)
	both := netutil.NewFamilySet(netutil.FamilyV4, netutil.FamilyV6)
	egressIface := func(name string, fams netutil.FamilySet) desync.EgressIface {
		return desync.EgressIface{Iface: net.Interface{Name: name}, Fams: fams}
	}
	captureFailed := func(iface string) error {
		return fmt.Errorf("capture failed on %s: %w", iface, errRejected)
	}
	existing := errors.New("already off")

	// startResult is what the start of an interface returns.
	type startResult struct {
		captured netutil.FamilySet
		err      error
	}
	tcs := []struct {
		name     string
		ifaces   []desync.EgressIface
		openErrs []error
		// starts are the results of the start of each interface, by name;
		// an interface without one captures all its families.
		starts  map[string]startResult
		off     map[netutil.Family]error
		wantOff map[netutil.Family]error
		// wantStarted are the interfaces started, in order, and wantLogs
		// the families of each error logged.
		wantStarted []string
		wantLogs    []string
	}{
		{
			name: "each interface is opened and started in order",
			ifaces: []desync.EgressIface{
				egressIface("en0", v4Only), egressIface("gif0", v6Only),
			},
			wantOff:     map[netutil.Family]error{},
			wantStarted: []string{"en0", "gif0"},
		},
		{
			name: "an interface that does not open is skipped",
			ifaces: []desync.EgressIface{
				egressIface("en0", v4Only), egressIface("gif0", v6Only),
			},
			openErrs: []error{errRejected},
			wantOff: map[netutil.Family]error{
				netutil.FamilyV4: captureFailed("en0"),
			},
			wantStarted: []string{"gif0"},
			wantLogs:    []string{`["ipv4"]`},
		},
		{
			name:   "a start that fails costs every family of its interface",
			ifaces: []desync.EgressIface{egressIface("en0", both)},
			starts: map[string]startResult{"en0": {0, errRejected}},
			wantOff: map[netutil.Family]error{
				netutil.FamilyV4: captureFailed("en0"),
				netutil.FamilyV6: captureFailed("en0"),
			},
			wantStarted: []string{"en0"},
			wantLogs:    []string{`["ipv4","ipv6"]`},
		},
		{
			name:   "a start that captures part costs the rest",
			ifaces: []desync.EgressIface{egressIface("en0", both)},
			starts: map[string]startResult{"en0": {v4Only, errRejected}},
			wantOff: map[netutil.Family]error{
				netutil.FamilyV6: captureFailed("en0"),
			},
			wantStarted: []string{"en0"},
			wantLogs:    []string{`["ipv6"]`},
		},
		{
			name: "a reason already held is kept",
			ifaces: []desync.EgressIface{
				egressIface("en0", v4Only), egressIface("gif0", v6Only),
			},
			openErrs:    []error{nil, errRejected},
			off:         map[netutil.Family]error{netutil.FamilyV6: existing},
			wantOff:     map[netutil.Family]error{netutil.FamilyV6: existing},
			wantStarted: []string{"en0"},
			wantLogs:    []string{`["ipv6"]`},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			captures := &fakeCaptures{openErrs: tc.openErrs}
			var started []string
			var logs bytes.Buffer
			off := tc.off
			if off == nil {
				off = map[netutil.Family]error{}
			}

			captureEgresses(
				zerolog.New(&logs),
				"tcp",
				tc.ifaces,
				captures.open,
				off,
				func(e desync.EgressIface, live liveCapture) (netutil.FamilySet, error) {
					assert.Contains(t, captures.lives, live)
					started = append(started, e.Iface.Name)
					if r, ok := tc.starts[e.Iface.Name]; ok {
						return r.captured, r.err
					}
					return e.Fams, nil
				},
			)

			assert.Equal(t, tc.wantOff, off)
			assert.Equal(t, tc.wantStarted, started)
			assert.Equal(t, len(tc.wantLogs),
				bytes.Count(logs.Bytes(), []byte(`"level":"error","stack":"tcp"`)))
			for _, fams := range tc.wantLogs {
				assert.Contains(t, logs.String(), `"families":`+fams)
			}
		})
	}
}
