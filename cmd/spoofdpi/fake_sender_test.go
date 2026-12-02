package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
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
	"github.com/xvzc/spoofdpi/internal/sysnet/route"
)

func TestFakeSenderOptions(t *testing.T) {
	rt := &route.Egress{Iface: net.Interface{Index: 1, Name: "lo0"}}

	for _, mode := range []config.AppModeType{config.AppModeHTTP, config.AppModeSOCKS5} {
		t.Run(mode.String(), func(t *testing.T) {
			cfg := config.DefaultConfig()
			cfg.App.Mode = mode
			assert.Nil(t, fakeSenderOptions(zerolog.Nop(), cfg, rt).Control,
				"the proxy modes leave the route to the kernel")
		})
	}

	t.Run("tun", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.App.Mode = config.AppModeTUN
		cfg.App.FreebsdFIB = 2
		assert.NotNil(t, fakeSenderOptions(zerolog.Nop(), cfg, rt).Control,
			"TUN mode pins the raw sockets like the dialed connections")
		rt6 := &route.Egress{
			Family: netutil.FamilyV6,
			Iface:  net.Interface{Index: 1, Name: "lo0"},
		}
		assert.NotNil(t, fakeSenderOptions(zerolog.Nop(), cfg, rt6).Control,
			"TUN mode returns a control for an IPv6 route as well")
	})
}

func TestFakeSenderError(t *testing.T) {
	needsRoot := fmt.Errorf("%w: listen ip4:255: %w", inject.ErrNeedsRoot, syscall.EPERM)
	err := fakeSenderError(needsRoot)
	assert.ErrorIs(t, err, inject.ErrNeedsRoot)
	assert.Contains(t, err.Error(), "fake packet sender: ")
	assert.Contains(t, err.Error(), "run as root, or set tls.fake-preflight, "+
		"tls.fake-stutter and udp.fake-preflight to 0, globally and in every "+
		"[[rules]] entry that sets them")

	other := errors.New("on eth0: network is unreachable")
	err = fakeSenderError(other)
	assert.ErrorIs(t, err, other)
	assert.Equal(
		t,
		"fake packet sender: on eth0: network is unreachable",
		err.Error(),
	)
}

func TestFakesPinning(t *testing.T) {
	rt := &route.Egress{Iface: net.Interface{Index: 4, Name: "en0"}}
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
	en0 := &route.Egress{Iface: net.Interface{Index: 4, Name: "en0"}}
	gif0 := &route.Egress{
		Family: netutil.FamilyV6,
		Iface:  net.Interface{Index: 7, Name: "gif0"},
	}
	en0v6 := &route.Egress{Family: netutil.FamilyV6, Iface: en0.Iface}
	withMode := func(mode config.AppModeType) *config.Config {
		cfg := config.DefaultConfig()
		cfg.App.Mode = mode
		cfg.App.FreebsdFIB = 3
		return cfg
	}
	off := &desync.FakesOffError{
		Family: netutil.FamilyV6,
		Kind:   desync.FakesOffIPv6NoSender,
	}

	tcs := []struct {
		name       string
		goos       string
		cfg        *config.Config
		rt6        *route.Egress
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
		fakesState(&desync.FakesOffError{
			Family: netutil.FamilyV6,
			Kind:   desync.FakesOffIPv6Disabled,
			Reason: "IPv6 is not enabled",
		}),
	)
	assert.Equal(t, "off: boom", fakesState(errors.New("boom")))
}

func TestFakesOffV6(t *testing.T) {
	egress6 := &route.Egress{
		Family: netutil.FamilyV6,
		Iface:  net.Interface{Index: 1, Name: "en0"},
	}
	senderErr := errors.New("listen ip6:tcp: protocol not available")

	// The mode is not an input: TUN mode sends IPv6 fakes like the proxy
	// modes (see TestOpenFakeSenders).
	tcs := []struct {
		name       string
		startup    startupNet
		senderErr  error
		wantKind   string
		wantReason string
	}{
		{
			name:    "ipv6 egress and sender",
			startup: startupNet{V6: egress6},
		},
		{
			name:       "ipv6 sender failed",
			startup:    startupNet{V6: egress6},
			senderErr:  senderErr,
			wantKind:   desync.FakesOffIPv6NoSender,
			wantReason: "the IPv6 sender did not open: " + senderErr.Error(),
		},
		{
			name:       "ipv6 not enabled",
			wantKind:   desync.FakesOffIPv6Disabled,
			wantReason: "IPv6 is not enabled",
		},
		{
			name:       "ipv6 turned off for want of a route",
			startup:    startupNet{IPv6Off: ipv6OffNoRoute},
			wantKind:   desync.FakesOffIPv6Disabled,
			wantReason: "no usable IPv6 route was found",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			err := fakesOffV6(tc.startup, tc.senderErr)

			if tc.wantKind == "" {
				assert.NoError(t, err)
				return
			}
			var off *desync.FakesOffError
			require.ErrorAs(t, err, &off)
			assert.Equal(t, netutil.FamilyV6, off.Family)
			assert.Equal(t, tc.wantKind, off.Kind)
			assert.Equal(t, tc.wantReason, off.Reason)
			assert.Equal(t, "off: "+tc.wantReason, fakesState(err),
				"the startup line says why")
		})
	}
}

func TestEgressIfaces(t *testing.T) {
	en0 := net.Interface{Index: 4, Name: "en0"}
	gif0 := net.Interface{Index: 7, Name: "gif0"}
	egressOn := func(iface net.Interface) *route.Egress {
		return &route.Egress{Iface: iface}
	}
	v4 := netutil.NewFamilySet(netutil.FamilyV4)
	v6 := netutil.NewFamilySet(netutil.FamilyV6)

	withV6 := inject.Senders{V4: &injecttest.Sender{}, V6: &injecttest.Sender{}}
	v4Only := inject.Senders{V4: &injecttest.Sender{}}

	tcs := []struct {
		name    string
		startup startupNet
		senders inject.Senders
		want    []desync.EgressIface
	}{
		{
			"ipv4 only",
			startupNet{V4: egressOn(en0)},
			v4Only,
			[]desync.EgressIface{{Iface: en0, Fams: v4}},
		},
		{
			"both families on one interface",
			startupNet{V4: egressOn(en0), V6: egressOn(en0)},
			withV6,
			[]desync.EgressIface{{
				Iface: en0,
				Fams:  netutil.NewFamilySet(netutil.FamilyV4, netutil.FamilyV6),
			}},
		},
		{
			"ipv6 on another interface",
			startupNet{V4: egressOn(en0), V6: egressOn(gif0)},
			withV6,
			[]desync.EgressIface{{Iface: en0, Fams: v4}, {Iface: gif0, Fams: v6}},
		},
		{
			"ipv6-only network",
			startupNet{Kind: netIPv6Only, V6: egressOn(gif0)},
			inject.Senders{V6: &injecttest.Sender{}},
			[]desync.EgressIface{{Iface: gif0, Fams: v6}},
		},
		{
			"ipv6 without its sender",
			startupNet{V4: egressOn(en0), V6: egressOn(gif0)},
			v4Only,
			[]desync.EgressIface{{Iface: en0, Fams: v4}},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, egressIfaces(tc.startup, tc.senders))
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
	pinned map[netutil.Family]bool
	ifaces map[netutil.Family]string

	// optionsIface is the interface of the route of the last options call.
	optionsIface string
}

// options builds the options of a sender with fakeSenderOptions, and
// records the interface of rt for the open that follows.
func (o *senderOpener) options(
	logger zerolog.Logger,
	cfg *config.Config,
	rt *route.Egress,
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
	return &injecttest.Sender{}, nil
}

func TestOpenFakeSenders(t *testing.T) {
	egress := &route.Egress{
		Iface: net.Interface{Index: 1, Name: "en0"},
	}
	// The IPv6 egress is another interface, so that the options of each
	// sender can be told apart.
	egress6 := &route.Egress{
		Family: netutil.FamilyV6,
		Iface:  net.Interface{Index: 7, Name: "gif0"},
	}
	withMode := func(mode config.AppModeType) *config.Config {
		cfg := config.DefaultConfig()
		cfg.App.Mode = mode
		// FreeBSD pins TUN mode's senders to this FIB, and to none when it
		// is not set.
		cfg.App.FreebsdFIB = 2
		return cfg
	}
	failed := errors.New("protocol not available")

	tcs := []struct {
		name     string
		cfg      *config.Config
		startup  startupNet
		fail     map[netutil.Family]error
		wantOpen []netutil.Family
		wantV6   bool
		// wantOffKind is the kind of the reason fakes are off for IPv6,
		// or "" when they are on.
		wantOffKind string
		wantWarn    bool
		// wantPinned is whether the opens of the senders get a socket
		// control, which pins them to the egress of their family.
		wantPinned bool
	}{
		{
			name:        "ipv4 only",
			cfg:         withMode(config.AppModeHTTP),
			startup:     startupNet{V4: egress},
			wantOpen:    []netutil.Family{netutil.FamilyV4},
			wantOffKind: desync.FakesOffIPv6Disabled,
		},
		{
			name:     "ipv6 egress in a proxy mode",
			cfg:      withMode(config.AppModeSOCKS5),
			startup:  startupNet{V4: egress, V6: egress6},
			wantOpen: []netutil.Family{netutil.FamilyV4, netutil.FamilyV6},
			wantV6:   true,
		},
		{
			name:       "ipv6 egress in TUN mode",
			cfg:        withMode(config.AppModeTUN),
			startup:    startupNet{V4: egress, V6: egress6},
			wantOpen:   []netutil.Family{netutil.FamilyV4, netutil.FamilyV6},
			wantV6:     true,
			wantPinned: true,
		},
		{
			name:        "ipv6 sender failure is not fatal in TUN mode",
			cfg:         withMode(config.AppModeTUN),
			startup:     startupNet{V4: egress, V6: egress6},
			fail:        map[netutil.Family]error{netutil.FamilyV6: failed},
			wantOpen:    []netutil.Family{netutil.FamilyV4},
			wantOffKind: desync.FakesOffIPv6NoSender,
			wantWarn:    true,
			wantPinned:  true,
		},
		{
			name:     "ipv6-only network in a proxy mode",
			cfg:      withMode(config.AppModeSOCKS5),
			startup:  startupNet{Kind: netIPv6Only, V6: egress6},
			wantOpen: []netutil.Family{netutil.FamilyV6},
			wantV6:   true,
		},
		{
			name:       "ipv6-only network in TUN mode",
			cfg:        withMode(config.AppModeTUN),
			startup:    startupNet{Kind: netIPv6Only, V6: egress6},
			wantOpen:   []netutil.Family{netutil.FamilyV6},
			wantV6:     true,
			wantPinned: true,
		},
		{
			name:        "ipv6 sender failure is not fatal",
			cfg:         withMode(config.AppModeHTTP),
			startup:     startupNet{V4: egress, V6: egress6},
			fail:        map[netutil.Family]error{netutil.FamilyV6: failed},
			wantOpen:    []netutil.Family{netutil.FamilyV4},
			wantOffKind: desync.FakesOffIPv6NoSender,
			wantWarn:    true,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			opener := &senderOpener{fail: tc.fail}

			senders, fakesV6, err := openFakeSenders(
				zerolog.New(&logs),
				tc.cfg,
				tc.startup,
				opener.open,
				opener.options,
			)

			require.NoError(t, err)
			assert.Equal(t, tc.wantOpen, opener.opened)
			for fam, pinned := range opener.pinned {
				assert.Equal(t, tc.wantPinned, pinned, "control of the %v sender", fam)
			}
			wantIfaces := map[netutil.Family]string{}
			if tc.startup.V4 != nil {
				wantIfaces[netutil.FamilyV4] = "en0"
			}
			if tc.startup.V6 != nil {
				wantIfaces[netutil.FamilyV6] = "gif0"
			}
			assert.Equal(t, wantIfaces, opener.ifaces,
				"each sender's options are built from the egress of its family")
			assert.Equal(t, tc.startup.V4 != nil, senders.V4 != nil)
			assert.Equal(t, tc.wantV6, senders.V6 != nil)
			if tc.wantOffKind == "" {
				assert.NoError(t, fakesV6)
			} else {
				var off *desync.FakesOffError
				require.ErrorAs(t, fakesV6, &off)
				assert.Equal(t, tc.wantOffKind, off.Kind)
			}
			if tc.wantWarn {
				assert.Contains(t, logs.String(), `"level":"warn"`)
				assert.Contains(t, logs.String(), "protocol not available")
				assert.Contains(t, logs.String(),
					"failed to open the IPv6 fake packet sender; "+
						"fake packets are off for IPv6")
			} else {
				assert.Empty(t, logs.String())
			}
		})
	}

	t.Run("ipv4 sender failure is fatal", func(t *testing.T) {
		opener := &senderOpener{fail: map[netutil.Family]error{netutil.FamilyV4: failed}}

		_, _, err := openFakeSenders(
			zerolog.Nop(),
			withMode(config.AppModeHTTP),
			startupNet{V4: egress, V6: egress6},
			opener.open,
			opener.options,
		)

		require.ErrorIs(t, err, failed)
		assert.Equal(t, "fake packet sender: protocol not available", err.Error())
		assert.Empty(t, opener.opened, "no ipv6 sender is opened")
	})

	for _, mode := range []config.AppModeType{config.AppModeHTTP, config.AppModeTUN} {
		t.Run("ipv6 sender failure is fatal on an ipv6-only network in "+
			mode.String(), func(t *testing.T) {
			var logs bytes.Buffer
			opener := &senderOpener{
				fail: map[netutil.Family]error{netutil.FamilyV6: failed},
			}

			senders, _, err := openFakeSenders(
				zerolog.New(&logs),
				withMode(mode),
				startupNet{Kind: netIPv6Only, V6: egress6},
				opener.open,
				opener.options,
			)

			require.ErrorIs(t, err, failed)
			assert.Equal(t, "fake packet sender: protocol not available", err.Error())
			assert.Equal(t, inject.Senders{}, senders)
			assert.Empty(t, logs.String(), "the failure is an error, not a warning")
		})
	}
}

func TestFakesOffV4(t *testing.T) {
	egress := &route.Egress{
		Iface: net.Interface{Index: 1, Name: "en0"},
	}
	assert.NoError(t, fakesOffV4(startupNet{V4: egress}), "dual-stack")
	assert.NoError(t, fakesOffV4(startupNet{}), "no egress needed")

	err := fakesOffV4(startupNet{Kind: netIPv6Only, V6: egress})
	var off *desync.FakesOffError
	require.ErrorAs(t, err, &off)
	assert.Equal(t, netutil.FamilyV4, off.Family)
	assert.Equal(t, desync.FakesOffIPv4Unavailable, off.Kind)
	assert.Equal(t, "off: no IPv4 route (IPv6-only network)", fakesState(err))

	caps := desync.NewFakeCapability(err, nil)
	assert.ErrorIs(t, caps.CanFake(net.ParseIP("192.0.2.1")), err)
	assert.NoError(t, caps.CanFake(net.ParseIP("2001:db8::1")))
}

func TestLogFakePackets(t *testing.T) {
	en0 := &route.Egress{Iface: net.Interface{Index: 4, Name: "en0"}}
	gif0 := &route.Egress{
		Family: netutil.FamilyV6,
		Iface:  net.Interface{Index: 7, Name: "gif0"},
	}
	tunCfg := config.DefaultConfig()
	tunCfg.App.Mode = config.AppModeTUN
	ipv4Off := fakesOffV4(startupNet{Kind: netIPv6Only})

	tcs := []struct {
		name    string
		cfg     *config.Config
		rt, rt6 *route.Egress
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

// fakeStackOpeners returns openers whose senders are recorded in senders,
// and whose captures are opened by captures.
func fakeStackOpeners(
	senders *[]*injecttest.Sender,
	captures *fakeCaptures,
) stackOpeners {
	return stackOpeners{
		sender: func(netutil.Family, inject.Options) (inject.Sender, error) {
			s := &injecttest.Sender{}
			*senders = append(*senders, s)
			return s, nil
		},
		capture: captures.open,
	}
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
		V4: &route.Egress{Iface: en0},
		V6: &route.Egress{Family: netutil.FamilyV6, Iface: en0},
	}
	gif0 := net.Interface{Index: 7, Name: "gif0"}
	twoIfaces := startupNet{
		V4: startup.V4,
		V6: &route.Egress{Family: netutil.FamilyV6, Iface: gif0},
	}
	withStacks := func() *config.Config {
		cfg := config.DefaultConfig()
		cfg.HTTPS.FakePreflight = 1
		cfg.UDP.FakePreflight = 1
		return cfg
	}
	both := netutil.NewFamilySet(netutil.FamilyV4, netutil.FamilyV6)
	v4Only := netutil.NewFamilySet(netutil.FamilyV4)
	v6Only := netutil.NewFamilySet(netutil.FamilyV6)

	t.Run("logs the families of each interface", func(t *testing.T) {
		var senders []*injecttest.Sender
		captures := &fakeCaptures{}
		var logs bytes.Buffer

		tcp, udp, fakesV4, fakesV6, err := setupNetworkStack(
			context.Background(),
			zerolog.New(&logs),
			startup,
			withStacks(),
			fakeStackOpeners(&senders, captures),
		)

		require.NoError(t, err)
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
			var senders []*injecttest.Sender
			captures := &fakeCaptures{}
			cfg := withStacks()
			cfg.App.Mode = config.AppModeTUN

			_, _, fakesV4, fakesV6, err := setupNetworkStack(
				context.Background(),
				zerolog.Nop(),
				startup,
				cfg,
				fakeStackOpeners(&senders, captures),
			)

			require.NoError(t, err)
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
		var senders []*injecttest.Sender
		captures := &fakeCaptures{}
		cfg := withStacks()
		cfg.App.Mode = config.AppModeTUN

		tcp, udp, fakesV4, fakesV6, err := setupNetworkStack(
			context.Background(),
			zerolog.Nop(),
			startupNet{Kind: netIPv6Only, V6: startup.V6},
			cfg,
			fakeStackOpeners(&senders, captures),
		)

		require.NoError(t, err)
		assert.NotNil(t, tcp)
		assert.NotNil(t, udp)
		assertFakesOff(t, fakesV4, desync.FakesOffIPv4Unavailable,
			"no IPv4 route (IPv6-only network)")
		assert.NoError(t, fakesV6)
		assert.Len(t, senders, 1, "only the ipv6 sender opens")
		assert.Equal(t, []string{"en0", "en0"}, captures.opened)
		require.Len(t, captures.lives, 2)
		for _, l := range captures.lives {
			assert.Equal(t, []netutil.FamilySet{v6Only}, l.starts)
		}
	})

	t.Run("a failure of either stack turns the family off for both", func(t *testing.T) {
		var senders []*injecttest.Sender
		// The tcp and udp stacks each open en0, then gif0: only the udp
		// capture of gif0 fails.
		captures := &fakeCaptures{openErrs: []error{nil, nil, nil, errRejected}}
		var logs bytes.Buffer

		tcp, udp, fakesV4, fakesV6, err := setupNetworkStack(
			context.Background(),
			zerolog.New(&logs),
			twoIfaces,
			withStacks(),
			fakeStackOpeners(&senders, captures),
		)

		require.NoError(t, err)
		assert.Len(t, tcp.Sniffers, 2)
		assert.Len(t, udp.Sniffers, 1)
		assert.NoError(t, fakesV4)
		assertFakesOff(t, fakesV6, desync.FakesOffCaptureFailed,
			"capture failed on gif0: program rejected")
		assert.Equal(t, 1, bytes.Count(logs.Bytes(), []byte(`"level":"error"`)))
		assert.Contains(t, logs.String(), `"level":"error","stack":"udp",`+
			`"interface":"gif0","families":["ipv6"],"error":"program rejected"`)
	})

	t.Run("the first stack's reason is kept", func(t *testing.T) {
		var senders []*injecttest.Sender
		udpErr := errors.New("udp program rejected")
		captures := &fakeCaptures{openErrs: []error{nil, errRejected, nil, udpErr}}
		var logs bytes.Buffer

		_, _, _, fakesV6, err := setupNetworkStack(
			context.Background(),
			zerolog.New(&logs),
			twoIfaces,
			withStacks(),
			fakeStackOpeners(&senders, captures),
		)

		require.NoError(t, err)
		assertFakesOff(t, fakesV6, desync.FakesOffCaptureFailed,
			"capture failed on gif0: program rejected")
		assert.Equal(t, 2, bytes.Count(logs.Bytes(), []byte(`"level":"error"`)),
			"each failure is logged")
		assert.Contains(t, logs.String(), `"error":"udp program rejected"`)
	})

	t.Run("an ipv6 sender failure keeps its reason", func(t *testing.T) {
		captures := &fakeCaptures{
			startErrs: map[string][]error{"en0": {errRejected, errRejected}},
		}
		cfg := withStacks()
		cfg.UDP.FakePreflight = 0
		var logs bytes.Buffer

		tcp, _, fakesV4, fakesV6, err := setupNetworkStack(
			context.Background(),
			zerolog.New(&logs),
			startup,
			cfg,
			stackOpeners{
				sender: func(fam netutil.Family, _ inject.Options) (inject.Sender, error) {
					if fam == netutil.FamilyV6 {
						return nil, errors.New("no ipv6 raw socket")
					}
					return &injecttest.Sender{}, nil
				},
				capture: captures.open,
			},
		)

		require.NoError(t, err)
		require.NotNil(t, tcp)
		require.Len(t, captures.lives, 1)
		assert.Equal(t, []netutil.FamilySet{v4Only}, captures.lives[0].starts,
			"ipv6 is not captured without its sender")
		assertFakesOff(t, fakesV4, desync.FakesOffCaptureFailed,
			"capture failed on en0: program rejected")
		assertFakesOff(t, fakesV6, desync.FakesOffIPv6NoSender,
			"the IPv6 sender did not open: no ipv6 raw socket")
	})
}

// assertFakesOff asserts that fakesOff is a *desync.FakesOffError of kind
// with reason.
func assertFakesOff(t *testing.T, fakesOff error, kind, reason string) {
	t.Helper()
	var off *desync.FakesOffError
	if assert.ErrorAs(t, fakesOff, &off) {
		assert.Equal(t, kind, off.Kind)
		assert.Equal(t, reason, off.Reason)
	}
}

// TestSetupNetworkStack_CaptureFailures checks that, for each stack and
// family, a capture that fails turns fake packets off for the family it
// costs, with an error logged and in the startup line, and leaves the
// other family on, without failing the setup.
func TestSetupNetworkStack_CaptureFailures(t *testing.T) {
	en0 := net.Interface{Index: 4, Name: "en0"}
	gif0 := net.Interface{Index: 7, Name: "gif0"}
	twoIfaces := startupNet{
		V4: &route.Egress{Iface: en0},
		V6: &route.Egress{Family: netutil.FamilyV6, Iface: gif0},
	}
	shared := startupNet{
		V4: &route.Egress{Iface: en0},
		V6: &route.Egress{Family: netutil.FamilyV6, Iface: en0},
	}
	ipv6Only := startupNet{
		Kind: netIPv6Only,
		V6:   &route.Egress{Family: netutil.FamilyV6, Iface: en0},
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
			cfg.HTTPS.FakePreflight = 1
			return cfg
		}},
		{"udp", func() *config.Config {
			cfg := config.DefaultConfig()
			cfg.UDP.FakePreflight = 1
			return cfg
		}},
	}
	for _, stack := range stacks {
		for _, tc := range tcs {
			t.Run(stack.name+"/"+tc.name, func(t *testing.T) {
				var senders []*injecttest.Sender
				captures := &fakeCaptures{
					openErrs:  tc.openErrs,
					startErrs: tc.startErrs,
				}
				cfg := stack.cfg()
				var logs bytes.Buffer
				logger := zerolog.New(&logs)

				tcp, udp, fakesV4, fakesV6, err := setupNetworkStack(
					context.Background(),
					logger,
					tc.startup,
					cfg,
					fakeStackOpeners(&senders, captures),
				)

				require.NoError(t, err, "no capture failure is fatal")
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
	egress := func(name string, fams netutil.FamilySet) desync.EgressIface {
		return desync.EgressIface{Iface: net.Interface{Name: name}, Fams: fams}
	}
	captureFailed := func(fam netutil.Family, reason string) error {
		return &desync.FakesOffError{
			Family: fam,
			Kind:   desync.FakesOffCaptureFailed,
			Reason: reason,
		}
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
		required netutil.Family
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
				egress("en0", v4Only), egress("gif0", v6Only),
			},
			required:    netutil.FamilyV4,
			wantOff:     map[netutil.Family]error{},
			wantStarted: []string{"en0", "gif0"},
		},
		{
			name: "an interface with required that does not open is skipped",
			ifaces: []desync.EgressIface{
				egress("en0", v4Only), egress("gif0", v6Only),
			},
			required: netutil.FamilyV4,
			openErrs: []error{errRejected},
			wantOff: map[netutil.Family]error{
				netutil.FamilyV4: captureFailed(netutil.FamilyV4,
					"capture failed on en0: program rejected"),
			},
			wantStarted: []string{"gif0"},
			wantLogs:    []string{`["ipv4"]`},
		},
		{
			name:     "a start that fails costs every family of its interface",
			ifaces:   []desync.EgressIface{egress("en0", both)},
			required: netutil.FamilyV4,
			starts:   map[string]startResult{"en0": {0, errRejected}},
			wantOff: map[netutil.Family]error{
				netutil.FamilyV4: captureFailed(netutil.FamilyV4,
					"capture failed on en0: program rejected"),
				netutil.FamilyV6: captureFailed(netutil.FamilyV6,
					"capture failed on en0: program rejected"),
			},
			wantStarted: []string{"en0"},
			wantLogs:    []string{`["ipv4","ipv6"]`},
		},
		{
			name:     "a start that captures part costs the rest",
			ifaces:   []desync.EgressIface{egress("en0", both)},
			required: netutil.FamilyV4,
			starts:   map[string]startResult{"en0": {v4Only, errRejected}},
			wantOff: map[netutil.Family]error{
				netutil.FamilyV6: captureFailed(netutil.FamilyV6,
					"capture failed on en0: program rejected"),
			},
			wantStarted: []string{"en0"},
			wantLogs:    []string{`["ipv6"]`},
		},
		{
			name: "a reason already held is kept",
			ifaces: []desync.EgressIface{
				egress("en0", v4Only), egress("gif0", v6Only),
			},
			required:    netutil.FamilyV6,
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
				tc.required,
				captures.open,
				off,
				func(
					e desync.EgressIface,
					required netutil.Family,
					live liveCapture,
				) (netutil.FamilySet, error) {
					assert.Equal(t, tc.required, required)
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
