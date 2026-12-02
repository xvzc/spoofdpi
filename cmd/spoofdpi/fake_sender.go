package main

import (
	"context"
	"errors"
	"fmt"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/desync"
	"github.com/xvzc/spoofdpi/internal/logging"
	"github.com/xvzc/spoofdpi/internal/netconfig"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/packetio/inject"
	"github.com/xvzc/spoofdpi/internal/sysnet/route"
)

// stackOpeners open what setupNetworkStack sets up. Tests replace them to
// fake the host.
type stackOpeners struct {
	sender openSenderFunc
	tcp    func(
		runID string,
		logger zerolog.Logger,
		ifaces []desync.EgressIface,
		required netutil.Family,
		senders desync.Senders,
		hops *desync.HopEstimator,
	) (*desync.TCPStack, error)
	udp func(
		runID string,
		logger zerolog.Logger,
		ifaces []desync.EgressIface,
		required netutil.Family,
		senders desync.Senders,
		hops *desync.HopEstimator,
	) (*desync.UDPStack, error)
}

var osStackOpeners = stackOpeners{
	sender: inject.Open,
	tcp:    desync.OpenTCPStack,
	udp:    desync.OpenUDPStack,
}

// setupNetworkStack opens, with open, the senders and the stacks of the
// fake packets that cfg sends, if it sends any. The stacks must capture
// startup's required family, and share one hop estimator, their Hops.
// fakesV6 says why fake packets are off for IPv6, or is nil when they are
// sent to IPv6 servers; it is meaningful only when a stack is returned.
func setupNetworkStack(
	ctx context.Context,
	logger zerolog.Logger,
	startup startupNet,
	cfg *config.Config,
	open stackOpeners,
) (
	tcpStack *desync.TCPStack,
	udpStack *desync.UDPStack,
	fakesV6 error,
	err error,
) {
	if !cfg.NeedsNetworkStack() {
		return
	}

	runID, _ := logging.TraceIDFromContext(ctx)
	hops := desync.NewHopEstimator()

	senders, fakesV6, err := openFakeSenders(
		logger,
		cfg,
		startup,
		open.sender,
		fakeSenderOptions,
	)
	if err != nil {
		return
	}
	closeSenders := func() {
		if senders.V4 != nil {
			_ = senders.V4.Close()
		}
		if senders.V6 != nil {
			_ = senders.V6.Close()
		}
	}
	ifaces := egressIfaces(startup, senders)

	logger.Info().Msg("network info")
	for _, e := range ifaces {
		logger.Info().
			Str("name", e.Iface.Name).
			Strs("families", familyNames(e.Fams)).
			Msg(" interface")
	}

	if cfg.NeedsTCPStack() {
		stack, hErr := open.tcp(
			runID,
			logger,
			ifaces,
			startup.requiredFamily(),
			senders,
			hops,
		)
		if hErr != nil {
			closeSenders()
			err = fmt.Errorf("tcp pcap handle %w", hErr)
			return
		}
		tcpStack = stack
	}

	if cfg.NeedsUDPStack() {
		stack, hErr := open.udp(
			runID,
			logger,
			ifaces,
			startup.requiredFamily(),
			senders,
			hops,
		)
		if hErr != nil {
			closeSenders()
			err = fmt.Errorf("udp pcap handle %w", hErr)
			return
		}
		udpStack = stack
	}

	return
}

// egressIfaces returns the interfaces that the packets of the network
// stack are captured on: the one of each egress in startup whose fake
// packets senders can send, with the families that leave through it.
// Both families share an entry when they leave through the same
// interface, so that it gets one capture handle.
func egressIfaces(startup startupNet, senders desync.Senders) []desync.EgressIface {
	var ifaces []desync.EgressIface
	add := func(egress *route.Egress, fam netutil.Family) {
		if egress == nil {
			return
		}
		for i := range ifaces {
			if ifaces[i].Iface.Index == egress.Iface.Index {
				ifaces[i].Fams |= netutil.NewFamilySet(fam)
				return
			}
		}
		ifaces = append(ifaces, desync.EgressIface{
			Iface: egress.Iface,
			Fams:  netutil.NewFamilySet(fam),
		})
	}
	add(startup.V4, netutil.FamilyV4)
	if senders.V6 != nil {
		add(startup.V6, netutil.FamilyV6)
	}
	return ifaces
}

// familyNames returns the names of the families in fams, for logs.
func familyNames(fams netutil.FamilySet) []string {
	var names []string
	for _, fam := range []netutil.Family{netutil.FamilyV4, netutil.FamilyV6} {
		if fams.Has(fam) {
			names = append(names, fam.String())
		}
	}
	return names
}

// openSenderFunc opens the sender of the fake packets of fam, as
// inject.Open does.
type openSenderFunc func(fam netutil.Family, opts inject.Options) (inject.Sender, error)

// senderOptionsFunc returns the options of the sender of the fake packets
// that leave through rt, as fakeSenderOptions does.
type senderOptionsFunc func(
	logger zerolog.Logger,
	cfg *config.Config,
	rt *route.Egress,
) inject.Options

// openFakeSenders opens, with open, the senders of the fake packets of
// the families that startup has an egress for, and returns why fake
// packets are off for IPv6, as fakesOffV6 does. It fails if the sender of
// startup's required family does not open: IPv4, or IPv6 on an IPv6-only
// network. When the IPv6 sender of a network with IPv4 does not open, a
// warning is logged and IPv6 has no sender. Each sender gets the options
// that options returns for the egress of its family.
func openFakeSenders(
	logger zerolog.Logger,
	cfg *config.Config,
	startup startupNet,
	open openSenderFunc,
	options senderOptionsFunc,
) (senders desync.Senders, fakesV6 error, err error) {
	if startup.V4 != nil {
		v4, openErr := open(netutil.FamilyV4, options(logger, cfg, startup.V4))
		if openErr != nil {
			return desync.Senders{}, nil, fakeSenderError(openErr)
		}
		senders.V4 = v4
	}
	if startup.V6 == nil {
		return senders, fakesOffV6(startup, nil), nil
	}

	v6, err := open(netutil.FamilyV6, options(logger, cfg, startup.V6))
	if err != nil {
		if startup.requiredFamily() == netutil.FamilyV6 {
			return desync.Senders{}, nil, fakeSenderError(err)
		}
		logger.Warn().
			Err(err).
			Msg("failed to open the IPv6 fake packet sender; " +
				"fake packets are off for IPv6")
		return senders, fakesOffV6(startup, err), nil
	}
	senders.V6 = v6
	return senders, nil, nil
}

// fakesOffV4 returns why fake packets are off for IPv4, or nil when they
// are sent to IPv4 servers: they are off on an IPv6-only network only, as
// IPv4 has no egress there.
func fakesOffV4(startup startupNet) error {
	if startup.Kind != netIPv6Only {
		return nil
	}
	return &desync.FakesOffError{
		Family: netutil.FamilyV4,
		Kind:   desync.FakesOffIPv4Unavailable,
		Reason: "no IPv4 route (IPv6-only network)",
	}
}

// fakesOffV6 returns why fake packets are off for IPv6, or nil when they
// are sent to IPv6 servers: when startup has an IPv6 egress and the IPv6
// sender opened. senderErr is why the IPv6 sender did not open, or nil.
//
// The answer holds for the whole run, in every mode. In TUN mode the
// system network may still refuse IPv6 at runtime, when it cannot
// forward it; no IPv6 connection then reaches the desyncers, so there is
// nothing for the gate to turn off.
func fakesOffV6(startup startupNet, senderErr error) error {
	off := func(kind, reason string) error {
		return &desync.FakesOffError{Family: netutil.FamilyV6, Kind: kind, Reason: reason}
	}
	switch {
	case startup.V6 == nil && startup.IPv6Off == ipv6OffNoRoute:
		return off(desync.FakesOffIPv6Disabled, "no usable IPv6 route was found")
	case startup.V6 == nil:
		return off(desync.FakesOffIPv6Disabled, "IPv6 is not enabled")
	case senderErr != nil:
		return off(
			desync.FakesOffIPv6NoSender,
			"the IPv6 sender did not open: "+senderErr.Error(),
		)
	default:
		return nil
	}
}

// fakeSenderOptions returns the options of the raw sockets of rt's family
// that fake packets leave through. In TUN mode they are pinned to rt, the
// egress of that family, like the dialed connections, so that the TUN's
// routes cannot carry the fakes into the TUN. The proxy modes leave the
// route to the kernel. What fails without failing the open is logged to
// logger.
func fakeSenderOptions(
	logger zerolog.Logger,
	cfg *config.Config,
	rt *route.Egress,
) inject.Options {
	if cfg.App.Mode != config.AppModeTUN {
		return inject.Options{Logger: logger}
	}
	return inject.Options{
		Control: netconfig.EgressControl(rt, cfg.App.FreebsdFIB),
		Logger:  logger,
	}
}

// fakesPinning describes where fakeSenderOptions pins fake packets on goos,
// for the startup log: an interface name, "fib N" on FreeBSD, or "none"
// when the kernel routes them.
func fakesPinning(goos string, cfg *config.Config, rt *route.Egress) string {
	if cfg.App.Mode != config.AppModeTUN || rt == nil {
		return "none"
	}
	if goos == "freebsd" {
		return fmt.Sprintf("fib %d", cfg.App.FreebsdFIB)
	}
	return rt.Iface.Name
}

// fakesPinningV6 describes, as fakesPinning does, where IPv6 fake packets
// are pinned on goos when they leave through rt6, the IPv6 egress, and rt
// is the IPv4 one. ok is false when IPv6 fake packets are off, as
// fakesOffV6 says, or are pinned like the IPv4 ones, so the startup log
// shows the IPv4 pinning alone.
func fakesPinningV6(
	goos string,
	cfg *config.Config,
	rt, rt6 *route.Egress,
	fakesOffV6 error,
) (pinned string, ok bool) {
	if fakesOffV6 != nil || rt6 == nil {
		return "", false
	}
	pinned = fakesPinning(goos, cfg, rt6)
	return pinned, pinned != fakesPinning(goos, cfg, rt)
}

// logFakePackets logs the startup line of fake packets on goos: whether
// they are on for each family, as fakesOffV4 and fakesOffV6 say, and where
// they are pinned. rt and rt6 are the IPv4 and IPv6 egresses, nil when the
// family has none. Without an IPv4 egress, the pinning shown is the IPv6
// one.
func logFakePackets(
	logger zerolog.Logger,
	goos string,
	cfg *config.Config,
	rt, rt6 *route.Egress,
	fakesV4, fakesV6 error,
) {
	if rt == nil {
		logger.Info().
			Str("v4", fakesState(fakesV4)).
			Str("v6", fakesState(fakesV6)).
			Str("pinned", fakesPinning(goos, cfg, rt6)).
			Msg("fake packets")
		return
	}
	event := logger.Info().
		Str("v4", fakesState(fakesV4)).
		Str("v6", fakesState(fakesV6)).
		Str("pinned", fakesPinning(goos, cfg, rt))
	if pinnedV6, ok := fakesPinningV6(goos, cfg, rt, rt6, fakesV6); ok {
		event = event.Str("pinned-v6", pinnedV6)
	}
	event.Msg("fake packets")
}

// fakesState describes fakesOff, the reason fake packets are off for a
// family, for the startup log: "on" when it is nil.
func fakesState(fakesOff error) string {
	if fakesOff == nil {
		return "on"
	}
	var off *desync.FakesOffError
	if errors.As(fakesOff, &off) {
		return "off: " + off.Reason
	}
	return "off: " + fakesOff.Error()
}

// fakeSenderError explains err, a failure to open the sender of fake
// packets, with what the user can do about missing privileges.
func fakeSenderError(err error) error {
	if errors.Is(err, inject.ErrNeedsRoot) {
		return fmt.Errorf(
			"fake packet sender: %w; run as root, or set tls.fake-preflight, "+
				"tls.fake-stutter and udp.fake-preflight to 0, globally and in "+
				"every [[rules]] entry that sets them",
			err,
		)
	}
	return fmt.Errorf("fake packet sender: %w", err)
}
