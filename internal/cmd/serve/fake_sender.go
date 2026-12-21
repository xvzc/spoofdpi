package serve

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"runtime"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/desync"
	"github.com/xvzc/spoofdpi/internal/logging"
	"github.com/xvzc/spoofdpi/internal/netconfig/sockpin"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/packetio/capture"
	"github.com/xvzc/spoofdpi/internal/packetio/inject"
	pktintercept "github.com/xvzc/spoofdpi/internal/packetio/intercept"
	"github.com/xvzc/spoofdpi/internal/sysnet/egress"
)

// stackOpeners open the senders that prepareNetwork opens, and the
// captures that setupNetworkStack starts. Tests replace them to fake the
// host.
type stackOpeners struct {
	sender openSenderFunc
	// capture opens a capture handle on an interface for a stack's sniffer.
	capture openCaptureFunc
}

var osStackOpeners = stackOpeners{
	sender:  inject.Open,
	capture: openLiveCapture,
}

// liveCapture is a capture handle that either stack's sniffer can start
// on, as capture.Live is.
type liveCapture interface {
	desync.SynAckCapture
	desync.UDPCapture
}

// openCaptureFunc opens a capture handle on iface, as openLiveCapture
// does.
type openCaptureFunc func(iface *net.Interface) (liveCapture, error)

// openLiveCapture opens a capture.Live on iface.
func openLiveCapture(iface *net.Interface) (liveCapture, error) {
	l, err := capture.OpenLive(iface)
	if err != nil {
		// A nil *capture.Live in the interface would not be nil.
		return nil, err
	}
	return l, nil
}

// setupNetworkStack sets up the stacks of the fake packets that cfg
// sends, if it sends any, with the senders that startup opened: it starts
// their captures, opened with open, on the egresses of those senders. The
// stacks share one hop estimator, their Hops. fakesV4 and fakesV6 say why
// fake packets are off for IPv4 and IPv6, or are nil when they are sent to
// servers of that family; they are meaningful only when a stack is
// returned. A family is off when it has no sender (see openFakeSenders),
// or when either stack does not capture its packets: no capture failure is
// fatal.
func setupNetworkStack(
	ctx context.Context,
	logger zerolog.Logger,
	startup startupNet,
	open openCaptureFunc,
	cfg *config.Config,
) (
	tcpStack *desync.TCPStack,
	udpStack *desync.UDPStack,
	fakesV4 error,
	fakesV6 error,
) {
	if !cfg.NeedsNetworkStack() {
		return
	}

	runID, _ := logging.TraceIDFromContext(ctx)
	hops := desync.NewHopEstimator()
	senders := startup.Senders
	ifaces := egressIfaces(startup)

	logger.Info().Msg("network info")
	for _, e := range ifaces {
		logger.Info().
			Str("name", e.Iface.Name).
			Strs("families", familyNames(e.Fams)).
			Msg(" interface")
	}

	// A family that either stack does not capture is off for both, so
	// that fake packets never go out with a hop count or sequence numbers
	// that were not learned. A capture of both families on one interface
	// that fails to start falls back to IPv4 alone.
	captureOff := map[netutil.Family]error{}
	if cfg.NeedsTCPStack() {
		tcpStack = desync.NewTCPStack(runID, logger, senders, hops)
		captureEgresses(logger, "tcp", ifaces, open, captureOff,
			func(e desync.EgressIface, live liveCapture) (netutil.FamilySet, error) {
				return tcpStack.Capture(e, live)
			},
		)
	}
	if cfg.NeedsUDPStack() {
		udpStack = desync.NewUDPStack(runID, logger, senders, hops)
		captureEgresses(logger, "udp", ifaces, open, captureOff,
			func(e desync.EgressIface, live liveCapture) (netutil.FamilySet, error) {
				return udpStack.Capture(e, live)
			},
		)
	}

	// A family without a sender is not captured either, so the reason
	// that says so comes first.
	fakesV4 = cmp.Or(startup.FakesOffV4, captureOff[netutil.FamilyV4])
	fakesV6 = cmp.Or(startup.FakesOffV6, captureOff[netutil.FamilyV6])
	return
}

// captureEgresses opens, with open, a capture handle on each of ifaces,
// and starts on it, with start, the sniffer of a stack, as
// desync.TCPStack.Capture does. No failure is fatal: the families of an
// interface whose handle does not open or start, wholly or in part, are
// logged as an error, under the name stack, and off records why fake
// packets are off for each of them, unless it already holds a reason for
// that family.
func captureEgresses(
	logger zerolog.Logger,
	stack string,
	ifaces []desync.EgressIface,
	open openCaptureFunc,
	off map[netutil.Family]error,
	start func(e desync.EgressIface, live liveCapture) (netutil.FamilySet, error),
) {
	for _, e := range ifaces {
		var captured netutil.FamilySet
		live, err := open(&e.Iface)
		if err == nil {
			captured, err = start(e, live)
		}
		if err == nil {
			continue
		}
		lost := e.Fams &^ captured
		logger.Error().
			Str("stack", stack).
			Str("interface", e.Iface.Name).
			Strs("families", familyNames(lost)).
			Err(err).
			Msg("failed to capture packets; fake packets are off for these families")
		for _, fam := range []netutil.Family{netutil.FamilyV4, netutil.FamilyV6} {
			if lost.Has(fam) && off[fam] == nil {
				off[fam] = fmt.Errorf("capture failed on %s: %w", e.Iface.Name, err)
			}
		}
	}
}

// egressIfaces returns the interfaces that the packets of the network
// stack are captured on: the one of each egress in startup whose sender
// startup opened, with the families that leave through it. Both families
// share an entry when they leave through the same interface, so that it
// gets one capture handle.
func egressIfaces(startup startupNet) []desync.EgressIface {
	var ifaces []desync.EgressIface
	add := func(rt *egress.Egress, sender inject.Sender, fam netutil.Family) {
		if rt == nil || sender == nil {
			return
		}
		for i := range ifaces {
			if ifaces[i].Iface.Index == rt.Iface.Index {
				ifaces[i].Fams |= netutil.NewFamilySet(fam)
				return
			}
		}
		ifaces = append(ifaces, desync.EgressIface{
			Iface: rt.Iface,
			Fams:  netutil.NewFamilySet(fam),
		})
	}
	add(startup.V4, startup.Senders.V4, netutil.FamilyV4)
	add(startup.V6, startup.Senders.V6, netutil.FamilyV6)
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
	rt *egress.Egress,
) inject.Options

// openFakeSenders opens, with open, the senders of the fake packets of
// the families that cfg uses and that have an egress in n, each with the
// options that options returns for its egress, and records in n why fake
// packets are off for each other family. A family in use without a sender
// gets one warning, and its connections go on without fake packets;
// senders bind at startup, so only a restart turns them on. The one fatal
// failure is a sender that needs root (inject.ErrNeedsRoot): no sender
// opens without it, so openFakeSenders closes those it opened and returns
// the error, which names the remedy.
func openFakeSenders(
	logger zerolog.Logger,
	n *startupNet,
	open openSenderFunc,
	options senderOptionsFunc,
	cfg *config.Config,
) error {
	inUse := cfg.IPFamiliesInUse()
	var needsRoot error
	openFamily := func(
		fam netutil.Family,
		family config.IPFamily,
		rt *egress.Egress,
	) (inject.Sender, error) {
		var off error
		switch {
		case !inUse.Has(family):
			return nil, fmt.Errorf("%s is not in ip-families", fam)
		case rt != nil:
			sender, err := open(fam, options(logger, cfg, rt))
			if err == nil {
				return sender, nil
			}
			off = fakeSenderError(err, cfg.App.Mode)
			if errors.Is(err, inject.ErrNeedsRoot) {
				needsRoot = off
				return nil, off
			}
		case fam == netutil.FamilyV4 && n.Kind == netIPv6Only:
			off = errors.New("no IPv4 route (IPv6-only network)")
		default:
			off = errors.New("no usable IPv6 route was found")
			if fam == netutil.FamilyV4 {
				off = errors.New("no usable IPv4 route was found")
			}
		}
		// In intercept mode, the senders also send the pieces of each
		// Client Hello: without one, the family is not desynchronized.
		msg := "fake packets are disabled for this family; " +
			"restart spoofdpi to enable them"
		if cfg.App.Mode == config.AppModeIntercept {
			msg = "connections of this family are not desynchronized; " +
				"restart spoofdpi to desynchronize them"
		}
		logger.Warn().
			Str("family", fam.String()).
			Err(off).
			Msg(msg)
		return nil, off
	}
	n.Senders.V4, n.FakesOffV4 = openFamily(netutil.FamilyV4, config.IPFamilyIPv4, n.V4)
	if needsRoot == nil {
		n.Senders.V6, n.FakesOffV6 = openFamily(netutil.FamilyV6, config.IPFamilyIPv6, n.V6)
	}
	if needsRoot != nil {
		closeSenders(n.Senders)
		n.Senders = inject.Senders{}
		return needsRoot
	}
	return nil
}

// closeSenders closes the senders that are open in senders, for a startup
// that fails after it opened them.
func closeSenders(senders inject.Senders) {
	for _, s := range []inject.Sender{senders.V4, senders.V6} {
		if s != nil {
			_ = s.Close()
		}
	}
}

// fakeSenderOptions returns the options of the raw sockets of rt's family
// that fake packets leave through. In TUN mode they are pinned to rt, the
// egress of that family, like the dialed connections, so that the TUN's
// routes cannot carry the fakes into the TUN. In intercept mode they are
// marked with sockpin.Fwmark, so that the Interceptor lets the packets
// spoofdpi sends pass, and the kernel routes them. The proxy modes leave
// the route to the kernel. Every mode sets IfIndex to rt's interface, which
// Windows tags the packets with. What fails without failing the open is logged to
// logger.
func fakeSenderOptions(
	logger zerolog.Logger,
	cfg *config.Config,
	rt *egress.Egress,
) inject.Options {
	switch cfg.App.Mode {
	case config.AppModeTUN:
		return inject.Options{
			Control: sockpin.Control(rt, cfg.App.FreebsdFIB),
			IfIndex: rt.Iface.Index,
			Logger:  logger,
		}
	case config.AppModeIntercept:
		return inject.Options{
			Control: pktintercept.SenderControl(sockpin.Fwmark),
			IfIndex: rt.Iface.Index,
			Logger:  logger,
		}
	default:
		return inject.Options{IfIndex: rt.Iface.Index, Logger: logger}
	}
}

// fakesPinning describes where fakeSenderOptions pins fake packets on goos,
// for the startup log: an interface name, "fib N" on FreeBSD, or "none"
// when the kernel routes them.
func fakesPinning(goos string, cfg *config.Config, rt *egress.Egress) string {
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
	rt, rt6 *egress.Egress,
	fakesOffV6 error,
) (pinned string, ok bool) {
	if fakesOffV6 != nil || rt6 == nil {
		return "", false
	}
	pinned = fakesPinning(goos, cfg, rt6)
	return pinned, pinned != fakesPinning(goos, cfg, rt)
}

// logFakePackets logs the startup line of fake packets on goos: whether
// they are on for each family, as fakesV4 and fakesV6 say, and where
// they are pinned. rt and rt6 are the IPv4 and IPv6 egresses, nil when the
// family has none. When IPv4 fake packets are off, the pinning shown is the
// IPv6 one.
func logFakePackets(
	logger zerolog.Logger,
	goos string,
	cfg *config.Config,
	rt, rt6 *egress.Egress,
	fakesV4, fakesV6 error,
) {
	if rt == nil || fakesV4 != nil {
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
	return "off: " + fakesOff.Error()
}

// runAsPrivileged tells the user how to run spoofdpi with the privileges
// fake packets need.
var runAsPrivileged = func() string {
	if runtime.GOOS == "windows" {
		return "run spoofdpi as Administrator"
	}
	return "run as root"
}()

// fakeSenderError explains err, a failure to open the sender of fake
// packets in mode, with what the user can do about missing privileges.
// Intercept mode sends every packet of a desynchronized Client Hello
// through the senders, so turning fake packets off does not help there.
func fakeSenderError(err error, mode config.AppModeType) error {
	if errors.Is(err, inject.ErrNeedsRoot) && mode == config.AppModeIntercept {
		return fmt.Errorf("fake packet sender: %w; "+runAsPrivileged, err)
	}
	if errors.Is(err, inject.ErrNeedsRoot) {
		return fmt.Errorf(
			"fake packet sender: %w; "+runAsPrivileged+", or set desync.tls-fake-preflight, "+
				"desync.tls-fake-stutter, desync.udp-fake-preflight and "+
				"desync.quic-fake-preflight to 0, globally and in every "+
				"[[desync.rules]] entry that sets them",
			err,
		)
	}
	return fmt.Errorf("fake packet sender: %w", err)
}
