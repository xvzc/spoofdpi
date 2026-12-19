package serve

import (
	"cmp"
	"context"
	"errors"
	"fmt"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/desync"
	"github.com/xvzc/spoofdpi/internal/logging"
	"github.com/xvzc/spoofdpi/internal/netconfig"
	"github.com/xvzc/spoofdpi/internal/netutil"
	pktintercept "github.com/xvzc/spoofdpi/internal/packetio/intercept"
)

// setupInterceptStack sets up the TCP stack of intercept mode, with the
// senders that startup opened. Its sniffer learns from the SYN/ACKs that q
// takes off their path, so it opens no capture handle, and only when cfg
// can send fake TCP packets. Intercept mode has no UDP path, so it has no
// UDP stack. The stack is returned even without fake packets, as the
// desyncer sends the pieces of each Client Hello through its writer.
// fakesV4 and fakesV6 say why fake packets are off for IPv4 and IPv6, or
// are nil when they are sent to servers of that family.
func setupInterceptStack(
	ctx context.Context,
	logger zerolog.Logger,
	startup startupNet,
	q desync.SynAckCapture,
	cfg *config.Config,
) (tcpStack *desync.TCPStack, fakesV4, fakesV6 error) {
	runID, _ := logging.TraceIDFromContext(ctx)
	tcpStack = desync.NewTCPStack(
		runID,
		logger,
		startup.Senders,
		desync.NewHopEstimator(),
	)
	fakesV4, fakesV6 = startup.FakesOffV4, startup.FakesOffV6
	if !cfg.NeedsTCPStack() {
		return tcpStack, fakesV4, fakesV6
	}

	var fams netutil.FamilySet
	if startup.Senders.V4 != nil {
		fams |= netutil.NewFamilySet(netutil.FamilyV4)
	}
	if startup.Senders.V6 != nil {
		fams |= netutil.NewFamilySet(netutil.FamilyV6)
	}
	captured, err := tcpStack.Capture(desync.EgressIface{Fams: fams}, q)
	if err != nil {
		lost := fams &^ captured
		logger.Error().
			Strs("families", familyNames(lost)).
			Err(err).
			Msg("failed to capture packets; fake packets are off for these families")
		off := fmt.Errorf("capture failed: %w", err)
		if lost.Has(netutil.FamilyV4) {
			fakesV4 = cmp.Or(fakesV4, off)
		}
		if lost.Has(netutil.FamilyV6) {
			fakesV6 = cmp.Or(fakesV6, off)
		}
	}
	return tcpStack, fakesV4, fakesV6
}

// interceptStartError explains err, a failure to start the intercept
// proxy, with what the user can do about it. Other errors are returned as
// they are.
func interceptStartError(err error) error {
	switch {
	case errors.Is(err, pktintercept.ErrNeedsRoot):
		return fmt.Errorf("%w; "+runAsPrivileged, err)
	case errors.Is(err, pktintercept.ErrBusy):
		return fmt.Errorf(
			"%w; stop the other process that intercepts packets, "+
				"such as another spoofdpi in intercept mode",
			err,
		)
	case errors.Is(err, pktintercept.ErrUnsupported):
		return fmt.Errorf(
			"%w; use http, socks5 or tun mode (--app-mode, or 'mode' in [app])",
			err,
		)
	default:
		return err
	}
}

// noNetworkConfig is the network configurator of intercept mode, which has
// nothing to configure: the Interceptor installs its nftables table when
// the proxy starts, and the kernel removes it with the Interceptor's
// netlink socket.
type noNetworkConfig struct{}

// BuildJobs returns no jobs.
func (noNetworkConfig) BuildJobs(context.Context) ([]netconfig.NetworkJob, error) {
	return nil, nil
}

// CheckLeftoversAfterReset does nothing, as there is nothing to leave.
func (noNetworkConfig) CheckLeftoversAfterReset(zerolog.Logger) {}
