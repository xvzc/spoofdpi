package serve

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"sync"
	"syscall"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/desync"
	"github.com/xvzc/spoofdpi/internal/dns"
	"github.com/xvzc/spoofdpi/internal/ipv6/nat64"
	"github.com/xvzc/spoofdpi/internal/logging"
	"github.com/xvzc/spoofdpi/internal/netconfig"
	"github.com/xvzc/spoofdpi/internal/netconfig/sockpin"
	"github.com/xvzc/spoofdpi/internal/netconfig/sysproxy"
	"github.com/xvzc/spoofdpi/internal/netconfig/tunroute"
	pktintercept "github.com/xvzc/spoofdpi/internal/packetio/intercept"
	"github.com/xvzc/spoofdpi/internal/proxy"
	"github.com/xvzc/spoofdpi/internal/proxy/http"
	"github.com/xvzc/spoofdpi/internal/proxy/intercept"
	"github.com/xvzc/spoofdpi/internal/proxy/socks5"
	"github.com/xvzc/spoofdpi/internal/proxy/tun"
)

func runApp(
	mainctx context.Context,
	info BuildInfo,
	configDir string,
	cfg *config.Config,
) (err error) {
	// The run ID is the trace ID of every log that belongs to no connection.
	// Connections start from their own root context, so they keep their own.
	appctx, cancel := signal.NotifyContext(
		logging.ContextWithTraceID(mainctx, logging.NewTraceID()),
		syscall.SIGINT, syscall.SIGTERM, syscall.SIGQUIT, syscall.SIGHUP,
	)
	defer cancel()
	// Once shutdown starts, a second signal gets its default behavior and
	// ends the process at once.
	context.AfterFunc(appctx, cancel)

	var writer io.Writer
	if !cfg.App.NoTUI {
		if err := startTUI(cancel); err != nil {
			return fmt.Errorf("failed to start tui: %w", err)
		}
		writer = TUIWriter{}
	} else {
		writer = os.Stdout
	}

	logging.SetGlobalLogger(appctx, cfg.App.LogLevel, writer)
	logger := log.Logger.With().Ctx(appctx).Logger()

	// In TUI mode the alt-screen has already been claimed by startTUI.
	// Letting a setup error bubble up via `return err` would land in
	// main's fmt.Println + os.Exit(1) path, which tears down the alt
	// screen before the user can read what went wrong.
	//
	// Catch the error here instead: log it through the configured logger
	// so it shows up in the TUI, park on appctx until the user dismisses
	// with Ctrl+C, and clear `err` so main exits cleanly.
	//
	// Headless mode keeps the original behavior — the error propagates
	// to main, which prints "application failed to start" to stderr and
	// exits with status 1.
	defer func() {
		if err == nil || cfg.App.NoTUI {
			return
		}
		logger.Error().Err(err).Msg("application failed to start")
		<-appctx.Done()
		err = nil
	}()

	logger.Info().Str("version", info.Version).Msg("spoofdpi")
	// When no file is found, config.Load adds a warning to config.WarnMsgs
	// instead.
	if configDir != "" {
		logger.Info().
			Str("dir", configDir).
			Msgf("loaded config file")
	}

	for _, m := range config.WarnMsgs {
		logger.Warn().Msg(m)
	}

	logger.Info().Str("mode", cfg.App.Mode.String()).Msgf("app")

	// Clean up what a run that crashed left behind before createProxy
	// discovers the routes, so its routes do not obscure the real default
	// route, and before the TUN's table and rule prefs are chosen. Only what
	// spoofdpi tagged is removed; anything else is left with a warning.
	netconfig.WarnLegacyStateFiles(logger)
	tunroute.CleanLeftovers(
		logger,
		tunroute.CleanupOptions{FreeBSDFIB: cfg.App.FreebsdFIB},
	)
	sysproxy.CleanLeftovers(logger)

	// The safe-sni search connects out directly, so it runs before this run
	// sets up the proxy or the network that its traffic must not go through.
	if err := pickSafeSNI(appctx, logger, cfg, findSafeSNI); err != nil {
		// A signal during the search ends the run before anything started.
		if errors.Is(err, context.Canceled) && appctx.Err() != nil {
			return nil
		}
		return err
	}

	srv, netConfig, err := createProxy(appctx, logger, cfg)
	if err != nil {
		return fmt.Errorf("create server: %w", err)
	}
	showStartedConns(srv.StartedConns)

	logger.Info().Msg("tls info")
	logger.Info().
		Str("split", cfg.Desync.TLSSplit.String()).
		Bool("split-disorder", cfg.Desync.TLSSplitDisorder).
		Msg(" split")

	logger.Info().
		Uint8("preflight", uint8(cfg.Desync.TLSFakePreflight)).
		Uint8("stutter", uint8(cfg.Desync.TLSFakeStutter)).
		Int64("seq-offset", cfg.Desync.TLSFakeSeqOffset).
		Int64("ack-offset", cfg.Desync.TLSFakeAckOffset).
		Bool("bad-md5sig", cfg.Desync.TLSFakeBadMD5Sig).
		Str("syn-ack-timeout", fmt.Sprintf("%dms", cfg.Desync.TLSSynAckTimeout.Milliseconds())).
		Msg(" fake")

	// Intercept mode uses no resolver: the applications look names up.
	if cfg.DNS.Timeout > 0 && cfg.App.Mode != config.AppModeIntercept {
		logger.Info().
			Str("value", fmt.Sprintf("%dms", cfg.DNS.Timeout.Milliseconds())).
			Msgf("dns connection timeout")
	}
	if cfg.Conn.TCPTimeout > 0 {
		logger.Info().
			Str("value", fmt.Sprintf("%dms", cfg.Conn.TCPTimeout.Milliseconds())).
			Msgf("tcp connection timeout")
	}
	if cfg.Conn.UDPIdleTimeout > 0 {
		logger.Info().
			Str("value", fmt.Sprintf("%dms", cfg.Conn.UDPIdleTimeout.Milliseconds())).
			Msgf("udp idle timeout")
	}

	// The server runs until stopServer, which shutdown calls only after the
	// network is restored, so its context does not end with appctx.
	serveCtx, stopServer := context.WithCancel(context.WithoutCancel(appctx))
	defer stopServer()
	if err := srv.Start(serveCtx); err != nil {
		return fmt.Errorf("start: %w", interceptStartError(err))
	}
	// shutdownCtx ends once the start of shutdown is logged, so the log
	// comes before the ones of restoring the network and stopping the server.
	// Shutdown begins on a signal, or when the server stops on its own.
	shutdownCtx, endShutdownCtx := context.WithCancel(context.WithoutCancel(appctx))
	beginShutdown := sync.OnceFunc(func() {
		logger.Info().Msg("shutting down")
		endShutdownCtx()
	})
	context.AfterFunc(appctx, beginShutdown)
	if cfg.App.AutoConfigureNetwork {
		var applied []netconfig.NetworkJob
		jobs, acErr := netConfig.BuildJobs(appctx)
		if acErr != nil {
			acErr = fmt.Errorf("set system network config: %w", acErr)
		} else if applied, acErr = netconfig.ApplyJobs(logger, jobs); acErr != nil {
			acErr = fmt.Errorf("apply network config: %w", acErr)
		}
		switch {
		case acErr == nil:
			// Restore the network config as soon as shutdown starts, and
			// only then shut the server down: closing a TUN device removes
			// its routes, which would make their reset commands fail.
			restore := shutdownAfter(shutdownCtx, stopServer, func() {
				netconfig.ResetJobs(logger, applied)
				netConfig.CheckLeftoversAfterReset(logger)
			})
			defer restore()
		case networkConfigFatal(cfg.App.Mode):
			// ApplyJobs rolled back its own jobs, so there is nothing to
			// reset. Only the server is stopped.
			beginShutdown()
			stopServer()
			if sErr := srv.Wait(); sErr != nil {
				logger.Error().Err(sErr).Msg("failed to stop server")
			}
			return acErr
		default:
			// Non-fatal: server is running, just couldn't auto-set
			// system proxy. Log and continue rather than tearing down.
			logger.Error().Err(acErr).Msg("failed to configure system network")
			context.AfterFunc(shutdownCtx, stopServer)
		}
	} else {
		// Without network jobs, the server stops as soon as shutdown starts.
		context.AfterFunc(shutdownCtx, stopServer)
	}

	// the livetest command waits for this message to know that spoofdpi is ready
	// (internal/cmd/livetest/case.go), so it comes after the network jobs: TUN
	// mode has no traffic before its routes exist.
	logger.Info().Msgf("server started on %s", srv.Addr())

	// Deferred last, so it runs first: before the network is restored.
	defer beginShutdown()
	return srv.Wait()
}

// appProxy is the server of one app mode, which handles the traffic that
// reaches spoofdpi.
//
// It is declared here, where it is used, rather than next to the
// implementations: cmd is its only user, and createProxy picks one of four
// implementations by mode. The constructors return their concrete types, so
// tests use them without type assertions. Move it to the package of the
// implementations if more users need it.
type appProxy interface {
	// Start acquires what the proxy needs to handle traffic, such as the
	// listening socket or the TUN device and its network stack, and starts
	// handling it in the background. On an error it releases what it
	// acquired. The proxy handles traffic until ctx is cancelled. It then
	// stops taking new connections, waits at most
	// proxy.ShutdownSafetyTimeout for open ones to end, and releases what
	// Start acquired.
	Start(ctx context.Context) error

	// Wait blocks until the shutdown that follows the end of Start's ctx has
	// finished, and returns nil on a normal stop. It returns at once if
	// Start was not called or failed.
	Wait() error

	// Addr returns the network address or interface name the proxy is bound
	// to.
	Addr() string

	// StartedConns returns how many connections the proxy has started
	// handling, including those that have ended: each accepted client conn
	// of the HTTP and SOCKS5 proxies, which counts an HTTP keep-alive conn
	// and a SOCKS5 UDP ASSOCIATE once, and each TCP conn and UDP flow of the
	// TUN device, and each Client Hello the intercept proxy desynchronizes.
	// It only grows.
	StartedConns() uint64
}

// networkConfigurator is how the app configures the network for its mode,
// once the proxy has started.
//
// It is declared here, where it is used, as appProxy is: createProxy picks
// tunroute.TUN for the TUN server, sysproxy.Proxy for the HTTP
// and SOCKS5 proxies, and noNetworkConfig for the intercept proxy.
type networkConfigurator interface {
	// BuildJobs builds the jobs that configure the network for the proxy,
	// for ApplyJobs. It works only after the proxy's Start. The HTTP and
	// SOCKS5 proxies have jobs only on darwin and Windows, where it also
	// starts the PAC server the system proxy points at, which shuts down
	// when ctx is cancelled; elsewhere it returns none. The TUN server has
	// jobs on every platform. The intercept proxy has none.
	BuildJobs(ctx context.Context) ([]netconfig.NetworkJob, error)

	// CheckLeftoversAfterReset warns about the network configuration of
	// this run that ResetJobs left in place.
	CheckLeftoversAfterReset(logger zerolog.Logger)
}

var (
	_ networkConfigurator = (*tunroute.TUN)(nil)
	_ networkConfigurator = (*sysproxy.Proxy)(nil)
	_ networkConfigurator = noNetworkConfig{}
	_ tunroute.Device     = (*tun.Proxy)(nil)
	_ proxy.NameResolver  = (*dns.Client)(nil)
)

// networkConfigFatal tells whether a failure to set up the network config
// of mode must end the run. The TUN server has no traffic without its
// routes, while the HTTP and SOCKS5 proxies still work when only the system
// proxy fails. The intercept proxy has no network config to fail.
func networkConfigFatal(mode config.AppModeType) bool {
	return mode == config.AppModeTUN
}

// tunOptions returns what TUN mode routes into the TUN with cfg on the
// network that startup found. It follows the global ip-families alone, as
// TUN mode ignores the rules' ip-families: a family is routed into the TUN
// when it is in the global ip-families and startup found an egress for it.
// IPv6 also takes the NAT64 prefixes that discovery finds, wherever they
// lie, as the traffic to them is IPv6 traffic. The prefixes are looked up
// only with auto-configure-network, which sets up their routes.
func tunOptions(
	logger zerolog.Logger,
	startup startupNet,
	discovery *nat64Discovery,
	cfg *config.Config,
) tunroute.Options {
	global := cfg.Conn.IPFamilies
	opts := tunroute.Options{FreeBSDFIB: cfg.App.FreebsdFIB}
	if global.Has(config.IPFamilyIPv4) {
		opts.Egress4 = startup.V4
	} else {
		opts.IPv4Excluded = startup.V4 != nil
	}
	if global.Has(config.IPFamilyIPv6) {
		opts.Egress6 = startup.V6
		opts.NAT64Prefixes = tunNAT64Prefixes(
			logger,
			startup.V6 != nil && cfg.App.AutoConfigureNetwork,
			discovery,
		)
	}
	return opts
}

func createProxy(
	appctx context.Context,
	logger zerolog.Logger,
	cfg *config.Config,
) (_ appProxy, _ networkConfigurator, err error) {
	// The NAT64 prefixes are looked up at most once: for the NAT64
	// translator on an IPv6-only network with IPv6 in use, and in TUN mode
	// for the routes of the IPv6 capture.
	discoverPrefixes := newNAT64Discovery(logger, func() []nat64.Prefix {
		return discoverNAT64(appctx, logger, nat64Lookup(logger))
	})
	startup, err := prepareNetwork(logger, osRouteFinder, osStackOpeners.sender, cfg)
	if err != nil {
		return nil, nil, err
	}
	defer func() {
		if err != nil {
			closeSenders(startup.Senders)
		}
	}()
	translator := newNAT64Translator(
		logger,
		startup,
		discoverPrefixes,
		cfg.IPFamiliesInUse(),
	)

	// --- Rules ---
	// The policy takes a snapshot of cfg, so it is built after pickSafeSNI
	// has set its final values.
	policy, err := proxy.NewPolicy(&cfg.RuntimeConfig, cfg.Rules, translator)
	if err != nil {
		return nil, nil, err
	}

	// --- DNS resolver ---
	resolver := dns.NewClient(logger, translator)
	// Intercept mode uses no resolver: the applications look names up.
	if cfg.App.Mode != config.AppModeIntercept {
		logDNSInfo(logger, cfg.Conn.IPFamilies, &cfg.DNS)
	}

	var (
		tcpStack         *desync.TCPStack
		udpStack         *desync.UDPStack
		fakesV4, fakesV6 error
		// q takes the packets of intercept mode off their path, and feeds
		// the sniffer of its TCP stack.
		q        *pktintercept.Interceptor
		logFakes = cfg.NeedsNetworkStack()
	)
	if cfg.App.Mode == config.AppModeIntercept {
		q = pktintercept.New(pktintercept.Options{
			Port:     pktintercept.DefaultPort,
			QueueNum: pktintercept.DefaultQueueNum,
			Mark:     sockpin.Fwmark,
			Logger:   logger,
		})
		tcpStack, fakesV4, fakesV6 = setupInterceptStack(appctx, logger, startup, q, cfg)
		// Intercept mode has no UDP path, so only TCP fake packets count.
		logFakes = cfg.NeedsTCPStack()
	} else {
		tcpStack, udpStack, fakesV4, fakesV6 = setupNetworkStack(
			appctx,
			logger,
			startup,
			osStackOpeners.capture,
			cfg,
		)
	}
	if logFakes {
		logFakePackets(logger, runtime.GOOS, cfg, startup.V4, startup.V6, fakesV4, fakesV6)
	}

	// A nil stack must leave the interfaces nil: a nil *HopEstimator stored in
	// a desync.HopRegistry would be non-nil and defeat the desyncers' nil
	// checks.
	var (
		tcpHops   desync.HopRegistry
		tcpWriter desync.TCPFakeWriter
		cursors   desync.TCPFlowCursorSource
		tcpCaps   desync.FakeCapability
		udpHops   desync.HopRegistry
		udpWriter desync.UDPFakeWriter
		udpCaps   desync.FakeCapability
	)
	fakeCaps := newRawPacketCapability(fakesV4, fakesV6)
	if tcpStack != nil {
		tcpHops, tcpWriter, cursors = tcpStack.Hops, tcpStack.Writer, tcpStack
		tcpCaps = fakeCaps
	}
	if udpStack != nil {
		udpHops, udpWriter = udpStack.Hops, udpStack.Writer
		udpCaps = fakeCaps
	}

	tlsDesyncer := desync.NewTLSDesyncer(
		logger,
		tcpWriter,
		tcpHops,
		cursors,
		tcpCaps,
	)
	tlsAlerts := proxy.NewTLSAlertWatcher()
	udpDesyncer := desync.NewUDPDesyncer(
		logger,
		udpWriter,
		udpHops,
		udpCaps,
	)

	hosts := &proxy.HostResolver{
		Policy:     policy,
		Names:      resolver,
		Translator: translator,
	}

	switch cfg.App.Mode {
	case config.AppModeHTTP:
		p := http.NewProxy(
			logger,
			http.NewHTTPHandler(
				logger,
				hosts,
				cfg.App.ListenAddr,
			),
			http.NewHTTPSHandler(
				logger,
				tlsDesyncer,
				tlsAlerts,
				hosts,
				cfg.App.ListenAddr,
			),
			cfg.App.ListenAddr,
			cfg.Conn.TCPTimeout,
		)
		return p, sysproxy.New(logger, "PROXY", cfg.App.ListenAddr), nil

	case config.AppModeSOCKS5:
		p := socks5.NewProxy(
			logger,
			socks5.NewConnectHandler(
				logger,
				tlsDesyncer,
				tlsAlerts,
				hosts,
				cfg.App.ListenAddr,
			),
			socks5.NewBindHandler(logger),
			socks5.NewUdpAssociateHandler(
				logger,
				udpDesyncer,
				hosts,
			),
			cfg.App.ListenAddr,
			cfg.Conn.TCPTimeout,
		)
		return p, sysproxy.New(logger, "SOCKS5", cfg.App.ListenAddr), nil

	case config.AppModeTUN:
		opts := tunOptions(logger, startup, discoverPrefixes, cfg)
		logTUNNotes(logger, startup, osRouteFinder.hasIPv6Egress(), cfg)
		// The TUN server comes first: the network config drives its IPv6
		// forwarding and builds its jobs from the name of its device.
		binder := sockpin.NewBinder(startup.V4, startup.V6, cfg.App.FreebsdFIB)
		p := tun.NewProxy(
			logger,
			tunroute.DeviceName,
			tun.NewTCPHandler(
				logger,
				tlsDesyncer,
				tlsAlerts,
				policy,
				binder.BindDialer,
			),
			tun.NewUDPHandler(
				logger,
				udpDesyncer,
				policy,
				binder.BindDialer,
			),
			opts.NAT64Prefixes,
		)
		netConfig, err := tunroute.New(logger, p, opts)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to create sysnet: %w", err)
		}
		return p, netConfig, nil

	case config.AppModeIntercept:
		// The desyncer's cursor source is tcpStack, which reads the store
		// that the proxy puts the cursor of each Client Hello into.
		p := intercept.NewProxy(
			logger,
			q,
			tlsDesyncer,
			policy,
			startup.Senders,
			tcpStack.Cursors,
		)
		return p, noNetworkConfig{}, nil

	default:
		return nil, nil, fmt.Errorf("unknown server mode: %s", cfg.App.Mode)
	}
}
