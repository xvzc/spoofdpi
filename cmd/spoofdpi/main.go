package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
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
	"github.com/xvzc/spoofdpi/internal/rule"
	"github.com/xvzc/spoofdpi/internal/server"
	"github.com/xvzc/spoofdpi/internal/server/http"
	"github.com/xvzc/spoofdpi/internal/server/socks5"
	"github.com/xvzc/spoofdpi/internal/server/tun"
	"github.com/xvzc/spoofdpi/internal/sysnet/route"
)

// Version and commit are set at build time.
var (
	version = "dev"
	commit  = "unknown"
	build   = "unknown"
)

func main() {
	selected := newCommandRegistry(runApp, os.Executable).selectCommand(os.Args)
	if err := selected.cmd.Run(context.Background(), selected.args); err != nil {
		if selected.runsServer {
			fmt.Println("application failed to start")
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "%s: %v\n", selected.cmd.Name, err)
		// An interrupted livetest or probe exits with the signal's status.
		var status interface{ ExitStatus() int }
		if errors.As(err, &status) {
			os.Exit(status.ExitStatus())
		}
		os.Exit(1)
	}
}

func runApp(mainctx context.Context, configDir string, cfg *config.Config) (err error) {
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

	logger.Info().Str("version", version).Msg("spoofdpi")
	// livetest reads this message, and the dir field, to report the config
	// file its baseline case loaded (internal/livetest/case.go). When no file
	// is found, config.Load adds a warning to config.WarnMsgs instead.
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
	netconfig.CleanLeftovers(
		logger,
		netconfig.CleanupOptions{FreeBSDFIB: cfg.App.FreebsdFIB},
	)
	netconfig.CleanSystemProxyLeftovers(logger)

	srv, netSetup, err := createProxy(appctx, logger, cfg)
	if err != nil {
		return fmt.Errorf("create server: %w", err)
	}
	showActiveConns(srv.ActiveConns)

	logger.Info().Msg("tls info")
	logger.Info().
		Str("split-mode", cfg.HTTPS.SplitMode.String()).
		Uint8("chunk-size", uint8(cfg.HTTPS.ChunkSize)).
		Bool("disorder", cfg.HTTPS.Disorder).
		Msg(" split")

	logger.Info().
		Uint8("preflight", uint8(cfg.HTTPS.FakePreflight)).
		Uint8("stutter", uint8(cfg.HTTPS.FakeStutter)).
		Int64("seq-offset", cfg.HTTPS.FakeSeqOffset).
		Int64("ack-offset", cfg.HTTPS.FakeAckOffset).
		Bool("bad-md5sig", cfg.HTTPS.FakeBadMD5Sig).
		Str("syn-ack-timeout", fmt.Sprintf("%dms", cfg.HTTPS.SynAckTimeout.Milliseconds())).
		Msg(" fake")

	if cfg.DNS.Timeout > 0 {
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
		return fmt.Errorf("start: %w", err)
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
		jobs, acErr := netSetup.jobs(appctx)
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
				netSetup.checkLeftovers(logger)
			})
			defer restore()
		case netSetup.fatal:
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

	// livetest waits for this message to know that spoofdpi is ready
	// (internal/livetest/case.go), so it comes after the network jobs: TUN
	// mode has no traffic before its routes exist.
	logger.Info().Msgf("server started on %s", srv.Addr())

	// Deferred last, so it runs first: before the network is restored.
	defer beginShutdown()
	return srv.Wait()
}

// proxy is the server of one app mode, which handles the traffic that
// reaches spoofdpi.
//
// It is declared here, where it is used, rather than next to the
// implementations: cmd is its only user, and createProxy picks one of three
// implementations by mode. The constructors return their concrete types, so
// tests use them without type assertions. Move it to the package of the
// implementations if more users need it.
type proxy interface {
	// Start acquires what the proxy needs to handle traffic, such as the
	// listening socket or the TUN device and its network stack, and starts
	// handling it in the background. On an error it releases what it
	// acquired. The proxy handles traffic until ctx is cancelled. It then
	// stops taking new connections, waits at most
	// server.ShutdownSafetyTimeout for open ones to end, and releases what
	// Start acquired.
	Start(ctx context.Context) error

	// Wait blocks until the shutdown that follows the end of Start's ctx has
	// finished, and returns nil on a normal stop. It returns at once if
	// Start was not called or failed.
	Wait() error

	// Addr returns the network address or interface name the proxy is bound
	// to.
	Addr() string

	// ActiveConns returns how many connections the proxy is handling now:
	// each accepted client conn of the HTTP and SOCKS5 proxies, which counts
	// an HTTP keep-alive conn and a SOCKS5 UDP ASSOCIATE once, and each TCP
	// conn and UDP flow of the TUN device.
	ActiveConns() int64
}

// networkSetup is how the app configures the network for its mode, once the
// proxy has started.
type networkSetup struct {
	// jobs builds the jobs that configure the network for the proxy, for
	// ApplyJobs. It works only after the proxy's Start. The HTTP and SOCKS5
	// proxies have jobs only on darwin, where it also starts the PAC server
	// the system proxy points at, which shuts down when ctx is cancelled;
	// elsewhere it returns none. The TUN server has jobs on every platform.
	jobs func(ctx context.Context) ([]netconfig.NetworkJob, error)

	// fatal tells whether a failure to set up the network config must end
	// the run. The TUN server has no traffic without its routes, while the
	// HTTP and SOCKS5 proxies still work when only the system proxy fails.
	fatal bool

	// checkLeftovers warns about the network configuration of this run that
	// ResetJobs left in place.
	checkLeftovers func(logger zerolog.Logger)
}

// systemProxyTarget is the proxy the system proxy names for the HTTP or SOCKS5
// mode, which listens on listenAddr.
func systemProxyTarget(mode config.AppModeType, listenAddr net.TCPAddr) string {
	scheme := "PROXY "
	if mode == config.AppModeSOCKS5 {
		scheme = "SOCKS5 "
	}
	return scheme + netconfig.PACProxyHostPort(listenAddr)
}

// systemProxySetup is the networkSetup of the HTTP and SOCKS5 modes, whose
// proxies the system proxy points at.
func systemProxySetup(
	logger zerolog.Logger,
	mode config.AppModeType,
	listenAddr net.TCPAddr,
) networkSetup {
	pacTarget := systemProxyTarget(mode, listenAddr)
	return networkSetup{
		jobs: func(ctx context.Context) ([]netconfig.NetworkJob, error) {
			return netconfig.SetupSystemProxy(ctx, logger, pacTarget)
		},
		checkLeftovers: netconfig.CheckSystemProxyLeftoversAfterReset,
	}
}

// tunSetup is the networkSetup of the TUN server, whose jobs route traffic
// into its device.
func tunSetup(srv *tun.TUNServer, netConfig *netconfig.NetworkConfig) networkSetup {
	return networkSetup{
		jobs: func(context.Context) ([]netconfig.NetworkJob, error) {
			tunName, err := srv.DeviceName()
			if err != nil {
				return nil, err
			}
			return netConfig.BuildJobs(tunName)
		},
		fatal:          true,
		checkLeftovers: netconfig.CheckLeftoversAfterReset,
	}
}

func createProxy(
	appctx context.Context,
	logger zerolog.Logger,
	cfg *config.Config,
) (proxy, networkSetup, error) {
	// Egress discovery may turn IPv6 off in cfg, so it runs before anything
	// reads the ipv6 option or the DNS record types.
	startup, err := discoverEgresses(logger, cfg, osRouteFinder)
	if err != nil {
		return nil, networkSetup{}, err
	}
	var defaultRoute, egress6 *route.Egress
	if startup.V4 != nil {
		defaultRoute = startup.V4
	}
	if startup.V6 != nil {
		egress6 = startup.V6
	}

	// The NAT64 prefixes are looked up at most once, on an IPv6-only
	// network for the translator, and in TUN mode with IPv6 capture.
	discoverPrefixes := newNAT64Discovery(logger, func() []nat64.Prefix {
		return discoverNAT64(appctx, logger, nat64Lookup(logger))
	})
	translator := newNAT64Translator(logger, startup.Kind, cfg, discoverPrefixes)

	// --- Rule set ---
	ruleSet := rule.NewRuleSet()
	ruleSet.SetTranslator(translator)
	for _, r := range cfg.Rules {
		if err := ruleSet.Add(&r); err != nil {
			return nil, networkSetup{}, err
		}
	}

	// --- DNS resolver ---
	resolver := dns.NewClient(
		logger,
		&cfg.DNS,
		translator,
	)

	var (
		tcpStack *desync.TCPStack
		udpStack *desync.UDPStack
		hops     *desync.HopStore
		fakesV6  error
	)
	tcpStack, udpStack, hops, fakesV6, err = setupNetworkStack(
		appctx,
		logger,
		startup,
		cfg,
		osStackOpeners,
	)
	if err != nil {
		return nil, networkSetup{}, err
	}
	fakesV4 := fakesOffV4(startup)
	if cfg.NeedsNetworkStack() {
		logFakePackets(logger, runtime.GOOS, cfg, defaultRoute, egress6, fakesV4, fakesV6)
	}

	// A nil stack must leave the interfaces nil: a nil *HopStore stored in
	// a desync.HopReader would be non-nil and defeat the desyncers' nil
	// checks.
	var (
		tcpHops   desync.HopReader
		tcpWriter desync.TCPSeqWriter
		seqs      desync.SeqSource
		tcpCaps   desync.FakeCapability
		udpHops   desync.HopReader
		udpWriter desync.Writer
		udpCaps   desync.FakeCapability
	)
	fakeGate := desync.NewStaticGate(fakesV4, fakesV6)
	if tcpStack != nil {
		tcpHops, tcpWriter, seqs = hops, tcpStack.Writer, tcpStack
		tcpCaps = fakeGate
	}
	if udpStack != nil {
		udpHops, udpWriter = hops, udpStack.Writer
		udpCaps = fakeGate
	}

	tlsDesyncer := desync.NewTLSDesyncer(
		logger,
		tcpWriter,
		tcpHops,
		seqs,
		tcpCaps,
	)
	tlsAlerts := server.NewTLSAlertWatcher()
	udpDesyncer := desync.NewUDPDesyncer(
		logger,
		udpWriter,
		udpHops,
		udpCaps,
	)

	dests := &server.Destinations{
		Rules:      ruleSet,
		Resolver:   resolver,
		Translator: translator,
		Base:       &cfg.RuntimeConfig,
	}

	switch cfg.App.Mode {
	case config.AppModeHTTP:
		proxy := http.NewHTTPProxy(
			logger,
			http.NewHTTPHandler(
				logger,
				dests,
				cfg.App.ListenAddr,
			),
			http.NewHTTPSHandler(
				logger,
				tlsDesyncer,
				tlsAlerts,
				dests,
				cfg.App.ListenAddr,
			),
			cfg.App.ListenAddr,
			cfg.Conn.TCPTimeout,
		)
		return proxy, systemProxySetup(
			logger,
			cfg.App.Mode,
			cfg.App.ListenAddr,
		), nil

	case config.AppModeSOCKS5:
		proxy := socks5.NewSOCKS5Proxy(
			logger,
			socks5.NewConnectHandler(
				logger,
				tlsDesyncer,
				tlsAlerts,
				dests,
				cfg.App.ListenAddr,
			),
			socks5.NewBindHandler(logger),
			socks5.NewUdpAssociateHandler(
				logger,
				udpDesyncer,
				dests,
			),
			cfg.App.ListenAddr,
			cfg.Conn.TCPTimeout,
		)
		return proxy, systemProxySetup(
			logger,
			cfg.App.Mode,
			cfg.App.ListenAddr,
		), nil

	case config.AppModeTUN:
		logTUNNotes(logger, cfg, osRouteFinder.hasIPv6Egress(), startup.IPv6Off)
		// startup.V6 is there only when IPv6 is enabled and has an egress.
		// The IPv6 capture is set up only with the network jobs.
		nat64Prefixes := tunNAT64Prefixes(
			logger,
			egress6 != nil && cfg.App.AutoConfigureNetwork,
			discoverPrefixes,
		)
		netConfig, err := netconfig.NewNetworkConfigurator(
			logger,
			defaultRoute,
			egress6,
			nat64Prefixes,
			cfg.App.FreebsdFIB,
		)
		if err != nil {
			return nil, networkSetup{}, fmt.Errorf("failed to create sysnet: %w", err)
		}
		proxy := tun.NewTUNServer(
			logger,
			tun.NewTCPHandler(
				logger,
				tlsDesyncer,
				tlsAlerts,
				ruleSet,
				&cfg.RuntimeConfig,
			),
			tun.NewUDPHandler(
				logger,
				udpDesyncer,
				ruleSet,
				&cfg.RuntimeConfig,
			),
			netConfig,
		)
		return proxy, tunSetup(proxy, netConfig), nil

	default:
		return nil, networkSetup{}, fmt.Errorf("unknown server mode: %s", cfg.App.Mode)
	}
}
