//go:build darwin

package sysproxy

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/netconfig"
	"github.com/xvzc/spoofdpi/internal/sysnet/egress"
)

// setupSystemProxy serves a PAC file that routes traffic through pacDirective
// (e.g. "PROXY 127.0.0.1:8080") and returns the jobs that point the network
// service of the default interface at it. The PAC server is closed when ctx
// is done.
func setupSystemProxy(
	ctx context.Context,
	logger zerolog.Logger,
	pacDirective string,
) ([]netconfig.NetworkJob, error) {
	pacURL, pac, err := runPACServer(pacFileContent(pacDirective))
	if err != nil {
		return nil, fmt.Errorf("error creating pac server: %w", err)
	}
	jobs, err := buildSysProxyJobs(logger, pacURL)
	if err != nil {
		_ = pac.Close()
		return nil, err
	}
	go func() { <-ctx.Done(); _ = pac.Close() }()
	return jobs, nil
}

// runNetworksetup runs networksetup with args, without a shell, and returns
// its combined output. Tests replace it.
var runNetworksetup = func(args ...string) (string, error) {
	return netconfig.RunCommand("networksetup", args...)
}

// thisRunProxy is the network service and PAC URL that this run set up, for
// checkSystemProxyLeftoversAfterReset.
var thisRunProxy struct {
	sync.Mutex
	service, pacURL string
}

func setThisRunProxy(service, pacURL string) {
	thisRunProxy.Lock()
	defer thisRunProxy.Unlock()
	thisRunProxy.service, thisRunProxy.pacURL = service, pacURL
}

func getNetworkServiceFromInterface(ifaceName string) (string, error) {
	out, err := runNetworksetup("-listnetworkserviceorder")
	if err != nil {
		return "", err
	}

	re := regexp.MustCompile(
		fmt.Sprintf(`\(\d+\)\s+(.*)\s+\(Hardware Port:.*Device:\s+%s\)`, ifaceName),
	)
	match := re.FindStringSubmatch(out)

	if len(match) < 2 {
		return "", fmt.Errorf("no network service found for interface: %s", ifaceName)
	}

	return strings.TrimSpace(match[1]), nil
}

// buildSysProxyJobs returns the jobs that point the network service of the
// default interface at the PAC file at pacURL, which carries the auto proxy
// configuration it replaces (see autoProxyPACURL), and records them as this
// run's.
func buildSysProxyJobs(
	logger zerolog.Logger,
	pacURL string,
) ([]netconfig.NetworkJob, error) {
	// A full-tunnel VPN holds the primary default; the network service to
	// configure is still the one of the physical interface.
	iface, fallback, err := egress.PrimaryInterface()
	if err != nil {
		return nil, err
	}
	if fallback.DefaultsErr != nil {
		logger.Debug().
			Err(fallback.DefaultsErr).
			Str("iface", iface.Name).
			Msg("cannot read the default routes; using the primary default")
	}
	if skipped := fallback.Skipped; skipped != nil {
		logger.Debug().
			Str("primary", skipped.Name).
			Str("link", skipped.Kind.String()).
			Str("iface", iface.Name).
			Msg("primary default is not physical; using the physical default")
	}

	service, err := getNetworkServiceFromInterface(iface.Name)
	if err != nil {
		return nil, fmt.Errorf("failed to get network service: %w", err)
	}
	previous, err := getAutoProxy(service)
	if err != nil {
		return nil, fmt.Errorf("failed to read the auto proxy configuration: %w", err)
	}

	pacURL = autoProxyPACURL(logger, pacURL, previous)
	setThisRunProxy(service, pacURL)
	return sysProxyJobs(service, pacURL, previous), nil
}

// autoProxyPACURL returns pacURL carrying previous, the auto proxy
// configuration it replaces, in its query (see pacURLWithPrevious), or
// pacURL alone when previous has no URL or its URL cannot be carried.
//
// A turned-off previous URL of spoofdpi carries in its place the
// configuration that autoProxyToRestore gives for it, which it finds
// without probing, as a turned-off URL is in use by no run: a reset that
// has no URL to restore only turns the auto proxy off and leaves the URL of
// its run, so carrying that URL would nest one more URL of spoofdpi every
// run. A reset restores the same configuration either way.
func autoProxyPACURL(
	logger zerolog.Logger,
	pacURL string,
	previous autoProxyConfig,
) string {
	if !previous.Enabled && spoofdpiPACURL.MatchString(previous.URL) {
		previous = autoProxyToRestore(previous)
	}
	if !previous.hasURL() {
		return pacURL
	}
	enabled := "0"
	if previous.Enabled {
		enabled = "1"
	}
	withPrevious, err := pacURLWithPrevious(
		pacURL,
		previous.URL,
		url.Values{"enabled": {enabled}},
	)
	if err != nil {
		logger.Debug().Err(err).
			Msg("auto proxy URL set without the previous one in it")
		return pacURL
	}
	return withPrevious
}

// previousAutoProxy returns the auto proxy configuration that pacURL, a PAC
// URL of spoofdpi, carries. ok is false when it carries none.
func previousAutoProxy(pacURL string) (autoProxyConfig, bool) {
	previousURL, query, ok := previousInPACURL(pacURL)
	if !ok {
		return autoProxyConfig{}, false
	}
	switch query.Get("enabled") {
	case "1":
		return autoProxyConfig{URL: previousURL, Enabled: true}, true
	case "0":
		return autoProxyConfig{URL: previousURL}, true
	}
	return autoProxyConfig{}, false
}

// autoProxyToRestore returns the auto proxy configuration that restores
// previous, one that a run replaced.
//
// An enabled previous URL of a spoofdpi run is restored as it is unless its
// PAC server refuses connections, the way CleanLeftovers keeps
// one that is live or whose state is unknown, such as one that is not
// probed within pacUnwrapTimeout. Restoring the URL of a run that has ended
// would leave the service pointing at a dead PAC server, so the
// configuration that a dead or disabled one carries takes its place, looked
// at the same way, and is enabled only if the URL it was carried by was.
// Without one, or when the URL that the maxPreviousChain-th URL of spoofdpi
// carries is one of spoofdpi too, there is no URL to restore.
func autoProxyToRestore(previous autoProxyConfig) autoProxyConfig {
	deadline := time.Now().Add(pacUnwrapTimeout)
	for i := 0; spoofdpiPACURL.MatchString(previous.URL); i++ {
		if previous.Enabled {
			remaining := time.Until(deadline)
			if remaining <= 0 || probePAC(previous.URL, remaining).kind != pacDead {
				return previous
			}
		}
		carried, ok := previousAutoProxy(previous.URL)
		if !ok ||
			(i+1 == maxPreviousChain && spoofdpiPACURL.MatchString(carried.URL)) {
			return autoProxyConfig{}
		}
		carried.Enabled = carried.Enabled && previous.Enabled
		previous = carried
	}
	return previous
}

// sysProxyJobs returns the jobs that point the network service named service
// at the PAC file at pacURL, and restore previous, the auto proxy
// configuration they replace, on reset if the service still uses pacURL
// then.
func sysProxyJobs(
	service, pacURL string,
	previous autoProxyConfig,
) []netconfig.NetworkJob {
	return []netconfig.NetworkJob{{
		Description: "set auto proxy URL",
		Apply:       networksetupAction{"-setautoproxyurl", service, pacURL},
		Reset: restoreAutoProxyAction{
			service:  service,
			pacURL:   pacURL,
			previous: previous,
		},
	}}
}

// networksetupAction is a NetworkAction that runs networksetup with its
// arguments, failing on the errors that networksetup reports with an exit
// status of 0 too.
type networksetupAction []string

func (a networksetupAction) Run() error {
	_, err := runNetworksetupChecked(a...)
	return err
}

// String returns the command line. Like netconfig.CommandAction.String, it is for
// display only.
func (a networksetupAction) String() string {
	return append(netconfig.CommandAction{"networksetup"}, a...).String()
}

// shellCommand returns the command line for a POSIX shell, with every
// argument quoted but the option, a[0], and the state that ends
// -setautoproxystate.
func (a networksetupAction) shellCommand() string {
	words := []string{"networksetup", a[0]}
	for i, arg := range a[1:] {
		isState := a[0] == "-setautoproxystate" && i == len(a)-2 &&
			(arg == "on" || arg == "off")
		if isState {
			words = append(words, arg)
		} else {
			words = append(words, shellQuote(arg))
		}
	}
	return strings.Join(words, " ")
}

// setAutoProxyActions returns the networksetup commands that give the
// network service named service the auto proxy configuration cfg.
// networksetup cannot clear the URL, so without a URL the auto proxy is
// only turned off. -setautoproxyurl also turns it on.
func setAutoProxyActions(service string, cfg autoProxyConfig) []networksetupAction {
	off := networksetupAction{"-setautoproxystate", service, "off"}
	if !cfg.hasURL() {
		return []networksetupAction{off}
	}
	set := networksetupAction{"-setautoproxyurl", service, cfg.URL}
	if !cfg.Enabled {
		return []networksetupAction{set, off}
	}
	return []networksetupAction{set}
}

// restoreAutoProxyAction is a NetworkAction that gives the network service
// back previous, its auto proxy configuration before this run, while the
// service still uses pacURL, the URL of this run. Otherwise it changes
// nothing and fails: the user, or a later run, set the configuration since,
// and it is theirs.
//
// A previous URL of a spoofdpi run is looked through as autoProxyToRestore
// says, at reset rather than at setup, as that run may end in between. When
// two runs stop at the same time, the later one can still find the PAC
// server of the earlier one live and restore its URL just before it goes
// down; the next start then restores what that URL carries.
type restoreAutoProxyAction struct {
	service, pacURL string
	previous        autoProxyConfig
}

func (a restoreAutoProxyAction) Run() error {
	current, err := getAutoProxy(a.service)
	if err != nil {
		return err
	}
	if !samePACURL(current.URL, a.pacURL) {
		return fmt.Errorf(
			"left as it is: the auto proxy URL of %q changed during the run to %s",
			a.service,
			current.URL,
		)
	}
	if !current.Enabled {
		return fmt.Errorf(
			"left as it is: the auto proxy of %q was turned off during the run",
			a.service,
		)
	}

	for _, action := range setAutoProxyActions(a.service, autoProxyToRestore(a.previous)) {
		if err := action.Run(); err != nil {
			return err
		}
	}
	return nil
}

func (a restoreAutoProxyAction) String() string {
	return fmt.Sprintf(
		"restore auto proxy URL %s (enabled: %t) of %q if it is still %s",
		a.previous.URL, a.previous.Enabled, a.service, a.pacURL,
	)
}

// CleanLeftovers restores the auto proxy configuration that an
// earlier run in a proxy mode replaced and left replaced when it ended
// without restoring it, such as on a crash. It runs at startup in every mode
// and never fails the start.
//
// Only an enabled auto proxy URL of a spoofdpi PAC server that refuses
// connections is replaced, by the configuration that it carries, looked
// through as autoProxyToRestore says; without one, the auto proxy is turned
// off. A live instance, another server on the port, and a PAC server that
// does not answer in time are left as they are.
func CleanLeftovers(logger zerolog.Logger) {
	services, err := listNetworkServices()
	if err != nil {
		logger.Warn().
			Err(err).
			Msg("cannot list network services to look for leftover system proxy")
		return
	}

	var leftovers []netconfig.Leftover
	for _, service := range services {
		cfg, err := getAutoProxy(service)
		if err != nil {
			logger.Warn().Err(err).Str("service", service).
				Msg("cannot read the auto proxy configuration")
			continue
		}
		if !cfg.Enabled || !spoofdpiPACURL.MatchString(cfg.URL) {
			continue
		}
		switch state := probePAC(cfg.URL, pacProbeTimeout); state.kind {
		case pacLive:
			logger.Info().Str("service", service).Str("url", cfg.URL).
				Msg("system proxy belongs to a running spoofdpi; leaving it")
		case pacDead:
			var previous autoProxyConfig
			if carried, ok := previousAutoProxy(cfg.URL); ok {
				previous = autoProxyToRestore(carried)
			}
			leftovers = append(leftovers, autoProxyLeftover(service, cfg.URL, previous, ""))
		default:
			carried, _ := previousAutoProxy(cfg.URL)
			leftovers = append(
				leftovers,
				autoProxyLeftover(service, cfg.URL, carried, state.reason),
			)
		}
	}
	netconfig.RemoveLeftovers(logger, leftovers)
}

// checkSystemProxyLeftoversAfterReset warns about the auto proxy
// configuration of this run that is still on after netconfig.ResetJobs restored the
// network configuration, which points to a bug in a job's Reset. It turns
// nothing off.
func checkSystemProxyLeftoversAfterReset(logger zerolog.Logger) {
	thisRunProxy.Lock()
	service, pacURL := thisRunProxy.service, thisRunProxy.pacURL
	thisRunProxy.Unlock()
	if service == "" {
		return
	}

	cfg, err := getAutoProxy(service)
	if err != nil {
		logger.Warn().Err(err).Str("service", service).
			Msg("cannot read the auto proxy configuration after restoring it")
		return
	}
	if cfg.Enabled && samePACURL(cfg.URL, pacURL) {
		// The manual command restores the configuration that the URL carries,
		// as it was at setup.
		carried, _ := previousAutoProxy(pacURL)
		netconfig.WarnLeftoversAfterReset(
			logger,
			[]netconfig.Leftover{autoProxyLeftover(service, pacURL, carried, "")},
		)
	}
}

// autoProxyLeftover describes the enabled auto proxy URL pacURL of service,
// which replaced previous. Removing it gives the service previous back, or
// turns the auto proxy off when previous has no URL. It is removable only
// when keepReason is empty: otherwise keepReason tells why it may belong to
// a live instance or to another tool, and it is left as it is, and its
// manual command only turns the auto proxy off, as previous may be stale.
func autoProxyLeftover(
	service, pacURL string,
	previous autoProxyConfig,
	keepReason string,
) netconfig.Leftover {
	description := fmt.Sprintf("auto proxy URL %s of network service %q", pacURL, service)
	if previous.hasURL() {
		description += fmt.Sprintf(
			" (previously %s, enabled: %t)",
			previous.URL,
			previous.Enabled,
		)
	}
	if keepReason != "" {
		description += ": " + keepReason
	}
	actions := setAutoProxyActions(service, previous)
	if keepReason != "" {
		actions = setAutoProxyActions(service, autoProxyConfig{})
	}
	manual := make([]string, len(actions))
	for i, action := range actions {
		manual[i] = action.shellCommand()
	}
	l := netconfig.Leftover{
		Description:   description,
		ManualCommand: strings.Join(manual, " && "),
	}
	if keepReason == "" {
		l.Remove = func() error {
			for _, action := range actions {
				if err := action.Run(); err != nil {
					return err
				}
			}
			cfg, err := getAutoProxy(service)
			if err != nil {
				return err
			}
			if !previous.hasURL() && cfg.Enabled {
				return fmt.Errorf("auto proxy of %q is still enabled", service)
			}
			if previous.hasURL() &&
				(cfg.Enabled != previous.Enabled || !samePACURL(cfg.URL, previous.URL)) {
				return fmt.Errorf(
					"auto proxy of %q is %s (enabled: %t) after restoring it",
					service,
					cfg.URL,
					cfg.Enabled,
				)
			}
			return nil
		}
	}
	return l
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

type autoProxyConfig struct {
	URL     string
	Enabled bool
}

// hasURL tells whether cfg has a URL: networksetup shows a missing one as
// "(null)".
func (cfg autoProxyConfig) hasURL() bool {
	return cfg.URL != "" && cfg.URL != "(null)"
}

// parseNetworkServices parses the output of networksetup
// -listallnetworkservices: a header line, then one service per line, with
// disabled services prefixed by an asterisk.
func parseNetworkServices(out string) []string {
	var services []string
	for i, line := range strings.Split(out, "\n") {
		if i == 0 && strings.HasPrefix(line, "An asterisk") {
			continue
		}
		name := strings.TrimPrefix(strings.TrimRight(line, "\r"), "*")
		if strings.TrimSpace(name) == "" {
			continue
		}
		services = append(services, name)
	}
	return services
}

// parseAutoProxy parses the output of networksetup -getautoproxyurl.
func parseAutoProxy(out string) autoProxyConfig {
	var cfg autoProxyConfig
	for _, line := range strings.Split(out, "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		switch strings.TrimSpace(key) {
		case "URL":
			cfg.URL = value
		case "Enabled":
			cfg.Enabled = value == "Yes"
		}
	}
	return cfg
}

// runNetworksetupChecked runs networksetup and treats an exit status of 0
// with output starting with "** Error" as a failure too, because
// networksetup reports some errors that way.
func runNetworksetupChecked(args ...string) (string, error) {
	out, err := runNetworksetup(args...)
	if err == nil && strings.HasPrefix(strings.TrimSpace(out), "** Error") {
		err = errors.New("networksetup failed")
	}
	if err != nil {
		return out, fmt.Errorf("%w: %s", err, strings.TrimSpace(out))
	}
	return out, nil
}

func listNetworkServices() ([]string, error) {
	out, err := runNetworksetup("-listallnetworkservices")
	if err != nil {
		return nil, fmt.Errorf("%w: %s", err, strings.TrimSpace(out))
	}
	return parseNetworkServices(out), nil
}

func getAutoProxy(service string) (autoProxyConfig, error) {
	out, err := runNetworksetupChecked("-getautoproxyurl", service)
	if err != nil {
		return autoProxyConfig{}, err
	}
	return parseAutoProxy(out), nil
}

// pacProbeTimeout bounds how long probePAC waits for a PAC server.
const pacProbeTimeout = time.Second
