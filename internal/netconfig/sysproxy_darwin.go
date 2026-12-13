//go:build darwin

package netconfig

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/sysnet/route"
)

// setupSystemProxy serves a PAC file that routes traffic through pacDirective
// (e.g. "PROXY 127.0.0.1:8080") and returns the jobs that point the network
// service of the default interface at it. The PAC server is closed when ctx
// is done.
func setupSystemProxy(
	ctx context.Context,
	logger zerolog.Logger,
	pacDirective string,
) ([]NetworkJob, error) {
	pacURL, pac, err := runPACServer(pacFileContent(pacDirective))
	if err != nil {
		return nil, fmt.Errorf("error creating pac server: %w", err)
	}
	jobs, service, err := buildSysProxyJobs(logger, pacURL)
	if err != nil {
		_ = pac.Close()
		return nil, err
	}
	setThisRunProxy(service, pacURL)
	go func() { <-ctx.Done(); _ = pac.Close() }()
	return jobs, nil
}

// runNetworksetup runs networksetup with args, without a shell, and returns
// its combined output. Tests replace it.
var runNetworksetup = func(args ...string) (string, error) {
	return runCommand("networksetup", args...)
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

func buildSysProxyJobs(
	logger zerolog.Logger,
	pacURL string,
) ([]NetworkJob, string, error) {
	// A full-tunnel VPN holds the primary default; the network service to
	// configure is still the one of the physical interface.
	iface, fallback, err := route.PrimaryInterface()
	if err != nil {
		return nil, "", err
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
		return nil, "", fmt.Errorf("failed to get network service: %w", err)
	}
	previous, err := getAutoProxy(service)
	if err != nil {
		return nil, "", fmt.Errorf("failed to read the auto proxy configuration: %w", err)
	}

	return sysProxyJobs(service, pacURL, previous), service, nil
}

// sysProxyJobs returns the jobs that point the network service named service
// at the PAC file at pacURL, and restore previous, the auto proxy
// configuration they replace, on reset if the service still uses pacURL
// then.
func sysProxyJobs(service, pacURL string, previous autoProxyConfig) []NetworkJob {
	return []NetworkJob{{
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

// String returns the command line. Like CommandAction.String, it is for
// display only.
func (a networksetupAction) String() string {
	return append(CommandAction{"networksetup"}, a...).String()
}

// restoreAutoProxyAction is a NetworkAction that gives the network service
// back previous, its auto proxy configuration before this run, while the
// service still uses pacURL, the URL of this run. Otherwise it changes
// nothing and fails: the user, or a later run, set the configuration since,
// and it is theirs.
//
// A previous URL of a spoofdpi run counts as no URL unless it was enabled
// and its PAC server is live at reset: restoring the URL of a run that has
// ended would leave the service pointing at a dead PAC server. It is probed
// at reset rather than at setup, as that run may end in between.
type restoreAutoProxyAction struct {
	service, pacURL string
	previous        autoProxyConfig
}

func (a restoreAutoProxyAction) Run() error {
	current, err := getAutoProxy(a.service)
	if err != nil {
		return err
	}
	if current.URL != a.pacURL {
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

	previous := a.previous
	if spoofdpiPACURL.MatchString(previous.URL) &&
		(!previous.Enabled || probePAC(previous.URL).kind != pacLive) {
		previous = autoProxyConfig{}
	}
	// networksetup cannot clear the URL, so without a previous URL the auto
	// proxy is only turned off. -setautoproxyurl also turns it on.
	if previous.URL == "" || previous.URL == "(null)" {
		return networksetupAction{"-setautoproxystate", a.service, "off"}.Run()
	}
	if err := (networksetupAction{"-setautoproxyurl", a.service, previous.URL}).Run(); err != nil {
		return err
	}
	if !previous.Enabled {
		return networksetupAction{"-setautoproxystate", a.service, "off"}.Run()
	}
	return nil
}

func (a restoreAutoProxyAction) String() string {
	return fmt.Sprintf(
		"restore auto proxy URL %s (enabled: %t) of %q if it is still %s",
		a.previous.URL, a.previous.Enabled, a.service, a.pacURL,
	)
}

// CleanSystemProxyLeftovers turns off the auto proxy configuration that an
// earlier run in a proxy mode left on when it ended without restoring it,
// such as on a crash. It runs at startup in every mode and never fails the
// start.
//
// Only an enabled auto proxy URL of a spoofdpi PAC server that refuses
// connections is turned off. A live instance, another server on the port,
// and a PAC server that does not answer in time are left as they are.
func CleanSystemProxyLeftovers(logger zerolog.Logger) {
	services, err := listNetworkServices()
	if err != nil {
		logger.Warn().
			Err(err).
			Msg("cannot list network services to look for leftover system proxy")
		return
	}

	var leftovers []Leftover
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
		switch state := probePAC(cfg.URL); state.kind {
		case pacLive:
			logger.Info().Str("service", service).Str("url", cfg.URL).
				Msg("system proxy belongs to a running spoofdpi; leaving it")
		case pacDead:
			leftovers = append(leftovers, autoProxyLeftover(service, cfg.URL, ""))
		default:
			leftovers = append(leftovers, autoProxyLeftover(service, cfg.URL, state.reason))
		}
	}
	RemoveLeftovers(logger, leftovers)
}

// checkSystemProxyLeftoversAfterReset warns about the auto proxy
// configuration of this run that is still on after ResetJobs restored the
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
	if cfg.Enabled && cfg.URL == pacURL {
		WarnLeftoversAfterReset(
			logger,
			[]Leftover{autoProxyLeftover(service, pacURL, "")},
		)
	}
}

// autoProxyLeftover describes the enabled auto proxy URL of service. It is
// removable only when keepReason is empty: otherwise keepReason tells why it
// may belong to a live instance or to another tool, and it is left as it is.
func autoProxyLeftover(service, url, keepReason string) Leftover {
	description := fmt.Sprintf("auto proxy URL %s of network service %q", url, service)
	if keepReason != "" {
		description += ": " + keepReason
	}
	l := Leftover{
		Description:   description,
		ManualCommand: "networksetup -setautoproxystate " + shellQuote(service) + " off",
	}
	if keepReason == "" {
		l.Remove = func() error {
			if _, err := runNetworksetupChecked(
				"-setautoproxystate",
				service,
				"off",
			); err != nil {
				return err
			}
			cfg, err := getAutoProxy(service)
			if err != nil {
				return err
			}
			if cfg.Enabled {
				return fmt.Errorf("auto proxy of %q is still enabled", service)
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
