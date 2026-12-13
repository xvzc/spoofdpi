//go:build windows

package netconfig

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/rs/zerolog"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// autoConfigURLName is the registry value that holds the auto proxy URL
// ("Use setup script") of the current user, under internetSettingsPath.
const autoConfigURLName = "AutoConfigURL"

// internetSettingsPath is the key under HKEY_CURRENT_USER that holds the
// WinINet proxy settings of the current user. Tests point it at a scratch
// key.
var internetSettingsPath = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

// The InternetSetOptionW options that make WinINet, and the programs that
// use it, reload the proxy settings from the registry.
const (
	internetOptionRefresh         = 37
	internetOptionSettingsChanged = 39
)

var procInternetSetOptionW = windows.NewLazySystemDLL("wininet.dll").
	NewProc("InternetSetOptionW")

// notifyProxySettingsChanged tells WinINet that the proxy settings in the
// registry changed. Tests replace it so that they leave the real settings
// alone.
var notifyProxySettingsChanged = func() error {
	if err := procInternetSetOptionW.Find(); err != nil {
		return err
	}
	for _, option := range []uintptr{internetOptionSettingsChanged, internetOptionRefresh} {
		if ok, _, err := procInternetSetOptionW.Call(0, option, 0, 0); ok == 0 {
			return fmt.Errorf("InternetSetOptionW(%d): %w", option, err)
		}
	}
	return nil
}

// pacProbeTimeout bounds how long probePAC waits for a PAC server. Windows
// retries a connection to a closed port on the loopback interface for about
// a second or two before it reports the refusal, so a dead PAC server needs
// more time than on other systems to be told from one that does not answer.
const pacProbeTimeout = 3 * time.Second

// setupSystemProxy serves a PAC file that routes traffic through pacDirective
// (e.g. "PROXY 127.0.0.1:8080") and returns the jobs that point the auto
// proxy URL of the current user at it. The PAC server is closed when ctx is
// done.
func setupSystemProxy(
	ctx context.Context,
	_ zerolog.Logger,
	pacDirective string,
) ([]NetworkJob, error) {
	pacURL, pac, err := runPACServer(pacFileContent(pacDirective))
	if err != nil {
		return nil, fmt.Errorf("error creating pac server: %w", err)
	}
	previous, err := readAutoConfigURL()
	if err != nil {
		_ = pac.Close()
		return nil, fmt.Errorf("failed to read the auto proxy URL: %w", err)
	}
	setThisRunPACURL(pacURL)
	go func() { <-ctx.Done(); _ = pac.Close() }()
	return sysProxyJobs(pacURL, previous), nil
}

// thisRunPACURL is the PAC URL that this run set up, for
// checkSystemProxyLeftoversAfterReset.
var thisRunPACURL struct {
	sync.Mutex
	url string
}

func setThisRunPACURL(pacURL string) {
	thisRunPACURL.Lock()
	defer thisRunPACURL.Unlock()
	thisRunPACURL.url = pacURL
}

// autoConfigURL is a value of AutoConfigURL, or its absence.
type autoConfigURL struct {
	// Present tells whether the value exists. The other fields are empty
	// when it does not.
	Present bool
	URL     string
	// Type is registry.SZ or registry.EXPAND_SZ.
	Type uint32
}

// readAutoConfigURL reads the AutoConfigURL value of the current user.
func readAutoConfigURL() (autoConfigURL, error) {
	key, err := registry.OpenKey(
		registry.CURRENT_USER,
		internetSettingsPath,
		registry.QUERY_VALUE,
	)
	if errors.Is(err, registry.ErrNotExist) {
		return autoConfigURL{}, nil
	}
	if err != nil {
		return autoConfigURL{}, err
	}
	defer func() { _ = key.Close() }()

	url, valueType, err := key.GetStringValue(autoConfigURLName)
	if errors.Is(err, registry.ErrNotExist) {
		return autoConfigURL{}, nil
	}
	if err != nil {
		return autoConfigURL{}, err
	}
	return autoConfigURL{Present: true, URL: url, Type: valueType}, nil
}

// autoConfigURLAction is a NetworkAction that writes value to AutoConfigURL,
// or deletes AutoConfigURL when value is absent.
type autoConfigURLAction struct {
	value autoConfigURL
}

// Run makes the change in the registry. It deletes nothing when
// AutoConfigURL is already absent.
func (a autoConfigURLAction) Run() error {
	key, _, err := registry.CreateKey(
		registry.CURRENT_USER,
		internetSettingsPath,
		registry.SET_VALUE,
	)
	if err != nil {
		return err
	}
	defer func() { _ = key.Close() }()

	switch {
	case !a.value.Present:
		if err := key.DeleteValue(autoConfigURLName); err != nil &&
			!errors.Is(err, registry.ErrNotExist) {
			return err
		}
		return nil
	case a.value.Type == registry.EXPAND_SZ:
		return key.SetExpandStringValue(autoConfigURLName, a.value.URL)
	default:
		return key.SetStringValue(autoConfigURLName, a.value.URL)
	}
}

// String returns the reg command that makes the same change. It is for
// display only: cmd and PowerShell expand %VAR% in it, and a quote in the
// URL ends the argument.
func (a autoConfigURLAction) String() string {
	if !a.value.Present {
		return autoConfigURLDeleteCommand()
	}
	valueType := "REG_SZ"
	if a.value.Type == registry.EXPAND_SZ {
		valueType = "REG_EXPAND_SZ"
	}
	return fmt.Sprintf(`reg add "HKCU\%s" /v %s /t %s /d "%s" /f`,
		internetSettingsPath, autoConfigURLName, valueType, a.value.URL)
}

// restoreAutoConfigURLAction is a NetworkAction that writes previous, the
// AutoConfigURL before this run, back while AutoConfigURL is still pacURL,
// the URL of this run. Otherwise it changes nothing and fails: the user, or
// a later run, set the value since, and it is theirs.
//
// A previous URL of a spoofdpi run counts as absent unless its PAC server is
// live at reset: restoring the URL of a run that has ended would leave the
// proxy settings pointing at a dead PAC server. It is probed at reset rather
// than at setup, as that run may end in between.
type restoreAutoConfigURLAction struct {
	pacURL   string
	previous autoConfigURL
}

func (a restoreAutoConfigURLAction) Run() error {
	current, err := readAutoConfigURL()
	if err != nil {
		return err
	}
	if !current.Present {
		return errors.New("left as it is: the auto proxy URL was deleted during the run")
	}
	if current.URL != a.pacURL {
		return fmt.Errorf(
			"left as it is: the auto proxy URL changed during the run to %s",
			current.URL,
		)
	}
	previous := a.previous
	if spoofdpiPACURL.MatchString(previous.URL) &&
		probePAC(previous.URL).kind != pacLive {
		previous = autoConfigURL{}
	}
	return autoConfigURLAction{value: previous}.Run()
}

func (a restoreAutoConfigURLAction) String() string {
	previous := "(none)"
	if a.previous.Present {
		previous = a.previous.URL
	}
	return fmt.Sprintf("restore AutoConfigURL %s if it is still %s", previous, a.pacURL)
}

// autoConfigURLDeleteCommand returns the reg command that deletes
// AutoConfigURL, which runs as it is in cmd and in PowerShell.
func autoConfigURLDeleteCommand() string {
	return fmt.Sprintf(`reg delete "HKCU\%s" /v %s /f`,
		internetSettingsPath, autoConfigURLName)
}

// notifyProxySettingsAction is a NetworkAction that tells WinINet that the
// proxy settings in the registry changed.
type notifyProxySettingsAction struct{}

func (notifyProxySettingsAction) Run() error { return notifyProxySettingsChanged() }

func (notifyProxySettingsAction) String() string {
	return "InternetSetOptionW SETTINGS_CHANGED, REFRESH"
}

// sysProxyJobs returns the jobs that point the auto proxy URL of the current
// user at the PAC file at pacURL, and restore previous, the AutoConfigURL
// they replace, on reset if it is still pacURL then.
//
// WinINet is told of the change after it is made, both on apply and on
// reset, by jobs of their own: the reset of the first job runs last, and a
// failure to notify on apply does not undo the change, which programs that
// start later see without it.
func sysProxyJobs(pacURL string, previous autoConfigURL) []NetworkJob {
	return []NetworkJob{
		{
			Description: "notify WinINet of the restored auto proxy URL",
			Reset:       notifyProxySettingsAction{},
		},
		{
			Description: "set auto proxy URL",
			Apply: autoConfigURLAction{
				value: autoConfigURL{Present: true, URL: pacURL, Type: registry.SZ},
			},
			Reset: restoreAutoConfigURLAction{pacURL: pacURL, previous: previous},
		},
		{
			Description: "notify WinINet of the auto proxy URL",
			Apply:       notifyProxySettingsAction{},
			Optional:    true,
		},
	}
}

// CleanSystemProxyLeftovers deletes the auto proxy URL that an earlier run
// in a proxy mode left set when it ended without restoring it, such as on a
// crash. It runs at startup in every mode and never fails the start.
//
// Only an auto proxy URL of a spoofdpi PAC server that refuses connections
// is deleted. A live instance, another server on the port, and a PAC server
// that does not answer in time are left as they are.
func CleanSystemProxyLeftovers(logger zerolog.Logger) {
	cfg, err := readAutoConfigURL()
	if err != nil {
		logger.Warn().Err(err).Msg("cannot read the auto proxy URL")
		return
	}
	if !cfg.Present || !spoofdpiPACURL.MatchString(cfg.URL) {
		return
	}
	var leftover Leftover
	switch state := probePAC(cfg.URL); state.kind {
	case pacLive:
		logger.Info().Str("url", cfg.URL).
			Msg("system proxy belongs to a running spoofdpi; leaving it")
		return
	case pacDead:
		leftover = autoConfigURLLeftover(cfg.URL, "")
	default:
		leftover = autoConfigURLLeftover(cfg.URL, state.reason)
	}
	RemoveLeftovers(logger, []Leftover{leftover})
}

// checkSystemProxyLeftoversAfterReset warns about the auto proxy URL of this
// run that is still set after ResetJobs restored the network configuration,
// which points to a bug in a job's Reset. It deletes nothing.
func checkSystemProxyLeftoversAfterReset(logger zerolog.Logger) {
	thisRunPACURL.Lock()
	pacURL := thisRunPACURL.url
	thisRunPACURL.Unlock()
	if pacURL == "" {
		return
	}

	cfg, err := readAutoConfigURL()
	if err != nil {
		logger.Warn().Err(err).
			Msg("cannot read the auto proxy URL after restoring it")
		return
	}
	if cfg.Present && cfg.URL == pacURL {
		WarnLeftoversAfterReset(logger, []Leftover{autoConfigURLLeftover(pacURL, "")})
	}
}

// autoConfigURLLeftover describes the auto proxy URL url. It is removable
// only when keepReason is empty: otherwise keepReason tells why it may
// belong to a live instance or to another tool, and it is left as it is.
func autoConfigURLLeftover(url, keepReason string) Leftover {
	description := "auto proxy URL " + url
	if keepReason != "" {
		description += ": " + keepReason
	}
	l := Leftover{
		Description:   description,
		ManualCommand: autoConfigURLDeleteCommand(),
	}
	if keepReason == "" {
		l.Remove = func() error {
			if err := (autoConfigURLAction{}).Run(); err != nil {
				return err
			}
			if err := notifyProxySettingsChanged(); err != nil {
				return fmt.Errorf("deleted, but WinINet was not notified: %w", err)
			}
			return nil
		}
	}
	return l
}
