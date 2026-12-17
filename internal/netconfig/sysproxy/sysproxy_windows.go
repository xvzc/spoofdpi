//go:build windows

package sysproxy

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/netconfig"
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
// proxy URL of the current user at it, a URL that carries the AutoConfigURL
// it replaces (see autoConfigPACURL). The PAC server is closed when ctx is
// done.
func setupSystemProxy(
	ctx context.Context,
	logger zerolog.Logger,
	pacDirective string,
) ([]netconfig.NetworkJob, error) {
	pacURL, pac, err := runPACServer(pacFileContent(pacDirective))
	if err != nil {
		return nil, fmt.Errorf("error creating pac server: %w", err)
	}
	previous, err := readAutoConfigURL()
	if err != nil {
		_ = pac.Close()
		return nil, fmt.Errorf("failed to read the auto proxy URL: %w", err)
	}
	pacURL = autoConfigPACURL(logger, pacURL, previous)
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

// autoConfigPACURL returns pacURL carrying previous, the AutoConfigURL it
// replaces, in its query (see pacURLWithPrevious), or pacURL alone when
// previous is absent or its URL cannot be carried.
func autoConfigPACURL(
	logger zerolog.Logger,
	pacURL string,
	previous autoConfigURL,
) string {
	if !previous.Present {
		return pacURL
	}
	var attrs url.Values
	if previous.Type == registry.EXPAND_SZ {
		attrs = url.Values{"type": {"expand_sz"}}
	}
	withPrevious, err := pacURLWithPrevious(pacURL, previous.URL, attrs)
	if err != nil {
		logger.Debug().Err(err).
			Msg("auto proxy URL set without the previous one in it")
		return pacURL
	}
	return withPrevious
}

// previousAutoConfigURL returns the AutoConfigURL that pacURL, a PAC URL of
// spoofdpi, carries. ok is false when it carries none.
func previousAutoConfigURL(pacURL string) (autoConfigURL, bool) {
	previousURL, query, ok := previousInPACURL(pacURL)
	if !ok {
		return autoConfigURL{}, false
	}
	switch query.Get("type") {
	case "":
		return autoConfigURL{Present: true, URL: previousURL, Type: registry.SZ}, true
	case "expand_sz":
		return autoConfigURL{
			Present: true,
			URL:     previousURL,
			Type:    registry.EXPAND_SZ,
		}, true
	}
	return autoConfigURL{}, false
}

// autoConfigURLToRestore returns the AutoConfigURL that restores previous,
// one that a run replaced.
//
// A previous URL of a spoofdpi run is restored as it is unless its PAC
// server refuses connections, the way CleanLeftovers keeps one
// that is live or whose state is unknown, such as one that is not probed
// within pacUnwrapTimeout. Restoring the URL of a run that has ended would
// leave the proxy settings pointing at a dead PAC server, so the
// AutoConfigURL that a dead one carries takes its place, looked at the same
// way. Without one, or when the URL that the maxPreviousChain-th URL of
// spoofdpi carries is one of spoofdpi too, AutoConfigURL is to be absent.
func autoConfigURLToRestore(previous autoConfigURL) autoConfigURL {
	deadline := time.Now().Add(pacUnwrapTimeout)
	for i := 0; spoofdpiPACURL.MatchString(previous.URL); i++ {
		remaining := time.Until(deadline)
		if remaining <= 0 || probePAC(previous.URL, remaining).kind != pacDead {
			return previous
		}
		carried, ok := previousAutoConfigURL(previous.URL)
		if !ok ||
			(i+1 == maxPreviousChain && spoofdpiPACURL.MatchString(carried.URL)) {
			return autoConfigURL{}
		}
		previous = carried
	}
	return previous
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

// String returns the command that makes the same change: the reg command
// that deletes AutoConfigURL, which runs in cmd and in PowerShell, or the
// PowerShell command that writes it. The URL is a single-quoted PowerShell
// string, in which nothing expands, so the command writes it as it is, such
// as the %VAR% of a REG_EXPAND_SZ value. reg would not do: cmd expands
// %VAR% and acts on a quote or & in the URL, and PowerShell expands $ in
// a double-quoted string.
func (a autoConfigURLAction) String() string {
	if !a.value.Present {
		return autoConfigURLDeleteCommand()
	}
	propertyType := "String"
	if a.value.Type == registry.EXPAND_SZ {
		propertyType = "ExpandString"
	}
	return fmt.Sprintf(
		"New-ItemProperty -LiteralPath %s -Name %s -PropertyType %s -Value %s -Force",
		powerShellQuote(`HKCU:\`+internetSettingsPath),
		autoConfigURLName,
		propertyType,
		powerShellQuote(a.value.URL),
	)
}

// powerShellSingleQuotes doubles the characters that end a single-quoted
// PowerShell string: the apostrophe, and the typographic single quotes that
// PowerShell takes for it.
var powerShellSingleQuotes = strings.NewReplacer(
	"'", "''",
	"\u2018", "\u2018\u2018",
	"\u2019", "\u2019\u2019",
	"\u201a", "\u201a\u201a",
	"\u201b", "\u201b\u201b",
)

// powerShellQuote returns s as a single-quoted PowerShell string.
func powerShellQuote(s string) string {
	return "'" + powerShellSingleQuotes.Replace(s) + "'"
}

// restoreAutoConfigURLAction is a NetworkAction that writes previous, the
// AutoConfigURL before this run, back while AutoConfigURL is still pacURL,
// the URL of this run. Otherwise it changes nothing and fails: the user, or
// a later run, set the value since, and it is theirs.
//
// A previous URL of a spoofdpi run is looked through as
// autoConfigURLToRestore says, at reset rather than at setup, as that run may
// end in between. When two runs stop at the same time, the later one can
// still find the PAC server of the earlier one live and restore its URL just
// before it goes down; the next start then restores what that URL carries.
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
	if !samePACURL(current.URL, a.pacURL) {
		return fmt.Errorf(
			"left as it is: the auto proxy URL changed during the run to %s",
			current.URL,
		)
	}
	return autoConfigURLAction{value: autoConfigURLToRestore(a.previous)}.Run()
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
func sysProxyJobs(pacURL string, previous autoConfigURL) []netconfig.NetworkJob {
	return []netconfig.NetworkJob{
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

// CleanLeftovers restores the auto proxy URL that an earlier run
// in a proxy mode replaced and left replaced when it ended without restoring
// it, such as on a crash. It runs at startup in every mode and never fails
// the start.
//
// Only an auto proxy URL of a spoofdpi PAC server that refuses connections
// is replaced, by the AutoConfigURL that it carries, looked through as
// autoConfigURLToRestore says; without one, it is deleted. A live instance,
// another server on the port, and a PAC server that does not answer in time
// are left as they are.
func CleanLeftovers(logger zerolog.Logger) {
	cfg, err := readAutoConfigURL()
	if err != nil {
		logger.Warn().Err(err).Msg("cannot read the auto proxy URL")
		return
	}
	if !cfg.Present || !spoofdpiPACURL.MatchString(cfg.URL) {
		return
	}
	var leftover netconfig.Leftover
	switch state := probePAC(cfg.URL, pacProbeTimeout); state.kind {
	case pacLive:
		logger.Info().Str("url", cfg.URL).
			Msg("system proxy belongs to a running spoofdpi; leaving it")
		return
	case pacDead:
		var previous autoConfigURL
		if carried, ok := previousAutoConfigURL(cfg.URL); ok {
			previous = autoConfigURLToRestore(carried)
		}
		leftover = autoConfigURLLeftover(cfg.URL, previous, "")
	default:
		carried, _ := previousAutoConfigURL(cfg.URL)
		leftover = autoConfigURLLeftover(cfg.URL, carried, state.reason)
	}
	netconfig.RemoveLeftovers(logger, []netconfig.Leftover{leftover})
}

// checkSystemProxyLeftoversAfterReset warns about the auto proxy URL of this
// run that is still set after netconfig.ResetJobs restored the network configuration,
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
	if cfg.Present && samePACURL(cfg.URL, pacURL) {
		// The manual command restores the AutoConfigURL that the URL carries,
		// as it was at setup.
		carried, _ := previousAutoConfigURL(pacURL)
		netconfig.WarnLeftoversAfterReset(
			logger,
			[]netconfig.Leftover{autoConfigURLLeftover(pacURL, carried, "")},
		)
	}
}

// autoConfigURLLeftover describes the auto proxy URL pacURL, which replaced
// previous. Removing it writes previous back, or deletes AutoConfigURL when
// previous is absent. It is removable only when keepReason is empty:
// otherwise keepReason tells why it may belong to a live instance or to
// another tool, and it is left as it is, and its manual command only
// deletes AutoConfigURL, as previous may be stale.
func autoConfigURLLeftover(
	pacURL string,
	previous autoConfigURL,
	keepReason string,
) netconfig.Leftover {
	restore := autoConfigURLAction{value: previous}
	manual := restore
	if keepReason != "" {
		manual = autoConfigURLAction{}
	}
	description := "auto proxy URL " + pacURL
	if previous.Present {
		description += " (previously " + previous.URL + ")"
	}
	if manual.value.Present {
		description += "; the manual command runs in PowerShell"
	}
	if keepReason != "" {
		description += ": " + keepReason
	}
	l := netconfig.Leftover{
		Description:   description,
		ManualCommand: manual.String(),
	}
	if keepReason == "" {
		l.Remove = func() error {
			if err := restore.Run(); err != nil {
				return err
			}
			if err := notifyProxySettingsChanged(); err != nil {
				return fmt.Errorf("changed, but WinINet was not notified: %w", err)
			}
			return nil
		}
	}
	return l
}
