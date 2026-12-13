package netconfig

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows/registry"
)

// scratchInternetSettingsParent holds the scratch keys of the tests, under
// HKEY_CURRENT_USER.
const scratchInternetSettingsParent = `Software\spoofdpi-test`

// useScratchInternetSettings points internetSettingsPath at a scratch key
// that holds previous, and notifyProxySettingsChanged at a fake that returns
// notifyErr, so that the test leaves the real proxy settings alone. It
// returns the AutoConfigURL that each notification saw. The scratch key is
// deleted after the test.
func useScratchInternetSettings(
	t *testing.T,
	previous autoConfigURL,
	notifyErr error,
) *[]autoConfigURL {
	t.Helper()
	origPath, origNotify := internetSettingsPath, notifyProxySettingsChanged
	path := scratchInternetSettingsParent + `\` + strings.ReplaceAll(t.Name(), "/", "_")
	internetSettingsPath = path
	var notified []autoConfigURL
	notifyProxySettingsChanged = func() error {
		cfg, err := readAutoConfigURL()
		require.NoError(t, err)
		notified = append(notified, cfg)
		return notifyErr
	}
	t.Cleanup(func() {
		internetSettingsPath, notifyProxySettingsChanged = origPath, origNotify
		_ = registry.DeleteKey(registry.CURRENT_USER, path)
		// Fails while another test still has its key there.
		_ = registry.DeleteKey(registry.CURRENT_USER, scratchInternetSettingsParent)
	})

	// A key left by an aborted earlier run would hold its value.
	_ = registry.DeleteKey(registry.CURRENT_USER, path)
	if previous.Present {
		require.NoError(t, autoConfigURLAction{value: previous}.Run())
	}
	return &notified
}

func readScratchAutoConfigURL(t *testing.T) autoConfigURL {
	t.Helper()
	cfg, err := readAutoConfigURL()
	require.NoError(t, err)
	return cfg
}

func TestSysProxyJobs_ApplyAndReset(t *testing.T) {
	const pacURL = "http://127.0.0.1:8081/spoofdpi.pac"
	tcs := []struct {
		name     string
		previous autoConfigURL
	}{
		{name: "no previous URL"},
		{
			name: "previous URL",
			previous: autoConfigURL{
				Present: true, URL: "http://wpad.example/proxy.pac", Type: registry.SZ,
			},
		},
		{
			name: "previous expandable URL",
			previous: autoConfigURL{
				Present: true, URL: `file://%USERPROFILE%\proxy.pac`, Type: registry.EXPAND_SZ,
			},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			notified := useScratchInternetSettings(t, tc.previous, nil)
			previous := readScratchAutoConfigURL(t)
			require.Equal(t, tc.previous, previous)
			ours := autoConfigURL{Present: true, URL: pacURL, Type: registry.SZ}

			applied, err := ApplyJobs(zerolog.Nop(), sysProxyJobs(pacURL, previous))
			require.NoError(t, err)
			assert.Equal(t, ours, readScratchAutoConfigURL(t))

			ResetJobs(zerolog.Nop(), applied)
			assert.Equal(t, tc.previous, readScratchAutoConfigURL(t))
			// WinINet hears of each change once it is made.
			assert.Equal(t, []autoConfigURL{ours, tc.previous}, *notified)
		})
	}
}

func TestSysProxyJobs_ResetLeavesAChangedURL(t *testing.T) {
	const pacURL = "http://127.0.0.1:8081/spoofdpi.pac"
	previous := autoConfigURL{
		Present: true, URL: "http://wpad.example/proxy.pac", Type: registry.SZ,
	}
	tcs := []struct {
		name    string
		changed autoConfigURL
		wantLog string
	}{
		{
			name: "another URL",
			changed: autoConfigURL{
				Present: true, URL: "http://127.0.0.1:8082/spoofdpi.pac", Type: registry.SZ,
			},
			wantLog: "changed during the run to http://127.0.0.1:8082/spoofdpi.pac",
		},
		{name: "deleted", wantLog: "deleted during the run"},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			useScratchInternetSettings(t, previous, nil)
			applied, err := ApplyJobs(zerolog.Nop(), sysProxyJobs(pacURL, previous))
			require.NoError(t, err)
			require.NoError(t, autoConfigURLAction{value: tc.changed}.Run())

			var logs bytes.Buffer
			ResetJobs(zerolog.New(&logs), applied)

			assert.Equal(t, tc.changed, readScratchAutoConfigURL(t))
			assert.Contains(t, logs.String(), tc.wantLog)
			assert.Contains(t, logs.String(), `"level":"warn"`)

			// The run's URL is gone, so nothing is left to warn about.
			setThisRunPACURL(pacURL)
			t.Cleanup(func() { setThisRunPACURL("") })
			var after bytes.Buffer
			checkSystemProxyLeftoversAfterReset(zerolog.New(&after))
			assert.Empty(t, after.String())
		})
	}
}

func TestSysProxyJobs_ResetSpoofdpiPrevious(t *testing.T) {
	const pacURL = "http://127.0.0.1:8081/spoofdpi.pac"
	live := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set(pacMarkerHeader, pacMarkerValue)
		}),
	)
	defer live.Close()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	deadURL := "http://" + l.Addr().String() + "/spoofdpi.pac"
	require.NoError(t, l.Close())

	livePrevious := autoConfigURL{
		Present: true, URL: live.URL + "/spoofdpi.pac", Type: registry.SZ,
	}
	tcs := []struct {
		name     string
		previous autoConfigURL
		want     autoConfigURL
	}{
		{
			name:     "dead",
			previous: autoConfigURL{Present: true, URL: deadURL, Type: registry.SZ},
		},
		{name: "live", previous: livePrevious, want: livePrevious},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			useScratchInternetSettings(t, tc.previous, nil)
			applied, err := ApplyJobs(zerolog.Nop(), sysProxyJobs(pacURL, tc.previous))
			require.NoError(t, err)

			var logs bytes.Buffer
			ResetJobs(zerolog.New(&logs), applied)

			assert.Equal(t, tc.want, readScratchAutoConfigURL(t))
			assert.NotContains(t, logs.String(), `"level":"warn"`)
		})
	}
}

func TestSetupSystemProxy(t *testing.T) {
	previous := autoConfigURL{
		Present: true, URL: "http://wpad.example/proxy.pac", Type: registry.SZ,
	}
	useScratchInternetSettings(t, previous, nil)
	t.Cleanup(func() { setThisRunPACURL("") })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	jobs, err := setupSystemProxy(ctx, zerolog.Nop(), "PROXY 127.0.0.1:8080")
	require.NoError(t, err)

	thisRunPACURL.Lock()
	pacURL := thisRunPACURL.url
	thisRunPACURL.Unlock()
	assert.True(t, spoofdpiPACURL.MatchString(pacURL), pacURL)
	assert.Equal(t, sysProxyJobs(pacURL, previous), jobs)
	// setupSystemProxy changes nothing by itself.
	assert.Equal(t, previous, readScratchAutoConfigURL(t))
	assert.Equal(t, pacLive, probePAC(pacURL).kind)

	cancel()
	assert.Eventually(t, func() bool {
		return probePAC(pacURL).kind == pacDead
	}, 10*time.Second, 50*time.Millisecond)
}

func TestSysProxyJobs_NotifyFailureKeepsTheURL(t *testing.T) {
	const pacURL = "http://127.0.0.1:8081/spoofdpi.pac"
	useScratchInternetSettings(t, autoConfigURL{}, errors.New("no wininet"))

	var logs bytes.Buffer
	applied, err := ApplyJobs(zerolog.New(&logs), sysProxyJobs(pacURL, autoConfigURL{}))
	require.NoError(t, err)
	assert.Contains(t, logs.String(), "optional network job failed")
	assert.Equal(t,
		autoConfigURL{Present: true, URL: pacURL, Type: registry.SZ},
		readScratchAutoConfigURL(t))

	ResetJobs(zerolog.Nop(), applied)
	assert.Equal(t, autoConfigURL{}, readScratchAutoConfigURL(t))
}

func TestReadAutoConfigURL_MissingKey(t *testing.T) {
	useScratchInternetSettings(t, autoConfigURL{}, nil)

	assert.Equal(t, autoConfigURL{}, readScratchAutoConfigURL(t))
}

func TestAutoConfigURLAction_String(t *testing.T) {
	const key = `"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings"`
	assert.Equal(
		t,
		`reg add `+key+` /v AutoConfigURL /t REG_SZ /d "http://127.0.0.1:1/spoofdpi.pac" /f`,
		autoConfigURLAction{value: autoConfigURL{
			Present: true, URL: "http://127.0.0.1:1/spoofdpi.pac", Type: registry.SZ,
		}}.String(),
	)
	assert.Equal(t,
		`reg delete `+key+` /v AutoConfigURL /f`,
		autoConfigURLAction{}.String())
}

func TestCleanSystemProxyLeftovers_DecisionTable(t *testing.T) {
	live := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set(pacMarkerHeader, pacMarkerValue)
		}),
	)
	defer live.Close()
	other := httptest.NewServer(
		http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}),
	)
	defer other.Close()
	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		<-release
	}))
	defer slow.Close()
	defer close(release)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	deadAddr := l.Addr().String()
	require.NoError(t, l.Close())

	tcs := []struct {
		name       string
		url        string
		wantRemove bool
		wantLog    string
	}{
		{name: "dead", url: "http://" + deadAddr + "/spoofdpi.pac", wantRemove: true},
		{name: "dead old path", url: "http://" + deadAddr + "/proxy.pac", wantRemove: true},
		{
			name:    "live",
			url:     live.URL + "/spoofdpi.pac",
			wantLog: "belongs to a running spoofdpi",
		},
		{
			name:    "reused port",
			url:     other.URL + "/spoofdpi.pac",
			wantLog: "without the spoofdpi marker",
		},
		{name: "foreign tool", url: "http://" + deadAddr + "/foreign.pac"},
		{
			name:    "slow",
			url:     slow.URL + "/spoofdpi.pac",
			wantLog: "did not answer within " + pacProbeTimeout.String(),
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			set := autoConfigURL{Present: true, URL: tc.url, Type: registry.SZ}
			notified := useScratchInternetSettings(t, set, nil)

			var logs bytes.Buffer
			CleanSystemProxyLeftovers(zerolog.New(&logs))

			assert.Contains(t, logs.String(), tc.wantLog)
			if tc.wantRemove {
				assert.Equal(t, autoConfigURL{}, readScratchAutoConfigURL(t))
				assert.Equal(t, []autoConfigURL{{}}, *notified)
			} else {
				assert.Equal(t, set, readScratchAutoConfigURL(t))
				assert.Empty(t, *notified)
			}
		})
	}

	t.Run("no URL", func(t *testing.T) {
		notified := useScratchInternetSettings(t, autoConfigURL{}, nil)

		var logs bytes.Buffer
		CleanSystemProxyLeftovers(zerolog.New(&logs))

		assert.Empty(t, logs.String())
		assert.Empty(t, *notified)
	})
}

func TestCheckSystemProxyLeftoversAfterReset(t *testing.T) {
	const pacURL = "http://127.0.0.1:9/spoofdpi.pac"
	tcs := []struct {
		name     string
		current  autoConfigURL
		wantWarn bool
	}{
		{
			name:     "still set to this run's URL",
			current:  autoConfigURL{Present: true, URL: pacURL, Type: registry.SZ},
			wantWarn: true,
		},
		{name: "deleted"},
		{
			name: "another URL",
			current: autoConfigURL{
				Present: true, URL: "http://127.0.0.1:10/spoofdpi.pac", Type: registry.SZ,
			},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			notified := useScratchInternetSettings(t, tc.current, nil)
			setThisRunPACURL(pacURL)
			t.Cleanup(func() { setThisRunPACURL("") })

			var logs bytes.Buffer
			checkSystemProxyLeftoversAfterReset(zerolog.New(&logs))

			assert.Equal(t, tc.current, readScratchAutoConfigURL(t))
			assert.Empty(t, *notified)
			if tc.wantWarn {
				assert.Contains(t, logs.String(), `"level":"warn"`)
				assert.Contains(t, logs.String(), "reg delete")
			} else {
				assert.Empty(t, logs.String())
			}
		})
	}
}

func TestAutoConfigURLLeftover(t *testing.T) {
	const url = "http://127.0.0.1:1/spoofdpi.pac"
	const manual = `reg delete ` +
		`"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings"` +
		` /v AutoConfigURL /f`

	kept := autoConfigURLLeftover(url, "kept")
	assert.Nil(t, kept.Remove)
	assert.Contains(t, kept.Description, "kept")
	assert.Equal(t, manual, kept.ManualCommand)

	t.Run("notify failure", func(t *testing.T) {
		set := autoConfigURL{Present: true, URL: url, Type: registry.SZ}
		useScratchInternetSettings(t, set, errors.New("no wininet"))

		err := autoConfigURLLeftover(url, "").Remove()
		require.ErrorContains(t, err, "WinINet was not notified")
		assert.Equal(t, autoConfigURL{}, readScratchAutoConfigURL(t))
	})
}
