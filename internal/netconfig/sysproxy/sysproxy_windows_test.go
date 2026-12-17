package sysproxy

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/netconfig"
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

			applied, err := netconfig.ApplyJobs(zerolog.Nop(), sysProxyJobs(pacURL, previous))
			require.NoError(t, err)
			assert.Equal(t, ours, readScratchAutoConfigURL(t))

			netconfig.ResetJobs(zerolog.Nop(), applied)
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
			applied, err := netconfig.ApplyJobs(zerolog.Nop(), sysProxyJobs(pacURL, previous))
			require.NoError(t, err)
			require.NoError(t, autoConfigURLAction{value: tc.changed}.Run())

			var logs bytes.Buffer
			netconfig.ResetJobs(zerolog.New(&logs), applied)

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

func TestSysProxyJobs_ResetReencodedQuery(t *testing.T) {
	const pacURL = "http://127.0.0.1:8081/spoofdpi.pac?" +
		"prev=http%3A%2F%2Fwpad.example%2Fa+b.pac&type=expand_sz"
	previous := autoConfigURL{
		Present: true, URL: "http://wpad.example/a b.pac", Type: registry.EXPAND_SZ,
	}
	tcs := []struct {
		name        string
		current     string
		wantRestore bool
	}{
		{
			name:        "same query, other encoding and order",
			current:     "http://127.0.0.1:8081/spoofdpi.pac?type=expand_sz&prev=http%3a%2f%2fwpad.example%2fa%20b.pac",
			wantRestore: true,
		},
		{
			name:    "other query",
			current: "http://127.0.0.1:8081/spoofdpi.pac?prev=http%3A%2F%2Fwpad.example%2Fa+b.pac",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			current := autoConfigURL{Present: true, URL: tc.current, Type: registry.SZ}
			useScratchInternetSettings(t, current, nil)

			err := restoreAutoConfigURLAction{pacURL: pacURL, previous: previous}.Run()

			if tc.wantRestore {
				require.NoError(t, err)
				assert.Equal(t, previous, readScratchAutoConfigURL(t))
			} else {
				require.ErrorContains(t, err, "changed during the run")
				assert.Equal(t, current, readScratchAutoConfigURL(t))
			}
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
	useFakePACProbe(t).markDead(t, deadURL)

	livePrevious := autoConfigURL{
		Present: true, URL: live.URL + "/spoofdpi.pac", Type: registry.SZ,
	}
	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		<-release
	}))
	defer slow.Close()
	defer close(release)
	slowPrevious := autoConfigURL{
		Present: true,
		URL:     slow.URL + "/spoofdpi.pac?prev=http%3A%2F%2Fwpad.example%2Fproxy.pac",
		Type:    registry.SZ,
	}
	userPrevious := autoConfigURL{
		Present: true, URL: `file://%USERPROFILE%\proxy.pac`, Type: registry.EXPAND_SZ,
	}
	tcs := []struct {
		name     string
		previous autoConfigURL
		want     autoConfigURL
		// timedProbes are probed by the real probe, and how long each takes
		// logged, before the reset, to show the latency of a refused
		// connection on the host.
		timedProbes []string
	}{
		{
			name:     "dead",
			previous: autoConfigURL{Present: true, URL: deadURL, Type: registry.SZ},
		},
		{name: "live", previous: livePrevious, want: livePrevious},
		{name: "unknown", previous: slowPrevious, want: slowPrevious},
		{
			name: "dead carrying an unknown URL",
			previous: autoConfigURL{
				Present: true,
				URL:     deadURL + "?prev=" + url.QueryEscape(slowPrevious.URL),
				Type:    registry.SZ,
			},
			want: slowPrevious,
		},
		{
			name: "dead carrying a URL",
			previous: autoConfigURL{
				Present: true,
				URL: deadURL + "?prev=" + url.QueryEscape(userPrevious.URL) +
					"&type=expand_sz",
				Type: registry.SZ,
			},
			want: userPrevious,
		},
		{
			name: "dead carrying a dead URL carrying a URL",
			previous: autoConfigURL{
				Present: true,
				URL: deadURL + "?prev=" + url.QueryEscape(
					deadURL+"?prev="+url.QueryEscape(userPrevious.URL)+"&type=expand_sz",
				),
				Type: registry.SZ,
			},
			want:        userPrevious,
			timedProbes: []string{deadURL, deadURL},
		},
		{
			name: "dead carrying a live URL",
			previous: autoConfigURL{
				Present: true,
				URL:     deadURL + "?prev=" + url.QueryEscape(livePrevious.URL),
				Type:    registry.SZ,
			},
			want: livePrevious,
		},
		{
			name: "dead carrying an invalid URL",
			previous: autoConfigURL{
				Present: true, URL: deadURL + "?prev=cmd.exe", Type: registry.SZ,
			},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			useScratchInternetSettings(t, tc.previous, nil)
			applied, err := netconfig.ApplyJobs(
				zerolog.Nop(),
				sysProxyJobs(pacURL, tc.previous),
			)
			require.NoError(t, err)

			for _, u := range tc.timedProbes {
				start := time.Now()
				state := probePACServer(u, pacProbeTimeout)
				t.Logf("probe of %s: %v in %s", u, state.kind, time.Since(start))
			}

			var logs bytes.Buffer
			start := time.Now()
			netconfig.ResetJobs(zerolog.New(&logs), applied)
			t.Logf("reset took %s", time.Since(start))

			// The probes of one reset take pacUnwrapTimeout at most.
			assert.Less(t, time.Since(start), pacUnwrapTimeout+time.Second)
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
	carried, ok := previousAutoConfigURL(pacURL)
	assert.True(t, ok)
	assert.Equal(t, previous, carried)
	assert.Equal(t, sysProxyJobs(pacURL, previous), jobs)
	// setupSystemProxy changes nothing by itself.
	assert.Equal(t, previous, readScratchAutoConfigURL(t))
	assert.Equal(t, pacLive, probePACServer(pacURL, pacProbeTimeout).kind)

	cancel()
	stopped := assert.Eventually(t, func() bool {
		return probePACServer(pacURL, pacProbeTimeout).kind == pacDead
	}, 10*time.Second, 50*time.Millisecond)
	if !stopped {
		u, err := url.Parse(pacURL)
		require.NoError(t, err)
		if !refusesConnections(u.Host) {
			t.Logf("%s still accepts connections: the PAC server still runs, "+
				"or another listener took its port after it stopped", u.Host)
		}
	}
}

func TestAutoConfigPACURL(t *testing.T) {
	const pacURL = "http://127.0.0.1:53157/spoofdpi.pac"
	tcs := []struct {
		name        string
		previous    autoConfigURL
		wantCarried bool
	}{
		{
			name: "REG_SZ",
			previous: autoConfigURL{
				Present: true, URL: "http://wpad.example/proxy.pac", Type: registry.SZ,
			},
			wantCarried: true,
		},
		{
			name: "REG_EXPAND_SZ",
			previous: autoConfigURL{
				Present: true, URL: `file://%USERPROFILE%\proxy.pac`, Type: registry.EXPAND_SZ,
			},
			wantCarried: true,
		},
		{
			name: "special characters",
			previous: autoConfigURL{
				Present: true,
				URL:     "https://wpad.example/a b/p.pac?x=1&type=expand_sz#f",
				Type:    registry.SZ,
			},
			wantCarried: true,
		},
		{name: "absent"},
		{
			name:     "empty",
			previous: autoConfigURL{Present: true, Type: registry.SZ},
		},
		{
			name: "other scheme",
			previous: autoConfigURL{
				Present: true, URL: `\\server\share\proxy.pac`, Type: registry.SZ,
			},
		},
		{
			name: "too long",
			previous: autoConfigURL{
				Present: true,
				URL:     "http://wpad.example/" + strings.Repeat("a", maxPACURLLength),
				Type:    registry.SZ,
			},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			got := autoConfigPACURL(zerolog.Nop(), pacURL, tc.previous)

			assert.True(t, spoofdpiPACURL.MatchString(got), got)
			carried, ok := previousAutoConfigURL(got)
			assert.Equal(t, tc.wantCarried, ok)
			if tc.wantCarried {
				assert.Equal(t, tc.previous, carried)
			} else {
				assert.Equal(t, pacURL, got)
			}
		})
	}
}

func TestPreviousAutoConfigURL(t *testing.T) {
	const pacURL = "http://127.0.0.1:53157/spoofdpi.pac"
	const prev = "prev=http%3A%2F%2Fwpad.example%2Fproxy.pac"
	tcs := []struct {
		name   string
		pacURL string
		want   autoConfigURL
		wantOK bool
	}{
		{
			name:   "REG_SZ",
			pacURL: pacURL + "?" + prev,
			want: autoConfigURL{
				Present: true, URL: "http://wpad.example/proxy.pac", Type: registry.SZ,
			},
			wantOK: true,
		},
		{
			name:   "REG_EXPAND_SZ",
			pacURL: pacURL + "?" + prev + "&type=expand_sz",
			want: autoConfigURL{
				Present: true, URL: "http://wpad.example/proxy.pac", Type: registry.EXPAND_SZ,
			},
			wantOK: true,
		},
		{name: "older version", pacURL: pacURL},
		{name: "odd type", pacURL: pacURL + "?" + prev + "&type=binary"},
		{name: "invalid URL", pacURL: pacURL + "?prev=C%3A%5Cproxy.pac"},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := previousAutoConfigURL(tc.pacURL)

			assert.Equal(t, tc.wantOK, ok)
			assert.Equal(t, tc.want, got)
		})
	}
}

// proxyRun is a run of spoofdpi in a proxy mode on the scratch key of the
// test: setupSystemProxy serves its PAC file, and its jobs are applied.
type proxyRun struct {
	cancel  context.CancelFunc
	pacURL  string
	probe   *fakePACProbe
	applied []netconfig.NetworkJob
}

func startProxyRun(t *testing.T, probe *fakePACProbe) *proxyRun {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	t.Cleanup(func() { setThisRunPACURL("") })
	jobs, err := setupSystemProxy(ctx, zerolog.Nop(), "PROXY 127.0.0.1:1")
	require.NoError(t, err)
	applied, err := netconfig.ApplyJobs(zerolog.Nop(), jobs)
	require.NoError(t, err)
	return &proxyRun{
		cancel:  cancel,
		pacURL:  readScratchAutoConfigURL(t).URL,
		probe:   probe,
		applied: applied,
	}
}

// stop ends the run the way spoofdpi exits: it restores the configuration,
// then its PAC server stops.
func (r *proxyRun) stop(t *testing.T) {
	t.Helper()
	netconfig.ResetJobs(zerolog.Nop(), r.applied)
	r.crash(t)
}

// crash ends the run without restoring the configuration: its PAC server
// stops, and the fake probe finds it dead from then on.
func (r *proxyRun) crash(t *testing.T) {
	t.Helper()
	r.cancel()
	r.probe.markDead(t, r.pacURL)
}

func TestSysProxyJobs_PreviousComesBackAfterRuns(t *testing.T) {
	original := autoConfigURL{
		Present: true, URL: "http://wpad.example/wpad.dat", Type: registry.SZ,
	}
	cleanLeftovers := func() { CleanLeftovers(zerolog.Nop()) }
	tcs := []struct {
		name     string
		original autoConfigURL
		runs     func(t *testing.T, probe *fakePACProbe)
		want     autoConfigURL
	}{
		{
			name:     "crash, then a start",
			original: original,
			runs: func(t *testing.T, probe *fakePACProbe) {
				startProxyRun(t, probe).crash(t)
				cleanLeftovers()
			},
			want: original,
		},
		{
			name: "crash with a REG_EXPAND_SZ URL",
			original: autoConfigURL{
				Present: true, URL: `file://%USERPROFILE%\proxy.pac`, Type: registry.EXPAND_SZ,
			},
			runs: func(t *testing.T, probe *fakePACProbe) {
				startProxyRun(t, probe).crash(t)
				cleanLeftovers()
			},
			want: autoConfigURL{
				Present: true, URL: `file://%USERPROFILE%\proxy.pac`, Type: registry.EXPAND_SZ,
			},
		},
		{
			name:     "overlap, A stops first",
			original: original,
			runs: func(t *testing.T, probe *fakePACProbe) {
				a := startProxyRun(t, probe)
				b := startProxyRun(t, probe)
				a.stop(t)
				b.stop(t)
			},
			want: original,
		},
		{
			name:     "overlap, B stops first",
			original: original,
			runs: func(t *testing.T, probe *fakePACProbe) {
				a := startProxyRun(t, probe)
				b := startProxyRun(t, probe)
				b.stop(t)
				a.stop(t)
			},
			want: original,
		},
		{
			name:     "overlap, both crash",
			original: original,
			runs: func(t *testing.T, probe *fakePACProbe) {
				a := startProxyRun(t, probe)
				b := startProxyRun(t, probe)
				a.crash(t)
				b.crash(t)
				cleanLeftovers()
			},
			want: original,
		},
		{
			name:     "overlap, B crashes while A runs",
			original: original,
			runs: func(t *testing.T, probe *fakePACProbe) {
				a := startProxyRun(t, probe)
				startProxyRun(t, probe).crash(t)
				cleanLeftovers()
				// A's live URL is back, so A restores the original.
				a.stop(t)
			},
			want: original,
		},
		{
			name: "crash without a previous URL",
			runs: func(t *testing.T, probe *fakePACProbe) {
				startProxyRun(t, probe).crash(t)
				cleanLeftovers()
			},
		},
		{
			name: "crash with a previous URL too long to carry",
			original: autoConfigURL{
				Present: true,
				URL:     "http://wpad.example/" + strings.Repeat("a", maxPACURLLength),
				Type:    registry.SZ,
			},
			runs: func(t *testing.T, probe *fakePACProbe) {
				startProxyRun(t, probe).crash(t)
				cleanLeftovers()
			},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			useScratchInternetSettings(t, tc.original, nil)

			tc.runs(t, useFakePACProbe(t))

			assert.Equal(t, tc.want, readScratchAutoConfigURL(t))
		})
	}
}

// TestCleanLeftovers_CrashKeepsExpandString checks the values
// spoofdpi writes. On a real system, WinINet rewrites AutoConfigURL as
// REG_SZ, keeping its text, once it is notified of the change.
func TestCleanLeftovers_CrashKeepsExpandString(t *testing.T) {
	original := autoConfigURL{
		Present: true, URL: `file://%USERPROFILE%\proxy.pac`, Type: registry.EXPAND_SZ,
	}
	notified := useScratchInternetSettings(t, original, nil)
	probe := useFakePACProbe(t)

	first := startProxyRun(t, probe)
	carried, ok := previousAutoConfigURL(first.pacURL)
	require.True(t, ok, first.pacURL)
	assert.Equal(t, original, carried, "carried by the first run")
	first.crash(t)

	CleanLeftovers(zerolog.Nop())
	assert.Equal(t, original, readScratchAutoConfigURL(t), "after the clean-up")

	second := startProxyRun(t, probe)
	carried, ok = previousAutoConfigURL(second.pacURL)
	require.True(t, ok, second.pacURL)
	assert.Equal(t, original, carried, "carried by the second run")
	second.stop(t)

	assert.Equal(t, original, readScratchAutoConfigURL(t), "after the second run")
	ours := func(pacURL string) autoConfigURL {
		return autoConfigURL{Present: true, URL: pacURL, Type: registry.SZ}
	}
	assert.Equal(t,
		[]autoConfigURL{ours(first.pacURL), original, ours(second.pacURL), original},
		*notified,
		"the value at each notification")
}

func TestSysProxyJobs_NotifyFailureKeepsTheURL(t *testing.T) {
	const pacURL = "http://127.0.0.1:8081/spoofdpi.pac"
	useScratchInternetSettings(t, autoConfigURL{}, errors.New("no wininet"))

	var logs bytes.Buffer
	applied, err := netconfig.ApplyJobs(
		zerolog.New(&logs),
		sysProxyJobs(pacURL, autoConfigURL{}),
	)
	require.NoError(t, err)
	assert.Contains(t, logs.String(), "optional network job failed")
	assert.Equal(t,
		autoConfigURL{Present: true, URL: pacURL, Type: registry.SZ},
		readScratchAutoConfigURL(t))

	netconfig.ResetJobs(zerolog.Nop(), applied)
	assert.Equal(t, autoConfigURL{}, readScratchAutoConfigURL(t))
}

func TestReadAutoConfigURL_MissingKey(t *testing.T) {
	useScratchInternetSettings(t, autoConfigURL{}, nil)

	assert.Equal(t, autoConfigURL{}, readScratchAutoConfigURL(t))
}

func TestAutoConfigURLAction_String(t *testing.T) {
	const set = `New-ItemProperty -LiteralPath ` +
		`'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' ` +
		`-Name AutoConfigURL `
	tcs := []struct {
		name  string
		value autoConfigURL
		want  string
	}{
		{
			name:  "absent",
			value: autoConfigURL{},
			want: `reg delete ` +
				`"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings"` +
				` /v AutoConfigURL /f`,
		},
		{
			name: "REG_SZ",
			value: autoConfigURL{
				Present: true, URL: "http://127.0.0.1:1/spoofdpi.pac", Type: registry.SZ,
			},
			want: set + `-PropertyType String -Value 'http://127.0.0.1:1/spoofdpi.pac' -Force`,
		},
		{
			name: "REG_EXPAND_SZ keeps its variables",
			value: autoConfigURL{
				Present: true, URL: `file://%USERPROFILE%\proxy.pac`, Type: registry.EXPAND_SZ,
			},
			want: set + `-PropertyType ExpandString ` +
				`-Value 'file://%USERPROFILE%\proxy.pac' -Force`,
		},
		{
			name: "cmd and PowerShell syntax stays literal",
			value: autoConfigURL{
				Present: true,
				URL:     `http://x/" & calc & "$(calc)$env:TEMP%PATH%;a`,
				Type:    registry.SZ,
			},
			want: set + `-PropertyType String ` +
				`-Value 'http://x/" & calc & "$(calc)$env:TEMP%PATH%;a' -Force`,
		},
		{
			name: "quotes are doubled",
			value: autoConfigURL{
				Present: true,
				URL:     "http://x/'; calc; '\u2018\u2019\u201a\u201b",
				Type:    registry.SZ,
			},
			want: set + `-PropertyType String ` +
				"-Value 'http://x/''; calc; ''\u2018\u2018\u2019\u2019\u201a\u201a\u201b\u201b' -Force",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, autoConfigURLAction{value: tc.value}.String())
		})
	}
}

func TestCleanLeftovers_DecisionTable(t *testing.T) {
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
	const deadAddr = "127.0.0.1:9"
	useFakePACProbe(t).markDead(t, "http://"+deadAddr)

	deadPAC := "http://" + deadAddr + "/spoofdpi.pac"
	userURL := autoConfigURL{
		Present: true, URL: `file://%USERPROFILE%\proxy.pac`, Type: registry.EXPAND_SZ,
	}
	liveURL := autoConfigURL{
		Present: true,
		URL:     live.URL + "/spoofdpi.pac",
		Type:    registry.SZ,
	}
	tcs := []struct {
		name       string
		url        string
		wantRemove bool
		// wantRestore is what removing the URL restores; absent deletes it.
		wantRestore autoConfigURL
		wantLog     string
	}{
		{name: "dead", url: "http://" + deadAddr + "/spoofdpi.pac", wantRemove: true},
		{name: "dead old path", url: "http://" + deadAddr + "/proxy.pac", wantRemove: true},
		{
			name: "dead carrying a URL",
			url: deadPAC + "?prev=" + url.QueryEscape(
				userURL.URL,
			) + "&type=expand_sz",
			wantRemove:  true,
			wantRestore: userURL,
		},
		{
			name:        "dead carrying a live URL",
			url:         deadPAC + "?prev=" + url.QueryEscape(liveURL.URL),
			wantRemove:  true,
			wantRestore: liveURL,
		},
		{
			name:       "dead carrying an invalid URL",
			url:        deadPAC + "?prev=%5C%5Cserver%5Cshare",
			wantRemove: true,
		},
		{
			name: "dead carrying a URL too long",
			url: deadPAC + "?prev=http%3A%2F%2Fa%2F" +
				strings.Repeat("a", maxPACURLLength),
			wantRemove: true,
		},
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
			CleanLeftovers(zerolog.New(&logs))

			assert.Contains(t, logs.String(), tc.wantLog)
			if tc.wantRemove {
				assert.Equal(t, tc.wantRestore, readScratchAutoConfigURL(t))
				assert.Equal(t, []autoConfigURL{tc.wantRestore}, *notified)
			} else {
				assert.Equal(t, set, readScratchAutoConfigURL(t))
				assert.Empty(t, *notified)
			}
		})
	}

	t.Run("no URL", func(t *testing.T) {
		notified := useScratchInternetSettings(t, autoConfigURL{}, nil)

		var logs bytes.Buffer
		CleanLeftovers(zerolog.New(&logs))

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

func TestCheckSystemProxyLeftoversAfterReset_ManualCommandRestoresCarried(
	t *testing.T,
) {
	const pacURL = "http://127.0.0.1:9/spoofdpi.pac?" +
		"prev=http%3A%2F%2Fwpad.example%2Fproxy.pac"
	current := autoConfigURL{Present: true, URL: pacURL, Type: registry.SZ}
	notified := useScratchInternetSettings(t, current, nil)
	setThisRunPACURL(pacURL)
	t.Cleanup(func() { setThisRunPACURL("") })

	var logs bytes.Buffer
	checkSystemProxyLeftoversAfterReset(zerolog.New(&logs))

	assert.Equal(t, current, readScratchAutoConfigURL(t))
	assert.Empty(t, *notified)
	assert.Contains(t, logs.String(), "New-ItemProperty")
	assert.Contains(t, logs.String(), "'http://wpad.example/proxy.pac'")
	assert.Contains(t, logs.String(), "the manual command runs in PowerShell")
}

func TestAutoConfigURLLeftover(t *testing.T) {
	const pacURL = "http://127.0.0.1:1/spoofdpi.pac"
	const manual = `reg delete ` +
		`"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings"` +
		` /v AutoConfigURL /f`

	kept := autoConfigURLLeftover(pacURL, autoConfigURL{}, "kept")
	assert.Nil(t, kept.Remove)
	assert.Contains(t, kept.Description, "kept")
	assert.Equal(t, manual, kept.ManualCommand)

	keptWithPrevious := autoConfigURLLeftover(pacURL, autoConfigURL{
		Present: true, URL: "http://wpad.example/proxy.pac", Type: registry.SZ,
	}, "kept")
	assert.Nil(t, keptWithPrevious.Remove)
	assert.Contains(
		t,
		keptWithPrevious.Description,
		"previously http://wpad.example/proxy.pac",
	)
	assert.NotContains(t, keptWithPrevious.Description, "PowerShell")
	assert.Equal(t, manual, keptWithPrevious.ManualCommand)

	t.Run("restores previous", func(t *testing.T) {
		previous := autoConfigURL{
			Present: true, URL: "http://wpad.example/proxy.pac", Type: registry.SZ,
		}
		set := autoConfigURL{Present: true, URL: pacURL, Type: registry.SZ}
		notified := useScratchInternetSettings(t, set, nil)

		l := autoConfigURLLeftover(pacURL, previous, "")
		assert.Contains(t, l.Description, "previously http://wpad.example/proxy.pac")
		assert.Contains(t, l.Description, "the manual command runs in PowerShell")
		assert.Equal(t, autoConfigURLAction{value: previous}.String(), l.ManualCommand)
		require.NoError(t, l.Remove())
		assert.Equal(t, previous, readScratchAutoConfigURL(t))
		assert.Equal(t, []autoConfigURL{previous}, *notified)
	})

	t.Run("notify failure", func(t *testing.T) {
		set := autoConfigURL{Present: true, URL: pacURL, Type: registry.SZ}
		useScratchInternetSettings(t, set, errors.New("no wininet"))

		err := autoConfigURLLeftover(pacURL, autoConfigURL{}, "").Remove()
		require.ErrorContains(t, err, "WinINet was not notified")
		assert.Equal(t, autoConfigURL{}, readScratchAutoConfigURL(t))
	})
}
