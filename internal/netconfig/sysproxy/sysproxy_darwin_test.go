//go:build darwin

package sysproxy

import (
	"bytes"
	"errors"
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
	"github.com/xvzc/spoofdpi/internal/sysnet/egress"
)

func TestSysProxyJobs_ServiceNameIsOneArgument(t *testing.T) {
	const pacURL = "http://127.0.0.1:8081/spoofdpi.pac"
	for _, service := range []string{"USB 10/100/1000 LAN", "Bob's Wi-Fi"} {
		t.Run(service, func(t *testing.T) {
			previous := autoProxyConfig{URL: "(null)"}
			jobs := sysProxyJobs(service, pacURL, previous)

			// No WPAD (-setproxyautodiscovery) job.
			assert.Equal(t, []netconfig.NetworkJob{{
				Description: "set auto proxy URL",
				Apply:       networksetupAction{"-setautoproxyurl", service, pacURL},
				Reset: restoreAutoProxyAction{
					service: service, pacURL: pacURL, previous: previous,
				},
			}}, jobs)
		})
	}
}

func TestParseNetworkServices(t *testing.T) {
	out := "An asterisk (*) denotes that a network service is disabled.\n" +
		"Wi-Fi\n*Thunderbolt Bridge\nUSB 10/100/1000 LAN\n\n"
	assert.Equal(t,
		[]string{"Wi-Fi", "Thunderbolt Bridge", "USB 10/100/1000 LAN"},
		parseNetworkServices(out))
}

func TestParseAutoProxy(t *testing.T) {
	tests := map[string]autoProxyConfig{
		"URL: http://127.0.0.1:64136/proxy.pac\nEnabled: No\n": {
			URL: "http://127.0.0.1:64136/proxy.pac",
		},
		"URL: http://127.0.0.1:64136/spoofdpi.pac\nEnabled: Yes\n": {
			URL: "http://127.0.0.1:64136/spoofdpi.pac", Enabled: true,
		},
		"URL: (null)\nEnabled: No\n": {URL: "(null)"},
	}
	for out, want := range tests {
		assert.Equal(t, want, parseAutoProxy(out), out)
	}
}

// fakeNetworksetup replaces runNetworksetup with a fake over the given
// services (name to getautoproxyurl output) and records the commands that
// change state. A service whose output is "error" fails to be read, one whose
// output starts with "** Error" fails with exit status 0, and setting a
// service's URL or state rewrites its output the way networksetup would.
func fakeNetworksetup(t *testing.T, services map[string]string) *[][]string {
	t.Helper()
	var changes [][]string
	orig := runNetworksetup
	t.Cleanup(func() { runNetworksetup = orig })
	runNetworksetup = func(args ...string) (string, error) {
		switch args[0] {
		case "-listallnetworkservices":
			out := "An asterisk (*) denotes that a network service is disabled.\n"
			for name := range services {
				out += name + "\n"
			}
			return out, nil
		case "-getautoproxyurl":
			out, ok := services[args[1]]
			if !ok || out == "error" {
				return "", errors.New("cannot read")
			}
			return out, nil
		}
		changes = append(changes, args)
		cfg := parseAutoProxy(services[args[1]])
		switch args[0] {
		case "-setautoproxyurl":
			cfg = autoProxyConfig{URL: args[2], Enabled: true}
		case "-setautoproxystate":
			cfg.Enabled = args[2] == "on"
		}
		services[args[1]] = fakeAutoProxyOutput(cfg)
		return "", nil
	}
	return &changes
}

// fakeAutoProxyOutput returns the networksetup -getautoproxyurl output of
// cfg.
func fakeAutoProxyOutput(cfg autoProxyConfig) string {
	enabled := "No"
	if cfg.Enabled {
		enabled = "Yes"
	}
	return "URL: " + cfg.URL + "\nEnabled: " + enabled + "\n"
}

func TestRestoreAutoProxyAction(t *testing.T) {
	const pacURL = "http://127.0.0.1:8081/spoofdpi.pac"
	const userURL = "http://wpad.example/proxy.pac"
	ours := autoProxyConfig{URL: pacURL, Enabled: true}
	live := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set(pacMarkerHeader, pacMarkerValue)
		}),
	)
	defer live.Close()
	liveURL := live.URL + "/spoofdpi.pac"
	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		<-release
	}))
	defer slow.Close()
	defer close(release)
	slowURL := slow.URL + "/spoofdpi.pac?enabled=1&prev=http%3A%2F%2Fwpad.example%2Fproxy.pac"
	const deadURL = "http://127.0.0.1:9/spoofdpi.pac"
	useFakePACProbe(t).markDead(t, deadURL)
	turnOff := [][]string{{"-setautoproxystate", "Wi-Fi", "off"}}
	deadCarrying := deadURL + "?enabled=1&prev=http%3A%2F%2Fwpad.example%2Fproxy.pac"
	// deadChain returns a chain of n dead URLs of spoofdpi, the last of
	// which carries userURL.
	deadChain := func(n int) string {
		chain := userURL
		for range n {
			chain = deadURL + "?enabled=1&prev=" + url.QueryEscape(chain)
		}
		require.LessOrEqual(t, len(chain), maxPACURLLength)
		return chain
	}
	tcs := []struct {
		name        string
		previous    autoProxyConfig
		current     autoProxyConfig
		want        autoProxyConfig
		wantChanges [][]string
		wantErr     string
	}{
		{
			name:        "no previous URL",
			previous:    autoProxyConfig{URL: "(null)"},
			current:     ours,
			want:        autoProxyConfig{URL: pacURL},
			wantChanges: turnOff,
		},
		{
			name:        "previous URL on",
			previous:    autoProxyConfig{URL: userURL, Enabled: true},
			current:     ours,
			want:        autoProxyConfig{URL: userURL, Enabled: true},
			wantChanges: [][]string{{"-setautoproxyurl", "Wi-Fi", userURL}},
		},
		{
			name:     "previous URL off",
			previous: autoProxyConfig{URL: userURL},
			current:  ours,
			want:     autoProxyConfig{URL: userURL},
			wantChanges: [][]string{
				{"-setautoproxyurl", "Wi-Fi", userURL},
				{"-setautoproxystate", "Wi-Fi", "off"},
			},
		},
		{
			name:        "old disabled spoofdpi URL",
			previous:    autoProxyConfig{URL: liveURL},
			current:     ours,
			want:        autoProxyConfig{URL: pacURL},
			wantChanges: turnOff,
		},
		{
			name:        "dead spoofdpi URL on",
			previous:    autoProxyConfig{URL: deadURL, Enabled: true},
			current:     ours,
			want:        autoProxyConfig{URL: pacURL},
			wantChanges: turnOff,
		},
		{
			name:        "live spoofdpi URL on",
			previous:    autoProxyConfig{URL: liveURL, Enabled: true},
			current:     ours,
			want:        autoProxyConfig{URL: liveURL, Enabled: true},
			wantChanges: [][]string{{"-setautoproxyurl", "Wi-Fi", liveURL}},
		},
		{
			name:        "unknown spoofdpi URL on",
			previous:    autoProxyConfig{URL: slowURL, Enabled: true},
			current:     ours,
			want:        autoProxyConfig{URL: slowURL, Enabled: true},
			wantChanges: [][]string{{"-setautoproxyurl", "Wi-Fi", slowURL}},
		},
		{
			name: "dead spoofdpi URL carrying an unknown one",
			previous: autoProxyConfig{
				URL:     deadURL + "?enabled=1&prev=" + url.QueryEscape(slowURL),
				Enabled: true,
			},
			current:     ours,
			want:        autoProxyConfig{URL: slowURL, Enabled: true},
			wantChanges: [][]string{{"-setautoproxyurl", "Wi-Fi", slowURL}},
		},
		{
			name:     "URL re-encoded during the run",
			previous: autoProxyConfig{URL: userURL, Enabled: true},
			current:  autoProxyConfig{URL: pacURL + "?", Enabled: true},
			want:     autoProxyConfig{URL: userURL, Enabled: true},
			wantChanges: [][]string{
				{"-setautoproxyurl", "Wi-Fi", userURL},
			},
		},
		{
			name:        "chain of maxPreviousChain dead spoofdpi URLs",
			previous:    autoProxyConfig{URL: deadChain(maxPreviousChain), Enabled: true},
			current:     ours,
			want:        autoProxyConfig{URL: userURL, Enabled: true},
			wantChanges: [][]string{{"-setautoproxyurl", "Wi-Fi", userURL}},
		},
		{
			name:        "chain of more dead spoofdpi URLs",
			previous:    autoProxyConfig{URL: deadChain(maxPreviousChain + 1), Enabled: true},
			current:     ours,
			want:        autoProxyConfig{URL: pacURL},
			wantChanges: turnOff,
		},
		{
			name:        "dead spoofdpi URL carrying a URL",
			previous:    autoProxyConfig{URL: deadCarrying, Enabled: true},
			current:     ours,
			want:        autoProxyConfig{URL: userURL, Enabled: true},
			wantChanges: [][]string{{"-setautoproxyurl", "Wi-Fi", userURL}},
		},
		{
			name:     "disabled spoofdpi URL carrying an enabled URL",
			previous: autoProxyConfig{URL: deadCarrying},
			current:  ours,
			want:     autoProxyConfig{URL: userURL},
			wantChanges: [][]string{
				{"-setautoproxyurl", "Wi-Fi", userURL},
				{"-setautoproxystate", "Wi-Fi", "off"},
			},
		},
		{
			name: "dead spoofdpi URL carrying an invalid URL",
			previous: autoProxyConfig{
				URL: deadURL + "?enabled=1&prev=ftp%3A%2F%2Fwpad.example", Enabled: true,
			},
			current:     ours,
			want:        autoProxyConfig{URL: pacURL},
			wantChanges: turnOff,
		},
		{
			name:     "URL changed during the run",
			previous: autoProxyConfig{URL: userURL, Enabled: true},
			current: autoProxyConfig{
				URL: "http://127.0.0.1:8082/spoofdpi.pac", Enabled: true,
			},
			want: autoProxyConfig{
				URL: "http://127.0.0.1:8082/spoofdpi.pac", Enabled: true,
			},
			wantErr: "changed during the run to http://127.0.0.1:8082/spoofdpi.pac",
		},
		{
			name:     "turned off during the run",
			previous: autoProxyConfig{URL: userURL, Enabled: true},
			current:  autoProxyConfig{URL: pacURL},
			want:     autoProxyConfig{URL: pacURL},
			wantErr:  "turned off during the run",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			services := map[string]string{"Wi-Fi": fakeAutoProxyOutput(tc.current)}
			changes := fakeNetworksetup(t, services)
			action := sysProxyJobs("Wi-Fi", pacURL, tc.previous)[0].Reset

			start := time.Now()
			err := action.Run()
			// The probes of one reset take pacUnwrapTimeout at most.
			assert.Less(t, time.Since(start), pacUnwrapTimeout+time.Second)

			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, tc.wantChanges, *changes)
			assert.Equal(t, tc.want, parseAutoProxy(services["Wi-Fi"]))
		})
	}
}

func TestRestoreAutoProxyAction_SecondCommandFails(t *testing.T) {
	const pacURL = "http://127.0.0.1:8081/spoofdpi.pac"
	const userURL = "http://wpad.example/proxy.pac"
	services := map[string]string{
		"Wi-Fi": fakeAutoProxyOutput(autoProxyConfig{URL: pacURL, Enabled: true}),
	}
	fakeNetworksetup(t, services)
	fake := runNetworksetup
	runNetworksetup = func(args ...string) (string, error) {
		if args[0] == "-setautoproxystate" {
			return "** Error: Admin authorization required.\n", nil
		}
		return fake(args...)
	}

	err := sysProxyJobs("Wi-Fi", pacURL, autoProxyConfig{URL: userURL})[0].Reset.Run()

	require.ErrorContains(t, err, "Admin authorization required")
	// The previous URL is back, but left on.
	assert.Equal(t,
		autoProxyConfig{URL: userURL, Enabled: true},
		parseAutoProxy(services["Wi-Fi"]))
}

func TestRestoreAutoProxyAction_String(t *testing.T) {
	a := restoreAutoProxyAction{
		service:  "Wi-Fi",
		pacURL:   "http://127.0.0.1:8081/spoofdpi.pac",
		previous: autoProxyConfig{URL: "http://wpad.example/proxy.pac"},
	}
	assert.Equal(t,
		`restore auto proxy URL http://wpad.example/proxy.pac (enabled: false) `+
			`of "Wi-Fi" if it is still http://127.0.0.1:8081/spoofdpi.pac`,
		a.String())
}

func TestNetworksetupAction_ShellCommand(t *testing.T) {
	tcs := []struct {
		name   string
		action networksetupAction
		want   string
	}{
		{
			name:   "state",
			action: networksetupAction{"-setautoproxystate", "Wi-Fi", "off"},
			want:   "networksetup -setautoproxystate 'Wi-Fi' off",
		},
		{
			name:   "URL",
			action: networksetupAction{"-setautoproxyurl", "Wi-Fi", "http://a/'b"},
			want:   `networksetup -setautoproxyurl 'Wi-Fi' 'http://a/'\''b'`,
		},
		{
			name:   "service named like an option",
			action: networksetupAction{"-setautoproxystate", "-x;rm -rf ~", "on"},
			want:   "networksetup -setautoproxystate '-x;rm -rf ~' on",
		},
		{
			name:   "service named on",
			action: networksetupAction{"-setautoproxystate", "on", "off"},
			want:   "networksetup -setautoproxystate 'on' off",
		},
		{
			name:   "URL named off",
			action: networksetupAction{"-setautoproxyurl", "off", "off"},
			want:   "networksetup -setautoproxyurl 'off' 'off'",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, tc.action.shellCommand())
		})
	}
}

func TestNetworksetupAction(t *testing.T) {
	a := networksetupAction{
		"-setautoproxyurl",
		"Wi-Fi",
		"http://127.0.0.1:1/spoofdpi.pac",
	}
	assert.Equal(t,
		"networksetup -setautoproxyurl Wi-Fi http://127.0.0.1:1/spoofdpi.pac",
		a.String())

	orig := runNetworksetup
	t.Cleanup(func() { runNetworksetup = orig })
	var ran []string
	runNetworksetup = func(args ...string) (string, error) {
		ran = args
		return "** Error: The parameters were not valid.\n", nil
	}
	require.ErrorContains(t, a.Run(), "The parameters were not valid")
	assert.Equal(t, []string(a), ran)
}

func TestBuildSysProxyJobs_PreviousUnreadable(t *testing.T) {
	iface, _, err := egress.PrimaryInterface()
	if err != nil {
		t.Skipf("no primary interface: %v", err)
	}
	orig := runNetworksetup
	t.Cleanup(func() { runNetworksetup = orig })
	runNetworksetup = func(args ...string) (string, error) {
		switch args[0] {
		case "-listnetworkserviceorder":
			return "(1) Wi-Fi\n(Hardware Port: Wi-Fi, Device: " + iface.Name + ")\n", nil
		case "-getautoproxyurl":
			return "** Error: Unable to read.\n", nil
		}
		t.Errorf("unexpected networksetup %q", args)
		return "", nil
	}

	_, err = buildSysProxyJobs(zerolog.Nop(), "http://127.0.0.1:1/spoofdpi.pac")

	require.ErrorContains(t, err, "failed to read the auto proxy configuration")
}

func TestBuildSysProxyJobs_CarriesPrevious(t *testing.T) {
	iface, _, err := egress.PrimaryInterface()
	if err != nil {
		t.Skipf("no primary interface: %v", err)
	}
	const pacURL = "http://127.0.0.1:1/spoofdpi.pac"
	previous := autoProxyConfig{URL: "http://wpad.example/proxy.pac", Enabled: true}
	services := map[string]string{"Wi-Fi": fakeAutoProxyOutput(previous)}
	fakeNetworksetup(t, services)
	fake := runNetworksetup
	runNetworksetup = func(args ...string) (string, error) {
		if args[0] == "-listnetworkserviceorder" {
			return "(1) Wi-Fi\n(Hardware Port: Wi-Fi, Device: " + iface.Name + ")\n", nil
		}
		return fake(args...)
	}
	t.Cleanup(func() { setThisRunProxy("", "") })

	jobs, err := buildSysProxyJobs(zerolog.Nop(), pacURL)

	require.NoError(t, err)
	want := pacURL + "?enabled=1&prev=http%3A%2F%2Fwpad.example%2Fproxy.pac"
	assert.Equal(t, sysProxyJobs("Wi-Fi", want, previous), jobs)
	thisRunProxy.Lock()
	defer thisRunProxy.Unlock()
	assert.Equal(t, "Wi-Fi", thisRunProxy.service)
	assert.Equal(t, want, thisRunProxy.pacURL)
}

func TestAutoProxyPACURL(t *testing.T) {
	const pacURL = "http://127.0.0.1:53157/spoofdpi.pac"
	const userURL = "http://wpad.example/proxy.pac"
	const carriesUser = "http://127.0.0.1:1/spoofdpi.pac?enabled=1&prev=http%3A%2F%2Fwpad.example%2Fproxy.pac"
	tcs := []struct {
		name        string
		previous    autoProxyConfig
		wantCarried bool
		// wantUnwrapped is the configuration carried in place of previous,
		// when it has a URL.
		wantUnwrapped autoProxyConfig
	}{
		{
			name:        "enabled",
			previous:    autoProxyConfig{URL: "http://wpad.example/proxy.pac", Enabled: true},
			wantCarried: true,
		},
		{
			name:        "disabled",
			previous:    autoProxyConfig{URL: "http://wpad.example/proxy.pac"},
			wantCarried: true,
		},
		{
			name: "special characters",
			previous: autoProxyConfig{
				URL: "https://wpad.example/a b/p.pac?x=1&enabled=0#f", Enabled: true,
			},
			wantCarried: true,
		},
		{
			name: "spoofdpi URL carrying one",
			previous: autoProxyConfig{
				URL:     "http://127.0.0.1:1/spoofdpi.pac?enabled=0&prev=http%3A%2F%2Fa",
				Enabled: true,
			},
			wantCarried: true,
		},
		{
			name:          "disabled spoofdpi URL carrying an enabled user URL",
			previous:      autoProxyConfig{URL: carriesUser},
			wantCarried:   true,
			wantUnwrapped: autoProxyConfig{URL: userURL},
		},
		{
			name: "disabled spoofdpi URL carrying a disabled one carrying a user URL",
			previous: autoProxyConfig{
				URL: "http://127.0.0.1:2/spoofdpi.pac?enabled=0&prev=" +
					url.QueryEscape(carriesUser),
			},
			wantCarried:   true,
			wantUnwrapped: autoProxyConfig{URL: userURL},
		},
		{
			name:     "disabled spoofdpi URL carrying none",
			previous: autoProxyConfig{URL: "http://127.0.0.1:1/spoofdpi.pac"},
		},
		{
			name:     "disabled older spoofdpi URL",
			previous: autoProxyConfig{URL: "http://127.0.0.1:1/proxy.pac"},
		},
		{name: "no URL", previous: autoProxyConfig{URL: "(null)"}},
		{name: "empty URL", previous: autoProxyConfig{}},
		{
			name:     "other scheme",
			previous: autoProxyConfig{URL: "ftp://wpad.example/proxy.pac", Enabled: true},
		},
		{
			name: "too long",
			previous: autoProxyConfig{
				URL:     "http://wpad.example/" + strings.Repeat("a", maxPACURLLength),
				Enabled: true,
			},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			got := autoProxyPACURL(zerolog.Nop(), pacURL, tc.previous)

			assert.True(t, spoofdpiPACURL.MatchString(got), got)
			carried, ok := previousAutoProxy(got)
			assert.Equal(t, tc.wantCarried, ok)
			switch {
			case tc.wantUnwrapped.hasURL():
				assert.Equal(t, tc.wantUnwrapped, carried)
			case tc.wantCarried:
				assert.Equal(t, tc.previous, carried)
			default:
				assert.Equal(t, pacURL, got)
			}
		})
	}
}

func TestPreviousAutoProxy(t *testing.T) {
	const pacURL = "http://127.0.0.1:53157/spoofdpi.pac"
	const prev = "prev=http%3A%2F%2Fwpad.example%2Fproxy.pac"
	tcs := []struct {
		name   string
		pacURL string
		want   autoProxyConfig
		wantOK bool
	}{
		{
			name:   "enabled",
			pacURL: pacURL + "?enabled=1&" + prev,
			want:   autoProxyConfig{URL: "http://wpad.example/proxy.pac", Enabled: true},
			wantOK: true,
		},
		{
			name:   "disabled",
			pacURL: pacURL + "?enabled=0&" + prev,
			want:   autoProxyConfig{URL: "http://wpad.example/proxy.pac"},
			wantOK: true,
		},
		{name: "older version", pacURL: pacURL},
		{name: "no enabled", pacURL: pacURL + "?" + prev},
		{name: "odd enabled", pacURL: pacURL + "?enabled=yes&" + prev},
		{name: "invalid URL", pacURL: pacURL + "?enabled=1&prev=%2Fetc%2Fpasswd"},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := previousAutoProxy(tc.pacURL)

			assert.Equal(t, tc.wantOK, ok)
			assert.Equal(t, tc.want, got)
		})
	}
}

// fakeProxyRun is a run of spoofdpi in a proxy mode on the network service
// Wi-Fi of the fake networksetup: it serves a PAC file and points the
// service at it the way buildSysProxyJobs does.
type fakeProxyRun struct {
	pac     *http.Server
	pacURL  string
	probe   *fakePACProbe
	applied []netconfig.NetworkJob
}

func startFakeProxyRun(t *testing.T, probe *fakePACProbe) *fakeProxyRun {
	t.Helper()
	pacURL, pac, err := runPACServer(pacFileContent("PROXY 127.0.0.1:1"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = pac.Close() })
	previous, err := getAutoProxy("Wi-Fi")
	require.NoError(t, err)
	pacURL = autoProxyPACURL(zerolog.Nop(), pacURL, previous)
	applied, err := netconfig.ApplyJobs(
		zerolog.Nop(),
		sysProxyJobs("Wi-Fi", pacURL, previous),
	)
	require.NoError(t, err)
	return &fakeProxyRun{pac: pac, pacURL: pacURL, probe: probe, applied: applied}
}

// stop ends the run the way spoofdpi exits: it restores the configuration,
// then its PAC server stops.
func (r *fakeProxyRun) stop(t *testing.T) {
	t.Helper()
	netconfig.ResetJobs(zerolog.Nop(), r.applied)
	r.crash(t)
}

// crash ends the run without restoring the configuration: its PAC server
// stops, and the fake probe finds it dead from then on.
func (r *fakeProxyRun) crash(t *testing.T) {
	t.Helper()
	_ = r.pac.Close()
	r.probe.markDead(t, r.pacURL)
}

func TestRestoreAutoProxyAction_ReencodedQuery(t *testing.T) {
	const pacURL = "http://127.0.0.1:8081/spoofdpi.pac?" +
		"enabled=1&prev=http%3A%2F%2Fwpad.example%2Fa+b.pac"
	const userURL = "http://wpad.example/a b.pac"
	tcs := []struct {
		name        string
		current     string
		wantRestore bool
	}{
		{
			name:        "same query, other encoding and order",
			current:     "http://127.0.0.1:8081/spoofdpi.pac?prev=http%3a%2f%2fwpad.example%2fa%20b.pac&enabled=1",
			wantRestore: true,
		},
		{
			name:    "other query",
			current: "http://127.0.0.1:8081/spoofdpi.pac?enabled=0&prev=http%3A%2F%2Fwpad.example%2Fa+b.pac",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			services := map[string]string{
				"Wi-Fi": fakeAutoProxyOutput(autoProxyConfig{URL: tc.current, Enabled: true}),
			}
			fakeNetworksetup(t, services)
			previous := autoProxyConfig{URL: userURL, Enabled: true}

			err := sysProxyJobs("Wi-Fi", pacURL, previous)[0].Reset.Run()

			if tc.wantRestore {
				require.NoError(t, err)
				assert.Equal(t, previous, parseAutoProxy(services["Wi-Fi"]))
			} else {
				require.ErrorContains(t, err, "changed during the run")
				assert.Equal(t, tc.current, parseAutoProxy(services["Wi-Fi"]).URL)
			}
		})
	}
}

func TestSysProxyJobs_PreviousComesBackAfterRuns(t *testing.T) {
	const userURL = "http://wpad.example/proxy.pac"
	original := autoProxyConfig{URL: userURL, Enabled: true}
	cleanLeftovers := func() { CleanLeftovers(zerolog.Nop()) }
	tcs := []struct {
		name     string
		original autoProxyConfig
		runs     func(t *testing.T, probe *fakePACProbe)
		want     autoProxyConfig
	}{
		{
			name:     "crash, then a start",
			original: original,
			runs: func(t *testing.T, probe *fakePACProbe) {
				startFakeProxyRun(t, probe).crash(t)
				cleanLeftovers()
			},
			want: original,
		},
		{
			name:     "crash with the URL disabled before",
			original: autoProxyConfig{URL: userURL},
			runs: func(t *testing.T, probe *fakePACProbe) {
				startFakeProxyRun(t, probe).crash(t)
				cleanLeftovers()
			},
			want: autoProxyConfig{URL: userURL},
		},
		{
			name:     "overlap, A stops first",
			original: original,
			runs: func(t *testing.T, probe *fakePACProbe) {
				a := startFakeProxyRun(t, probe)
				b := startFakeProxyRun(t, probe)
				a.stop(t)
				b.stop(t)
			},
			want: original,
		},
		{
			name:     "overlap, B stops first",
			original: original,
			runs: func(t *testing.T, probe *fakePACProbe) {
				a := startFakeProxyRun(t, probe)
				b := startFakeProxyRun(t, probe)
				b.stop(t)
				a.stop(t)
			},
			want: original,
		},
		{
			name:     "overlap of three, all crash",
			original: original,
			runs: func(t *testing.T, probe *fakePACProbe) {
				a := startFakeProxyRun(t, probe)
				b := startFakeProxyRun(t, probe)
				c := startFakeProxyRun(t, probe)
				a.crash(t)
				b.crash(t)
				c.crash(t)
				cleanLeftovers()
			},
			want: original,
		},
		{
			name:     "overlap of three, A and B crash, C stops",
			original: original,
			runs: func(t *testing.T, probe *fakePACProbe) {
				a := startFakeProxyRun(t, probe)
				b := startFakeProxyRun(t, probe)
				c := startFakeProxyRun(t, probe)
				a.crash(t)
				b.crash(t)
				c.stop(t)
			},
			want: original,
		},
		{
			name:     "overlap, B crashes while A runs",
			original: original,
			runs: func(t *testing.T, probe *fakePACProbe) {
				a := startFakeProxyRun(t, probe)
				startFakeProxyRun(t, probe).crash(t)
				cleanLeftovers()
				// A's live URL is back, so A restores the original.
				a.stop(t)
			},
			want: original,
		},
		{
			name:     "crash without a previous URL",
			original: autoProxyConfig{URL: "(null)"},
			runs: func(t *testing.T, probe *fakePACProbe) {
				startFakeProxyRun(t, probe).crash(t)
				cleanLeftovers()
			},
		},
		{
			name: "crash with a previous URL too long to carry",
			original: autoProxyConfig{
				URL:     "http://wpad.example/" + strings.Repeat("a", maxPACURLLength),
				Enabled: true,
			},
			runs: func(t *testing.T, probe *fakePACProbe) {
				startFakeProxyRun(t, probe).crash(t)
				cleanLeftovers()
			},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			services := map[string]string{"Wi-Fi": fakeAutoProxyOutput(tc.original)}
			fakeNetworksetup(t, services)

			tc.runs(t, useFakePACProbe(t))

			got := parseAutoProxy(services["Wi-Fi"])
			if tc.want.hasURL() {
				assert.Equal(t, tc.want, got)
			} else {
				// As before, without a previous URL to restore the auto proxy
				// is turned off, as networksetup cannot clear the URL.
				assert.False(t, got.Enabled, got.URL)
			}
		})
	}
}

func TestAutoProxyPACURL_RepeatedRunsDoNotNest(t *testing.T) {
	const userURL = "http://wpad.example/proxy.pac"
	nested := "http://127.0.0.1:63120/spoofdpi.pac?enabled=0&prev=" + url.QueryEscape(
		"http://127.0.0.1:63105/spoofdpi.pac?enabled=0&prev="+
			url.QueryEscape("http://127.0.0.1:51302/spoofdpi.pac"),
	)
	tcs := []struct {
		name     string
		original autoProxyConfig
		// before runs before the repeated runs, from original.
		before func(t *testing.T, probe *fakePACProbe)
		// want is what each run carries and what is left after it; without a
		// URL, a run carries nothing and the auto proxy is left off.
		want autoProxyConfig
	}{
		{
			name:     "turned-off spoofdpi URL carrying none",
			original: autoProxyConfig{URL: "http://127.0.0.1:63120/spoofdpi.pac"},
		},
		{
			name:     "turned-off nested spoofdpi URL",
			original: autoProxyConfig{URL: nested},
		},
		{
			name:     "turned-off user URL",
			original: autoProxyConfig{URL: userURL},
			want:     autoProxyConfig{URL: userURL},
		},
		{
			name:     "spoofdpi URL turned off during a run that replaced a user URL",
			original: autoProxyConfig{URL: userURL, Enabled: true},
			before: func(t *testing.T, probe *fakePACProbe) {
				r := startFakeProxyRun(t, probe)
				_, err := runNetworksetup("-setautoproxystate", "Wi-Fi", "off")
				require.NoError(t, err)
				r.stop(t)
			},
			want: autoProxyConfig{URL: userURL},
		},
		{
			name:     "crash cleaned up without a previous URL",
			original: autoProxyConfig{URL: "(null)"},
			before: func(t *testing.T, probe *fakePACProbe) {
				startFakeProxyRun(t, probe).crash(t)
				CleanLeftovers(zerolog.Nop())
			},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			services := map[string]string{"Wi-Fi": fakeAutoProxyOutput(tc.original)}
			fakeNetworksetup(t, services)
			probe := useFakePACProbe(t)
			if tc.before != nil {
				tc.before(t, probe)
			}

			for i := range 3 {
				r := startFakeProxyRun(t, probe)
				pacURL := r.applied[0].Apply.(networksetupAction)[2]
				carried, ok := previousAutoProxy(pacURL)
				assert.Equal(t, tc.want.hasURL(), ok, "run %d: %s", i, pacURL)
				if tc.want.hasURL() {
					assert.Equal(t, tc.want, carried, "run %d", i)
				}
				r.stop(t)

				got := parseAutoProxy(services["Wi-Fi"])
				if tc.want.hasURL() {
					assert.Equal(t, tc.want, got, "after run %d", i)
				} else {
					assert.False(t, got.Enabled, "after run %d: %s", i, got.URL)
				}
			}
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

	enabled := func(url string) string { return "URL: " + url + "\nEnabled: Yes\n" }
	const userURL = "http://wpad.example/proxy.pac"
	const carriedUser = "prev=http%3A%2F%2Fwpad.example%2Fproxy.pac"
	deadPAC := "http://" + deadAddr + "/spoofdpi.pac"
	changes := fakeNetworksetup(t, map[string]string{
		"Carrying":     enabled(deadPAC + "?enabled=1&" + carriedUser),
		"Carrying off": enabled(deadPAC + "?enabled=0&" + carriedUser),
		"Carrying live": enabled(
			deadPAC + "?enabled=1&prev=" + url.QueryEscape(live.URL+"/spoofdpi.pac"),
		),
		"Carrying invalid": enabled(deadPAC + "?enabled=1&prev=%2Fetc%2Fpasswd"),
		"Carrying too long": enabled(
			deadPAC + "?enabled=1&prev=http%3A%2F%2Fa%2F" +
				strings.Repeat("a", maxPACURLLength),
		),
		"Dead Wi-Fi":   enabled("http://" + deadAddr + "/spoofdpi.pac"),
		"Old Bob's":    enabled("http://" + deadAddr + "/proxy.pac"),
		"Disabled":     "URL: http://" + deadAddr + "/spoofdpi.pac\nEnabled: No\n",
		"Live":         enabled(live.URL + "/spoofdpi.pac"),
		"Reused port":  enabled(other.URL + "/spoofdpi.pac"),
		"Foreign tool": enabled("http://" + deadAddr + "/foreign.pac"),
		"Unreadable":   "error",
		"Slow":         enabled(slow.URL + "/spoofdpi.pac"),
		"None":         "URL: (null)\nEnabled: No\n",
	})

	var logs bytes.Buffer
	CleanLeftovers(zerolog.New(&logs))

	// The slow, reused-port and unreadable rows are warned about.
	assert.Contains(t, logs.String(), "did not answer within 1s")
	assert.Contains(t, logs.String(), "cannot read the auto proxy configuration")
	assert.ElementsMatch(t, [][]string{
		{"-setautoproxystate", "Dead Wi-Fi", "off"},
		{"-setautoproxystate", "Old Bob's", "off"},
		{"-setautoproxyurl", "Carrying", userURL},
		{"-setautoproxyurl", "Carrying off", userURL},
		{"-setautoproxystate", "Carrying off", "off"},
		{"-setautoproxyurl", "Carrying live", live.URL + "/spoofdpi.pac"},
		{"-setautoproxystate", "Carrying invalid", "off"},
		{"-setautoproxystate", "Carrying too long", "off"},
	}, *changes)
}

func TestCleanLeftovers_CrashKeepsDisabledState(t *testing.T) {
	original := autoProxyConfig{URL: "http://wpad.example/proxy.pac"}
	services := map[string]string{"Wi-Fi": fakeAutoProxyOutput(original)}
	fakeNetworksetup(t, services)
	probe := useFakePACProbe(t)
	pacURLOf := func(r *fakeProxyRun) string {
		return r.applied[0].Apply.(networksetupAction)[2]
	}

	first := startFakeProxyRun(t, probe)
	carried, ok := previousAutoProxy(pacURLOf(first))
	require.True(t, ok, pacURLOf(first))
	assert.Equal(t, original, carried, "carried by the first run")
	first.crash(t)

	CleanLeftovers(zerolog.Nop())
	assert.Equal(t, original, parseAutoProxy(services["Wi-Fi"]), "after the clean-up")

	second := startFakeProxyRun(t, probe)
	carried, ok = previousAutoProxy(pacURLOf(second))
	require.True(t, ok, pacURLOf(second))
	assert.Equal(t, original, carried, "carried by the second run")
	second.stop(t)

	assert.Equal(t, original, parseAutoProxy(services["Wi-Fi"]), "after the second run")
}

func TestAutoProxyLeftover_ManualCommandQuotesServiceName(t *testing.T) {
	l := autoProxyLeftover(
		"Bob's Wi-Fi",
		"http://127.0.0.1:1/proxy.pac",
		autoProxyConfig{},
		"kept",
	)
	assert.Nil(t, l.Remove)
	assert.Contains(t, l.Description, "kept")
	assert.Equal(
		t,
		`networksetup -setautoproxystate 'Bob'\''s Wi-Fi' off`,
		l.ManualCommand,
	)
}

func TestAutoProxyLeftover_KeptNamesPrevious(t *testing.T) {
	previous := autoProxyConfig{URL: "http://wpad.example/proxy.pac", Enabled: true}

	l := autoProxyLeftover("Wi-Fi", "http://127.0.0.1:1/spoofdpi.pac", previous, "kept")

	assert.Nil(t, l.Remove)
	assert.Contains(t, l.Description, "previously http://wpad.example/proxy.pac")
	assert.Equal(t, "networksetup -setautoproxystate 'Wi-Fi' off", l.ManualCommand)
}

func TestCheckSystemProxyLeftoversAfterReset_ManualCommandRestoresCarried(
	t *testing.T,
) {
	const pacURL = "http://127.0.0.1:9/spoofdpi.pac?" +
		"enabled=1&prev=http%3A%2F%2Fwpad.example%2Fproxy.pac"
	setThisRunProxy("Wi-Fi", pacURL)
	t.Cleanup(func() { setThisRunProxy("", "") })
	changes := fakeNetworksetup(t, map[string]string{
		"Wi-Fi": fakeAutoProxyOutput(autoProxyConfig{URL: pacURL, Enabled: true}),
	})

	var logs bytes.Buffer
	checkSystemProxyLeftoversAfterReset(zerolog.New(&logs))

	assert.Empty(t, *changes)
	assert.Contains(t, logs.String(),
		`networksetup -setautoproxyurl 'Wi-Fi' 'http://wpad.example/proxy.pac'`)
}

func TestAutoProxyLeftover_RestoresPrevious(t *testing.T) {
	const pacURL = "http://127.0.0.1:1/spoofdpi.pac?enabled=0&prev=http%3A%2F%2Fa%2F%27"
	previous := autoProxyConfig{URL: "http://a/'"}
	services := map[string]string{
		"Wi-Fi": fakeAutoProxyOutput(autoProxyConfig{URL: pacURL, Enabled: true}),
	}
	changes := fakeNetworksetup(t, services)

	l := autoProxyLeftover("Wi-Fi", pacURL, previous, "")

	assert.Contains(t, l.Description, "previously http://a/'")
	assert.Equal(t,
		`networksetup -setautoproxyurl 'Wi-Fi' 'http://a/'\''' && `+
			`networksetup -setautoproxystate 'Wi-Fi' off`,
		l.ManualCommand)
	require.NoError(t, l.Remove())
	assert.Equal(t, [][]string{
		{"-setautoproxyurl", "Wi-Fi", previous.URL},
		{"-setautoproxystate", "Wi-Fi", "off"},
	}, *changes)
	assert.Equal(t, previous, parseAutoProxy(services["Wi-Fi"]))
}

func TestCheckSystemProxyLeftoversAfterReset(t *testing.T) {
	const pacURL = "http://127.0.0.1:9/spoofdpi.pac"
	tests := map[string]struct {
		output   string
		wantWarn bool
	}{
		"still enabled with this run's URL": {
			"URL: " + pacURL + "\nEnabled: Yes\n", true,
		},
		"disabled": {"URL: " + pacURL + "\nEnabled: No\n", false},
		"another URL enabled": {
			"URL: http://127.0.0.1:10/spoofdpi.pac\nEnabled: Yes\n", false,
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			setThisRunProxy("Wi-Fi", pacURL)
			t.Cleanup(func() { setThisRunProxy("", "") })
			changes := fakeNetworksetup(t, map[string]string{"Wi-Fi": tt.output})

			var logs bytes.Buffer
			checkSystemProxyLeftoversAfterReset(zerolog.New(&logs))

			assert.Empty(t, *changes)
			if tt.wantWarn {
				assert.Contains(t, logs.String(), `"level":"warn"`)
			} else {
				assert.Empty(t, logs.String())
			}
		})
	}
}

func TestAutoProxyLeftover_RemoveFailures(t *testing.T) {
	const url = "http://127.0.0.1:9/spoofdpi.pac"
	t.Run("error output with exit status 0", func(t *testing.T) {
		orig := runNetworksetup
		t.Cleanup(func() { runNetworksetup = orig })
		runNetworksetup = func(...string) (string, error) {
			return "** Error: Admin authorization required.\n", nil
		}
		assert.Error(t, autoProxyLeftover("Wi-Fi", url, autoProxyConfig{}, "").Remove())
	})
	t.Run("still enabled after off", func(t *testing.T) {
		orig := runNetworksetup
		t.Cleanup(func() { runNetworksetup = orig })
		runNetworksetup = func(args ...string) (string, error) {
			return "URL: " + url + "\nEnabled: Yes\n", nil
		}
		assert.Error(t, autoProxyLeftover("Wi-Fi", url, autoProxyConfig{}, "").Remove())
	})
	t.Run("previous not there after restoring it", func(t *testing.T) {
		orig := runNetworksetup
		t.Cleanup(func() { runNetworksetup = orig })
		runNetworksetup = func(...string) (string, error) {
			return "URL: " + url + "\nEnabled: Yes\n", nil
		}
		previous := autoProxyConfig{URL: "http://wpad.example/proxy.pac", Enabled: true}
		assert.ErrorContains(t,
			autoProxyLeftover("Wi-Fi", url, previous, "").Remove(),
			"after restoring it")
	})
}
