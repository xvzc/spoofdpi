//go:build darwin

package netconfig

import (
	"bytes"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/sysnet/route"
)

func TestSysProxyJobs_ServiceNameIsOneArgument(t *testing.T) {
	const pacURL = "http://127.0.0.1:8081/spoofdpi.pac"
	for _, service := range []string{"USB 10/100/1000 LAN", "Bob's Wi-Fi"} {
		t.Run(service, func(t *testing.T) {
			previous := autoProxyConfig{URL: "(null)"}
			jobs := sysProxyJobs(service, pacURL, previous)

			// No WPAD (-setproxyautodiscovery) job.
			assert.Equal(t, []NetworkJob{{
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
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	deadURL := "http://" + l.Addr().String() + "/spoofdpi.pac"
	require.NoError(t, l.Close())
	turnOff := [][]string{{"-setautoproxystate", "Wi-Fi", "off"}}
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

			err := action.Run()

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
	iface, _, err := route.PrimaryInterface()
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

	_, _, err = buildSysProxyJobs(zerolog.Nop(), "http://127.0.0.1:1/spoofdpi.pac")

	require.ErrorContains(t, err, "failed to read the auto proxy configuration")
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

	enabled := func(url string) string { return "URL: " + url + "\nEnabled: Yes\n" }
	changes := fakeNetworksetup(t, map[string]string{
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
	CleanSystemProxyLeftovers(zerolog.New(&logs))

	// The slow, reused-port and unreadable rows are warned about.
	assert.Contains(t, logs.String(), "did not answer within 1s")
	assert.Contains(t, logs.String(), "cannot read the auto proxy configuration")
	assert.ElementsMatch(t, [][]string{
		{"-setautoproxystate", "Dead Wi-Fi", "off"},
		{"-setautoproxystate", "Old Bob's", "off"},
	}, *changes)
}

func TestAutoProxyLeftover_ManualCommandQuotesServiceName(t *testing.T) {
	l := autoProxyLeftover("Bob's Wi-Fi", "http://127.0.0.1:1/proxy.pac", "kept")
	assert.Nil(t, l.Remove)
	assert.Contains(t, l.Description, "kept")
	assert.Equal(
		t,
		`networksetup -setautoproxystate 'Bob'\''s Wi-Fi' off`,
		l.ManualCommand,
	)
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
		assert.Error(t, autoProxyLeftover("Wi-Fi", url, "").Remove())
	})
	t.Run("still enabled after off", func(t *testing.T) {
		orig := runNetworksetup
		t.Cleanup(func() { runNetworksetup = orig })
		runNetworksetup = func(args ...string) (string, error) {
			return "URL: " + url + "\nEnabled: Yes\n", nil
		}
		assert.Error(t, autoProxyLeftover("Wi-Fi", url, "").Remove())
	})
}
