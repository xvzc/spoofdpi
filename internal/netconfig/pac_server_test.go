//go:build darwin || windows

package netconfig

import (
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/netutil"
)

func TestSpoofdpiPACURL(t *testing.T) {
	match := []string{
		"http://127.0.0.1:8080/spoofdpi.pac",
		"http://127.0.0.1:64136/proxy.pac",
		"http://127.0.0.1:8080/spoofdpi.pac?x",
		"http://127.0.0.1:8080/spoofdpi.pac?" +
			"enabled=1&prev=http%3A%2F%2Fwpad.example%2Fa+b.pac%3Fq%3D1",
	}
	noMatch := []string{
		"(null)",
		"http://127.0.0.1/spoofdpi.pac",
		"http://127.0.0.1:8080/other.pac",
		"http://127.0.0.1:8080/proxy.pac?prev=http%3A%2F%2Fx",
		"http://127.0.0.1:8080/spoofdpi.pac?prev=http://x",
		"http://127.0.0.1:8080/spoofdpi.pac?prev=a b",
		"http://127.0.0.1:8080/spoofdpi.pac?prev=a#b",
		"http://127.0.0.1:8080/spoofdpi.pac?prev=a\nb",
		"http://127.0.0.1:8080/x/proxy.pac",
		"https://127.0.0.1:8080/proxy.pac",
		"http://localhost:8080/proxy.pac",
		"http://10.0.0.1:8080/proxy.pac",
		"http://127.0.0.1.evil.com:8080/proxy.pac",
	}
	for _, u := range match {
		assert.True(t, spoofdpiPACURL.MatchString(u), u)
	}
	for _, u := range noMatch {
		assert.False(t, spoofdpiPACURL.MatchString(u), u)
	}
}

func TestProbePACServer(t *testing.T) {
	t.Run("live spoofdpi by header", func(t *testing.T) {
		srv := httptest.NewServer(
			http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set(pacMarkerHeader, pacMarkerValue)
			}),
		)
		defer srv.Close()
		assert.Equal(
			t,
			pacLive,
			probePACServer(srv.URL+"/spoofdpi.pac", pacProbeTimeout).kind,
		)
	})

	t.Run("live spoofdpi by comment", func(t *testing.T) {
		srv := httptest.NewServer(
			http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(pacMarkerComment + "\nfunction FindProxyForURL(){}"))
			}),
		)
		defer srv.Close()
		assert.Equal(t, pacLive, probePACServer(srv.URL+"/proxy.pac", pacProbeTimeout).kind)
	})

	t.Run("another server", func(t *testing.T) {
		srv := httptest.NewServer(
			http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte("hello"))
			}),
		)
		defer srv.Close()
		assert.Equal(
			t,
			pacUnknown,
			probePACServer(srv.URL+"/proxy.pac", pacProbeTimeout).kind,
		)
	})

	t.Run("redirect is not followed", func(t *testing.T) {
		live := httptest.NewServer(
			http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set(pacMarkerHeader, pacMarkerValue)
			}),
		)
		defer live.Close()
		srv := httptest.NewServer(http.RedirectHandler(live.URL, http.StatusFound))
		defer srv.Close()
		assert.Equal(
			t,
			pacUnknown,
			probePACServer(srv.URL+"/proxy.pac", pacProbeTimeout).kind,
		)
	})

	t.Run("connection refused", func(t *testing.T) {
		// Another test may listen on the closed port before the probe, so the
		// probe is tried again on another port when the port does not refuse
		// connections after it.
		for range 5 {
			l, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			addr := l.Addr().String()
			require.NoError(t, l.Close())
			state := probePACServer("http://"+addr+"/spoofdpi.pac", pacProbeTimeout)
			if state.kind == pacDead || refusesConnections(addr) {
				assert.Equal(t, pacDead, state.kind, state.reason)
				return
			}
			t.Logf("another listener took %s before the probe; trying another port", addr)
		}
		t.Fatal("another listener took each closed port before the probe")
	})

	t.Run("timeout", func(t *testing.T) {
		release := make(chan struct{})
		srv := httptest.NewServer(
			http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				<-release
			}),
		)
		defer srv.Close()
		defer close(release)
		start := time.Now()
		assert.Equal(
			t,
			pacUnknown,
			probePACServer(srv.URL+"/spoofdpi.pac", pacProbeTimeout).kind,
		)
		assert.Less(t, time.Since(start), pacProbeTimeout+2*time.Second)
	})
}

func TestPACURLWithPrevious(t *testing.T) {
	const pacURL = "http://127.0.0.1:53157/spoofdpi.pac"
	tcs := []struct {
		name     string
		previous string
		attrs    url.Values
		want     string
		wantErr  string
	}{
		{
			name:     "http URL with attributes",
			previous: "http://wpad.example/proxy.pac",
			attrs:    url.Values{"enabled": {"1"}},
			want: pacURL +
				"?enabled=1&prev=http%3A%2F%2Fwpad.example%2Fproxy.pac",
		},
		{
			name:     "special characters",
			previous: "https://wpad.example/a b/p.pac?x=1&prev=%41#frag",
			want: pacURL +
				"?prev=https%3A%2F%2Fwpad.example%2Fa+b%2Fp.pac%3Fx%3D1%26prev%3D%2541%23frag",
		},
		{
			name:     "file URL with an environment variable",
			previous: `file://%USERPROFILE%\proxy.pac`,
			want:     pacURL + "?prev=file%3A%2F%2F%25USERPROFILE%25%5Cproxy.pac",
		},
		{name: "empty", previous: "", wantErr: "none of the schemes"},
		{name: "no URL", previous: "(null)", wantErr: "none of the schemes"},
		{
			name:     "other scheme",
			previous: "javascript://alert(1)",
			wantErr:  "none of the schemes",
		},
		{
			name:     "control character",
			previous: "http://wpad.example/\nproxy.pac",
			wantErr:  "control characters",
		},
		{
			name:     "invalid UTF-8",
			previous: "http://wpad.example/\xff.pac",
			wantErr:  "valid UTF-8",
		},
		{
			name:     "too long",
			previous: "http://wpad.example/" + strings.Repeat("a", maxPACURLLength),
			wantErr:  "characters long",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			got, err := pacURLWithPrevious(pacURL, tc.previous, tc.attrs)

			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
			assert.True(t, spoofdpiPACURL.MatchString(got), got)
			assert.LessOrEqual(t, len(got), maxPACURLLength)
			previous, query, ok := previousInPACURL(got)
			require.True(t, ok)
			assert.Equal(t, tc.previous, previous)
			for name := range tc.attrs {
				assert.Equal(t, tc.attrs.Get(name), query.Get(name))
			}
		})
	}
}

func TestPreviousInPACURL(t *testing.T) {
	const pacURL = "http://127.0.0.1:53157/spoofdpi.pac"
	tcs := []struct {
		name     string
		pacURL   string
		want     string
		wantOK   bool
		wantType string
	}{
		{
			name:     "carried",
			pacURL:   pacURL + "?prev=http%3A%2F%2Fwpad.example%2Fp.pac&type=expand_sz",
			want:     "http://wpad.example/p.pac",
			wantOK:   true,
			wantType: "expand_sz",
		},
		{name: "no query, as from an older version", pacURL: pacURL},
		{name: "old path", pacURL: "http://127.0.0.1:53157/proxy.pac"},
		{name: "no prev", pacURL: pacURL + "?enabled=1"},
		{name: "empty prev", pacURL: pacURL + "?prev="},
		{
			name:   "two prev",
			pacURL: pacURL + "?prev=http%3A%2F%2Fa&prev=http%3A%2F%2Fb",
		},
		{name: "bad escape", pacURL: pacURL + "?prev=http%3A%2F%2Fa%zz"},
		{name: "other scheme", pacURL: pacURL + "?prev=ftp%3A%2F%2Fa"},
		{name: "control character", pacURL: pacURL + "?prev=http%3A%2F%2Fa%0Ab"},
		{
			name: "too long",
			pacURL: pacURL + "?prev=http%3A%2F%2Fa%2F" +
				strings.Repeat("a", maxPACURLLength),
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			previous, query, ok := previousInPACURL(tc.pacURL)

			assert.Equal(t, tc.wantOK, ok)
			assert.Equal(t, tc.want, previous)
			if ok {
				assert.Equal(t, tc.wantType, query.Get("type"))
			}
		})
	}
}

func TestSamePACURL(t *testing.T) {
	const base = "http://127.0.0.1:53157/spoofdpi.pac"
	tcs := []struct {
		name string
		a, b string
		want bool
	}{
		{name: "identical", a: base + "?prev=a", b: base + "?prev=a", want: true},
		{name: "no query", a: base, b: base, want: true},
		{
			name: "space as + and as %20",
			a:    base + "?prev=http%3A%2F%2Fx%2Fa+b",
			b:    base + "?prev=http%3A%2F%2Fx%2Fa%20b",
			want: true,
		},
		{
			name: "escape case",
			a:    base + "?prev=http%3a%2f%2fx",
			b:    base + "?prev=http%3A%2F%2Fx",
			want: true,
		},
		{
			name: "parameter order",
			a:    base + "?enabled=1&prev=http%3A%2F%2Fx",
			b:    base + "?prev=http%3A%2F%2Fx&enabled=1",
			want: true,
		},
		{
			name: "other value",
			a:    base + "?enabled=1&prev=http%3A%2F%2Fx",
			b:    base + "?enabled=0&prev=http%3A%2F%2Fx",
		},
		{name: "other port", a: base, b: "http://127.0.0.1:53158/spoofdpi.pac"},
		{name: "query added", a: base, b: base + "?prev=http%3A%2F%2Fx"},
		{name: "parameter added", a: base + "?prev=a", b: base + "?prev=a&type=expand_sz"},
		{name: "repeated parameter", a: base + "?prev=a", b: base + "?prev=a&prev=a"},
		{name: "bad escape", a: base + "?prev=%zz", b: base + "?prev=%25zz"},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, samePACURL(tc.a, tc.b))
			assert.Equal(t, tc.want, samePACURL(tc.b, tc.a))
		})
	}
}

// refusesConnections tells whether a TCP connection to addr is refused,
// that is whether no server listens there.
func refusesConnections(addr string) bool {
	conn, err := net.DialTimeout("tcp", addr, pacProbeTimeout)
	if err != nil {
		return netutil.IsErrno(err, syscall.ECONNREFUSED)
	}
	_ = conn.Close()
	return false
}

// fakePACProbe stands in for probePAC: the PAC servers marked dead refuse
// connections, whatever listens on their ports now, and the others are
// probed. It lets a test end a run without depending on its closed port
// staying closed while other tests run.
type fakePACProbe struct {
	mu sync.Mutex
	// dead holds the host:port of the PAC servers marked dead.
	dead map[string]bool
}

// useFakePACProbe replaces probePAC with a fakePACProbe until the test ends.
func useFakePACProbe(t *testing.T) *fakePACProbe {
	t.Helper()
	probe := &fakePACProbe{dead: map[string]bool{}}
	orig := probePAC
	probePAC = probe.probe
	t.Cleanup(func() { probePAC = orig })
	return probe
}

// markDead marks the PAC server of pacURL dead.
func (p *fakePACProbe) markDead(t *testing.T, pacURL string) {
	t.Helper()
	u, err := url.Parse(pacURL)
	require.NoError(t, err)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.dead[u.Host] = true
}

func (p *fakePACProbe) probe(pacURL string, timeout time.Duration) pacState {
	if u, err := url.Parse(pacURL); err == nil {
		p.mu.Lock()
		dead := p.dead[u.Host]
		p.mu.Unlock()
		if dead {
			return pacState{kind: pacDead}
		}
	}
	return probePACServer(pacURL, timeout)
}

func TestPACServer_IgnoresTheQuery(t *testing.T) {
	pacURL, pac, err := runPACServer(pacFileContent("PROXY 127.0.0.1:1"))
	require.NoError(t, err)
	defer func() { _ = pac.Close() }()
	withPrevious, err := pacURLWithPrevious(pacURL, "http://wpad.example/p.pac", nil)
	require.NoError(t, err)

	assert.Equal(t, pacLive, probePACServer(withPrevious, pacProbeTimeout).kind)
}

func TestPACFileContent(t *testing.T) {
	assert.Equal(t,
		pacMarkerComment+"\nfunction FindProxyForURL(url, host) {\n"+
			"    return \"SOCKS5 127.0.0.1:1080; DIRECT\";\n}",
		pacFileContent("SOCKS5 127.0.0.1:1080"))
}

func TestPACServer_OnlyServesPACPaths(t *testing.T) {
	url, pac, err := runPACServer("body")
	require.NoError(t, err)
	defer func() { _ = pac.Close() }()
	base := strings.TrimSuffix(url, "/spoofdpi.pac")

	for path, want := range map[string]int{
		"/spoofdpi.pac": http.StatusOK,
		"/proxy.pac":    http.StatusOK,
		"/":             http.StatusNotFound,
		"/other.pac":    http.StatusNotFound,
	} {
		resp, err := http.Get(base + path)
		require.NoError(t, err)
		_ = resp.Body.Close()
		assert.Equal(t, want, resp.StatusCode, path)
	}
}

func TestPACServer_ServesMarkedPACAtSpoofdpiPath(t *testing.T) {
	url, pac, err := runPACServer(pacMarkerComment + "\nbody")
	require.NoError(t, err)
	defer func() { _ = pac.Close() }()

	assert.True(t, strings.HasSuffix(url, "/spoofdpi.pac"))
	resp, err := http.Get(url)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, "application/x-ns-proxy-autoconfig", resp.Header.Get("Content-Type"))
	assert.Equal(t, pacMarkerValue, resp.Header.Get(pacMarkerHeader))
	assert.Equal(t, pacLive, probePACServer(url, pacProbeTimeout).kind)
}
