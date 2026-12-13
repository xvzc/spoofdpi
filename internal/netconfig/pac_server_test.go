//go:build darwin || windows

package netconfig

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSpoofdpiPACURL(t *testing.T) {
	match := []string{
		"http://127.0.0.1:8080/spoofdpi.pac",
		"http://127.0.0.1:64136/proxy.pac",
	}
	noMatch := []string{
		"(null)",
		"http://127.0.0.1/spoofdpi.pac",
		"http://127.0.0.1:8080/other.pac",
		"http://127.0.0.1:8080/spoofdpi.pac?x",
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

func TestProbePAC(t *testing.T) {
	t.Run("live spoofdpi by header", func(t *testing.T) {
		srv := httptest.NewServer(
			http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set(pacMarkerHeader, pacMarkerValue)
			}),
		)
		defer srv.Close()
		assert.Equal(t, pacLive, probePAC(srv.URL+"/spoofdpi.pac").kind)
	})

	t.Run("live spoofdpi by comment", func(t *testing.T) {
		srv := httptest.NewServer(
			http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(pacMarkerComment + "\nfunction FindProxyForURL(){}"))
			}),
		)
		defer srv.Close()
		assert.Equal(t, pacLive, probePAC(srv.URL+"/proxy.pac").kind)
	})

	t.Run("another server", func(t *testing.T) {
		srv := httptest.NewServer(
			http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte("hello"))
			}),
		)
		defer srv.Close()
		assert.Equal(t, pacUnknown, probePAC(srv.URL+"/proxy.pac").kind)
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
		assert.Equal(t, pacUnknown, probePAC(srv.URL+"/proxy.pac").kind)
	})

	t.Run("connection refused", func(t *testing.T) {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		url := "http://" + l.Addr().String() + "/spoofdpi.pac"
		require.NoError(t, l.Close())
		assert.Equal(t, pacDead, probePAC(url).kind)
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
		assert.Equal(t, pacUnknown, probePAC(srv.URL+"/spoofdpi.pac").kind)
		assert.Less(t, time.Since(start), pacProbeTimeout+2*time.Second)
	})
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
	assert.Equal(t, pacLive, probePAC(url).kind)
}
