package livetest

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestResultSummary(t *testing.T) {
	var r result
	r.add(outcome{status: 200})
	r.add(outcome{status: 200})
	r.add(outcome{err: &url.Error{Op: "Get", URL: "u", Err: context.DeadlineExceeded}})
	r.add(outcome{err: syscall.ECONNRESET})
	r.add(outcome{status: 301})

	assert.Equal(t, 3, r.ok)
	assert.Equal(t, "200x2 timeout reset 301", r.summary())
	assert.Equal(t, "error", outcome{err: errors.New("boom")}.label())

	r.caseLabel, r.url = "base", "https://a/"

	var out bytes.Buffer
	require.NoError(t, writeReport(&out, nil, []result{r}, "out/livetest"))
	assert.Contains(t, out.String(), "base")
	assert.Contains(t, out.String(), "3/5")
	assert.Contains(t, out.String(), "logs: out/livetest/<case>.log")
	assert.NotContains(t, out.String(), "baseline config")

	out.Reset()
	require.NoError(t, writeReport(&out, nil, []result{r}, ""))
	assert.NotContains(t, out.String(), "logs:")

	for stats, want := range map[logStats]string{
		{configKnown: true, config: "/etc/spoofdpi.toml"}: "baseline config: /etc/spoofdpi.toml\n",
		{configKnown: true}: "baseline config: none (defaults)\n",
		{}:                  "baseline config: unknown",
	} {
		out.Reset()
		require.NoError(t, writeReport(&out, &stats, []result{r}, ""))
		assert.True(t, strings.HasPrefix(out.String(), want), out.String())
	}
}

func TestProxyURL(t *testing.T) {
	opts := Options{Mode: "http", Listen: "127.0.0.1:1"}
	assert.Equal(t, "http://127.0.0.1:1", proxyURL(opts).String())
	opts.Mode = "socks5"
	assert.Equal(t, "socks5://127.0.0.1:1", proxyURL(opts).String())
}

func TestRun_RedirectsAreNotFollowed(t *testing.T) {
	var followed atomic.Int64
	listen, _ := newProxy(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Host == "target.test" {
			followed.Add(1)
			w.WriteHeader(http.StatusOK)
			return
		}
		http.Redirect(w, r, "http://target.test/", http.StatusMovedPermanently)
	})

	opts := testOptions(fakeSpoofdpi(t, "WRN config file not found"), listen)
	opts.URLs = []string{"http://redirect.test/"}

	var stdout, stderr bytes.Buffer
	require.NoError(t, Run(context.Background(), opts, &stdout, &stderr), stderr.String())
	assert.Regexp(
		t,
		`(?m)^config\s+http://redirect\.test/\s+2/2\s+301x2\s`,
		stdout.String(),
	)
	assert.Zero(t, followed.Load(), "the Location is not requested")
}

func TestRun_NewConnectionPerRequest(t *testing.T) {
	listen, conns := newProxy(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})

	opts := testOptions(fakeSpoofdpi(t, "WRN config file not found"), listen)
	opts.Tries = 3
	opts.URLs = []string{"http://a.test/", "http://b.test/"}

	var stdout, stderr bytes.Buffer
	require.NoError(t, Run(context.Background(), opts, &stdout, &stderr), stderr.String())
	assert.Equal(t, int64(6), conns.Load())
}
