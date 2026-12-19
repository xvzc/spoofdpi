//go:build e2e

package e2e

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestFakeEgress_NonRoot checks that fake packets without root, on Windows
// without elevation, fail at startup: it passes when spoofdpi exits non-zero
// within -start-timeout, and its output has each of nonRootErrorTexts. It
// skips when it runs privileged, and on Windows without WinDivert (see
// requireUnprivileged).
func TestFakeEgress_NonRoot(t *testing.T) {
	requireUnprivileged(t)
	runNonRoot(t, artifactDir(t, "nonroot"), nonRootErrorTexts,
		"serve", "--clean", "--no-tui",
		"--app-mode", "http", "--listen-addr", listenAddr(),
		"--desync-tls-fake-preflight", "1")
}

// runNonRoot runs spoofdpi with args, without root, keeps its output in
// spoofdpi.log in dir, and returns it. It fails t unless spoofdpi exits
// non-zero within -start-timeout with each of wants in its output, and logs
// the lines that hold the first of wants.
func runNonRoot(t *testing.T, dir string, wants []string, args ...string) string {
	t.Helper()
	bin := requireBin(t)
	logPath := filepath.Join(dir, "spoofdpi.log")

	ctx, cancel := context.WithTimeout(context.Background(), *startTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, args...).CombinedOutput()
	if werr := os.WriteFile(logPath, out, 0o644); werr != nil {
		t.Fatalf("write log: %v", werr)
	}
	t.Logf("log %s", logPath)

	var exitErr *exec.ExitError
	switch {
	case ctx.Err() != nil:
		t.Errorf("still running after %s", *startTimeout)
	case !errors.As(err, &exitErr):
		t.Errorf("want a non-zero exit, got err=%v", err)
	default:
		t.Logf("exit=%d", exitErr.ExitCode())
	}
	for _, want := range wants {
		if !strings.Contains(string(out), want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	for _, line := range strings.Split(string(out), "\n") {
		if strings.Contains(line, wants[0]) {
			t.Logf("error: %s", strings.TrimSpace(line))
		}
	}
	return string(out)
}

var portFlag = flag.Int("port", 18089, "proxy listen port")

func listenAddr() string { return fmt.Sprintf("127.0.0.1:%d", *portFlag) }

// fakeObserver tallies the fakes that leave where it watches, such as one
// interface: the packets to a server on port 443 whose TTL or hop limit is
// below 64. Each OS has its own (see startCapture and startPktmon), which
// watches the wire without spoofdpi's own capture code.
type fakeObserver interface {
	// where names what the observer watches, for the logs.
	where() string
	familyCounts() (fakes4, fakes6 int)
	ttls() []int
	counts() (fakes, badSums int)
	// stop ends the observation; the counts are complete after it. It can be
	// called more than once.
	stop()
}

// fetched is the outcome of fetching one of the -url sites.
type fetched struct {
	host   string
	status int
	err    error
}

// fetchURLs fetches each of the -url sites, through proxyURL when it is not
// empty.
func fetchURLs(proxyURL string) []fetched {
	var fetches []fetched
	for _, u := range urlsFlag {
		status, err := fetchStatus(u, proxyURL, "tcp")
		host := u
		if parsed, perr := url.Parse(u); perr == nil && parsed.Host != "" {
			host = parsed.Host
		}
		fetches = append(fetches, fetched{host, status, err})
	}
	return fetches
}

// fetchStatus fetches rawURL without following redirects, through proxyURL
// when it is not empty, over network, "tcp" for either family or "tcp4" or
// "tcp6" for one, and returns the status code.
func fetchStatus(rawURL, proxyURL, network string) (int, error) {
	transport := &http.Transport{DisableKeepAlives: true}
	if network != "tcp" {
		dialer := &net.Dialer{}
		transport.DialContext = func(ctx context.Context, _, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, addr)
		}
	}
	if proxyURL != "" {
		u, err := url.Parse(proxyURL)
		if err != nil {
			return 0, err
		}
		transport.Proxy = http.ProxyURL(u)
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return getStatus(client, rawURL)
}

// checkFakeEgress reports, as subtests, the checks of a run that every mode
// shares, from the fetches, the log at logPath, and the stopped observers:
// physical watch the physical interfaces, and all are those and any other,
// such as the TUN. misrouted describes the fakes that a physical observer
// saw, fakes4 IPv4 ones and fakes6 IPv6 ones, of a family that must leave
// through another interface, as misroutedFakes does; it is nil when an
// observer cannot tell the interfaces apart.
func checkFakeEgress(
	t *testing.T,
	logPath string,
	fetches []fetched,
	physical, all []fakeObserver,
	misrouted func(where string, fakes4, fakes6 int) []string,
) {
	for _, f := range fetches {
		// fetch/<host> passes when the site answers through spoofdpi with an
		// HTTP response, whatever its status: only reaching the site matters,
		// and a site may redirect or refuse the client with a 4xx or 5xx.
		t.Run("fetch/"+f.host, func(t *testing.T) {
			if f.err != nil {
				t.Fatalf("status=%d err=%v", f.status, f.err)
			}
			t.Logf("status=%d", f.status)
		})
	}

	// fakes-on-physical passes when at least one fake, IPv4 or IPv6, leaves
	// through the physical interfaces, and, where misrouted tells, no fake of
	// a family that has a physical interface leaves through another one. On
	// a dual-stack host, the fakes of a site may all go over one family, so
	// any fake passes the count.
	t.Run("fakes-on-physical", func(t *testing.T) {
		total := 0
		var wheres []string
		for _, o := range physical {
			fakes4, fakes6 := o.familyCounts()
			t.Logf("%s ipv4=%d ipv6=%d ttls=%v", o.where(), fakes4, fakes6, o.ttls())
			total += fakes4 + fakes6
			wheres = append(wheres, o.where())
			if misrouted == nil {
				continue
			}
			for _, m := range misrouted(o.where(), fakes4, fakes6) {
				t.Error(m)
			}
		}
		if total == 0 {
			t.Errorf("no fake packets on the physical interfaces %v", wheres)
		}
	})

	// fakes-ttl-above-1 passes when no observed fake, on the physical
	// interfaces or the TUN, has a TTL (IPv6: hop limit) of 1 or less. Such a
	// fake expires at the first hop, which is what a wrongly learned hop
	// count of 1 sends. The log lines `ttl(tcp) update` in the artifacts show
	// how that count was learned.
	t.Run("fakes-ttl-above-1", func(t *testing.T) {
		for _, o := range all {
			ttls := o.ttls()
			t.Logf("%s ttls=%v", o.where(), ttls)
			if low := lowTTLs(ttls); len(low) != 0 {
				t.Errorf("%s: fake packets with TTL %v expire at the first hop", o.where(), low)
			}
		}
	})

	// fake-log passes when the log shows `sent fake packets`.
	t.Run("fake-log", func(t *testing.T) {
		n := strings.Count(readFile(t, logPath), "sent fake packets")
		t.Logf("count=%d", n)
		if n == 0 {
			t.Errorf("no 'sent fake packets' in %s", logPath)
		}
	})

	// bad-checksums passes when no observed fake, IPv4 or IPv6, has a wrong
	// TCP checksum.
	t.Run("bad-checksums", func(t *testing.T) {
		bad := 0
		for _, o := range all {
			_, b := o.counts()
			bad += b
		}
		t.Logf("count=%d", bad)
		if bad != 0 {
			t.Errorf("%d fake packets have a wrong TCP checksum", bad)
		}
	})
}
