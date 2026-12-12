package livetest

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/proto"
)

func TestOptionsParse(t *testing.T) {
	valid := func() Options {
		return Options{
			Hosts: []string{
				"a.test",
				"b.test:8443",
			},
			Adds:      []string{"--desync-tls-split-disorder"},
			Repeat:    1,
			Timeout:   time.Second,
			UserAgent: "ua",
			CaseFlags: testCaseFlags,
		}
	}

	sites, quicSites, cases, err := valid().parse()
	require.NoError(t, err)
	assert.Equal(t, []site{at("a.test"), {host: "b.test", port: 8443}}, sites)
	assert.Nil(t, quicSites, "without --quic-host, Run checks which servers speak QUIC")
	require.Len(t, cases, 2)
	assert.Equal(t, "default", cases[0].id, "baseline runs first")
	assert.Empty(t, cases[0].args)
	assert.Equal(t, "1", cases[1].id)
	assert.Equal(t, []string{"--desync-tls-split-disorder"}, cases[1].args)

	for name, tc := range map[string]struct {
		change  func(*Options)
		wantErr string
	}{
		"no host": {
			func(o *Options) { o.Hosts = nil }, "at least one --host is required",
		},
		"no add": {func(o *Options) { o.Adds = nil }, "at least one --add is required"},
		"zero repeat": {
			func(o *Options) { o.Repeat = 0 }, "--repeat must be at least 1",
		},
		"zero timeout": {
			func(o *Options) { o.Timeout = 0 }, "--timeout must be positive",
		},
		"empty user agent": {
			func(o *Options) { o.UserAgent = "" }, "--user-agent must not be empty",
		},
		"no case flags": {
			func(o *Options) { o.CaseFlags = CaseFlags{} }, "no server flags",
		},
		"url host": {
			func(o *Options) { o.Hosts = []string{"https://a.test/"} },
			`--host: "https://a.test/": give host[:port], without a scheme`,
		},
		"same host twice": {
			func(o *Options) { o.Hosts = []string{"a.test", "a.test:443"} },
			`--host: "a.test:443" is given twice`,
		},
		"quic host not a host": {
			func(o *Options) { o.QUICHosts = []string{"b.test"} },
			`--quic-host: "b.test" is not a --host`,
		},
		"quic host twice": {
			func(o *Options) { o.QUICHosts = []string{"a.test", "A.test:443"} },
			`--quic-host: "A.test:443" is given twice`,
		},
		"quic host with a comma": {
			func(o *Options) { o.QUICHosts = []string{"a.test,b.test:8443"} },
			`--quic-host: "a.test,b.test:8443": give one host per flag`,
		},
		"empty add": {
			func(o *Options) { o.Adds = []string{"--desync-tls-split-disorder", " "} },
			`--add " ": give the options of the case`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			opts := valid()
			tc.change(&opts)
			_, _, _, err := opts.parse()
			assert.ErrorContains(t, err, tc.wantErr)
		})
	}

	t.Run("quic hosts", func(t *testing.T) {
		opts := valid()
		opts.QUICHosts = []string{"B.test:8443", "a.test:443"}
		sites, quicSites, _, err := opts.parse()
		require.NoError(t, err)
		assert.Equal(t, []site{sites[1], sites[0]}, quicSites,
			"each names the --host site, with the default port applied")

		opts.QUICHosts = []string{}
		_, quicSites, _, err = opts.parse()
		require.NoError(t, err)
		assert.NotNil(t, quicSites, "an empty list checks no host over QUIC")
		assert.Empty(t, quicSites)
	})
}

// fakeSpoofdpi writes a script that stands in for spoofdpi: it logs its
// arguments and that its server started, then waits to be stopped.
func fakeSpoofdpi(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "spoofdpi")
	script := "#!/bin/sh\n" +
		"echo \"args: $*\"\n" +
		"echo 'WRN warmup'\n" +
		// livetest may stop spoofdpi as soon as it reads the started line,
		// and the shell may write the two lines apart, so a SIGINT only
		// marks the stop until both are written.
		"trap 'stop=1' INT\n" +
		"printf 'INF server started on test\\nWRN after start\\n'\n" +
		"trap - INT\n" +
		"[ -n \"$stop\" ] && exit 0\n" +
		"exec sleep 30\n"
	require.NoError(t, os.WriteFile(bin, []byte(script), 0o755))
	return bin
}

// fakeProxy answers every request itself, failing those for fail.test. It
// checks that each request has the User-Agent wantUA.
func fakeProxy(t *testing.T, wantUA string) string {
	t.Helper()
	addr, _ := newProxy(t, func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("User-Agent"); got != wantUA {
			t.Errorf("User-Agent = %q, want %q", got, wantUA)
		}
		if r.Host == "fail.test" {
			hj, ok := w.(http.Hijacker)
			if !ok {
				t.Error("response writer is not a hijacker")
				return
			}
			conn, _, err := hj.Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			_ = conn.Close()
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	return addr
}

// noQUIC is a supportsQUIC for which no server speaks QUIC.
func noQUIC(context.Context, site) bool { return false }

// quicAt returns a supportsQUIC for which only the servers of hosts speak
// QUIC, on any port.
func quicAt(hosts ...string) func(context.Context, site) bool {
	return func(_ context.Context, s site) bool { return slices.Contains(hosts, s.host) }
}

// testTLS returns the TLS configuration of the test servers, with a
// certificate for every name under .test and for 127.0.0.1, and the pool
// that trusts it.
var testTLS = sync.OnceValues(func() (*tls.Config, *x509.CertPool) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "livetest"},
		DNSNames:              []string{"*.test"},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(
		rand.Reader,
		template,
		template,
		&key.PublicKey,
		key,
	)
	if err != nil {
		panic(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		panic(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	}, pool
})

// tallyOf returns the tally of codes, counted in order.
func tallyOf(codes ...string) tally {
	var t tally
	for _, code := range codes {
		t.count(code)
	}
	return t
}

// testOptions runs the baseline and one case, 1, against ok.test through
// the SOCKS5 proxy at listen, with no server that speaks QUIC, trusting
// the certificate of the test servers.
func testOptions(bin, listen string) Options {
	_, rootCAs := testTLS()
	return Options{
		Bin:          bin,
		Hosts:        []string{"ok.test"},
		Adds:         []string{"--desync-tls-split-disorder"},
		Repeat:       2,
		Timeout:      5 * time.Second,
		startTimeout: 10 * time.Second,
		listen:       listen,
		CaseFlags:    testCaseFlags,
		UserAgent:    DefaultUserAgent,
		supportsQUIC: noQUIC,
		rootCAs:      rootCAs,
	}
}

// TestRun runs the whole flow without a network: the "spoofdpi" binary is
// a script that only logs that it started, and the address it would listen
// on is a local SOCKS5 proxy that answers every request itself.
func TestRun(t *testing.T) {
	bin := fakeSpoofdpi(t)
	outDir := filepath.Join(t.TempDir(), "logs")
	opts := testOptions(bin, fakeProxy(t, DefaultUserAgent))
	opts.Hosts = []string{"ok.test", "fail.test", "other.test:8443"}
	opts.Adds = []string{
		"--desync-tls-fake-stutter 1",
		"--desync-tls-fake-preflight-data 0x16,0x03",
	}
	opts.OutDir = outDir

	var stdout, stderr bytes.Buffer
	start := time.Now()
	require.NoError(t, Run(context.Background(), opts, &stdout, &stderr), stderr.String())
	assert.Less(
		t,
		time.Since(start),
		20*time.Second,
		"spoofdpi is stopped after each case",
	)

	report := stdout.String()
	hosts := "" +
		"  ok.test          https  2/2\n" +
		"  fail.test        https  0/2  EOF(2)\n" +
		"  other.test:8443  https  2/2\n"
	assert.Equal(t, ""+
		"case default  warn 1\n"+hosts+
		"\n"+
		"case 1: --desync-tls-fake-stutter 1  warn 1\n"+hosts+
		"\n"+
		"case 2: --desync-tls-fake-preflight-data 0x16,0x03  warn 1\n"+hosts+
		"\n"+
		"best\n"+
		"  ok.test          https  case default  2/2\n"+
		"  fail.test        https  none\n"+
		"  other.test:8443  https  case default  2/2\n"+
		"\n"+
		"logs: "+outDir+"/<case>.log\n",
		report, "one block per case in run order, each against every host; only the "+
			"warning after the start counts")

	progress := stderr.String()
	assert.NotContains(t, progress, "livetest: case default:", "cases have no start line")
	assert.NotContains(t, progress, "livetest: case 1:", "cases have no start line")
	assert.Contains(t, progress, "livetest: servers that speak QUIC: none\n")
	assert.NotContains(t, progress, "note:")

	log := readLog(t, outDir, "default")
	assert.True(t, strings.HasPrefix(log, bin+" serve --no-tui "),
		"the first line of the log is the full command line")
	assert.Contains(t, log, "args: serve --no-tui ")
	assert.Contains(t, log, "--auto-configure-network=false --clean\n",
		"the baseline runs with spoofdpi's defaults")

	log = readLog(t, outDir, "1")
	assert.Contains(t, log, "args: serve --no-tui ")
	assert.Contains(
		t,
		log,
		"--auto-configure-network=false --clean --desync-tls-fake-stutter 1",
	)

	log = readLog(t, outDir, "2")
	assert.Contains(t, log, "--clean --desync-tls-fake-preflight-data 0x16,0x03")
}

func readLog(t *testing.T, dir, id string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, id+".log"))
	require.NoError(t, err)
	return string(b)
}

func TestRun_FreeListenAddr(t *testing.T) {
	bin := fakeSpoofdpi(t)
	outDir := filepath.Join(t.TempDir(), "logs")
	opts := testOptions(bin, "")
	opts.OutDir = outDir
	opts.Repeat = 1
	opts.Timeout = 200 * time.Millisecond

	var stdout, stderr bytes.Buffer
	require.NoError(t, Run(context.Background(), opts, &stdout, &stderr), stderr.String())
	listen := regexp.MustCompile(`--listen-addr (\S+) `)
	m := listen.FindStringSubmatch(readLog(t, outDir, "default"))
	require.NotNil(t, m)
	host, port, err := net.SplitHostPort(m[1])
	require.NoError(t, err)
	assert.Equal(t, "127.0.0.1", host)
	assert.NotEqual(t, "0", port)
	assert.Equal(t, m, listen.FindStringSubmatch(readLog(t, outDir, "1")),
		"every case of a run listens on the same address")
}

func TestFreeListenAddr(t *testing.T) {
	addr, err := freeListenAddr()
	require.NoError(t, err)
	ln, err := net.Listen("tcp", addr)
	require.NoError(t, err, "the port is free")
	_ = ln.Close()
}

func TestRun_SitesInParallel(t *testing.T) {
	// The first request for each site waits for the first request for the
	// other, which only arrives in time if the sites are requested at the
	// same time.
	arrived := map[string]chan struct{}{
		"a.test": make(chan struct{}),
		"b.test": make(chan struct{}),
	}
	once := map[string]*sync.Once{"a.test": {}, "b.test": {}}
	other := map[string]string{"a.test": "b.test", "b.test": "a.test"}
	listen, _ := newProxy(t, func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		once[host].Do(func() { close(arrived[host]) })
		select {
		case <-arrived[other[host]]:
			w.WriteHeader(http.StatusNoContent)
		case <-time.After(3 * time.Second):
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	})

	opts := testOptions(fakeSpoofdpi(t), listen)
	opts.Repeat = 3
	opts.Hosts = []string{"a.test", "b.test"}
	opts.Adds = []string{"--desync-tls-split-disorder", "--desync-tls-split-disorder"}

	var stdout, stderr bytes.Buffer
	require.NoError(t, Run(context.Background(), opts, &stdout, &stderr), stderr.String())
	assert.Contains(t, stdout.String(), ""+
		"case 1: --desync-tls-split-disorder  warn 1\n"+
		"  a.test  https  3/3\n"+
		"  b.test  https  3/3\n"+
		"\n"+
		"case 2: --desync-tls-split-disorder  warn 1\n"+
		"  a.test  https  3/3\n"+
		"  b.test  https  3/3\n")
}

// TestRun_QUIC runs cases against a fake SOCKS5 server, with a site whose
// server speaks QUIC and one whose server does not.
func TestRun_QUIC(t *testing.T) {
	// The baseline's QUIC tries, the first four, get Version Negotiation.
	server := &fakeSOCKS5{answer: func(n int, p []byte) [][]byte {
		if n <= 4 {
			return [][]byte{quicVersionNegotiation(t, p)}
		}
		return [][]byte{quicServerInitial(t, p)}
	}}
	outDir := filepath.Join(t.TempDir(), "logs")
	opts := testOptions(fakeSpoofdpi(t), server.start(t))
	opts.OutDir = outDir
	var askedMu sync.Mutex
	var asked []site
	opts.supportsQUIC = func(ctx context.Context, s site) bool {
		askedMu.Lock()
		asked = append(asked, s)
		askedMu.Unlock()
		return quicAt("ok.test")(ctx, s)
	}
	opts.Hosts = []string{"ok.test", "ok.test:8080", "other.test"}
	opts.Adds = []string{"--desync-tls-split-disorder", "--desync-tls-fake-stutter 1"}

	var stdout, stderr bytes.Buffer
	require.NoError(t, Run(context.Background(), opts, &stdout, &stderr), stderr.String())
	passed := "" +
		"  ok.test       https  2/2\n" +
		"                quic   2/2\n" +
		"  ok.test:8080  https  2/2\n" +
		"                quic   2/2\n" +
		"  other.test    https  2/2\n"
	assert.Equal(t, ""+
		"case default  warn 1\n"+
		"  ok.test       https  2/2\n"+
		"                quic   0/2  UNK(2)\n"+
		"  ok.test:8080  https  2/2\n"+
		"                quic   0/2  UNK(2)\n"+
		"  other.test    https  2/2\n"+
		"\n"+
		"case 1: --desync-tls-split-disorder  warn 1\n"+passed+
		"\n"+
		"case 2: --desync-tls-fake-stutter 1  warn 1\n"+passed+
		"\n"+
		"best\n"+
		"  ok.test       https  case default  2/2\n"+
		"                quic   case 1        2/2\n"+
		"  ok.test:8080  https  case default  2/2\n"+
		"                quic   case 1        2/2\n"+
		"  other.test    https  case default  2/2\n"+
		"\n"+
		"logs: "+outDir+"/<case>.log\n",
		stdout.String(),
		"every case, the baseline included, checks QUIC for the hosts whose server "+
			"speaks it; HTTPS and QUIC have a best each")
	assert.Equal(t, int64(12), server.assocs.Load())
	assert.ElementsMatch(t,
		[]site{at("ok.test"), {host: "ok.test", port: 8080}, at("other.test")}, asked,
		"the QUIC support of every host is checked on its port")
	server.mu.Lock()
	assert.ElementsMatch(t, []string{"ok.test:443", "ok.test:8080"}, slices.Compact(
		slices.Sorted(slices.Values(server.dests))),
		"the QUIC tries go to the host's port")
	server.mu.Unlock()

	assert.NotContains(t, stderr.String(), "note:")
	assert.Contains(t, stderr.String(), ""+
		"livetest: checking which servers speak QUIC (up to 10s)\n"+
		"livetest: servers that speak QUIC: ok.test, ok.test:8080\n")
	for _, id := range []string{"default", "1", "2"} {
		assert.Contains(t, readLog(t, outDir, id), "--app-mode socks5 ",
			"every case runs in socks5 mode: %s", id)
	}
}

// TestRun_QUICSupportOnHostPort checks the QUIC support of a host on its
// port, with the check Run uses by default.
func TestRun_QUICSupportOnHostPort(t *testing.T) {
	port, snis := quicUDPServer(t, func(_ int, p []byte) [][]byte {
		return [][]byte{quicServerInitial(t, p)}
	})
	server := &fakeSOCKS5{answer: func(_ int, p []byte) [][]byte {
		return [][]byte{quicServerInitial(t, p)}
	}}
	host := "127.0.0.1:" + strconv.Itoa(port)
	opts := testOptions(fakeSpoofdpi(t), server.start(t))
	opts.Hosts = []string{host}
	opts.Repeat = 1
	opts.supportsQUIC = nil

	var stdout, stderr bytes.Buffer
	require.NoError(t, Run(context.Background(), opts, &stdout, &stderr), stderr.String())
	assert.Contains(t, stderr.String(), "livetest: servers that speak QUIC: "+host+"\n")
	assert.NotEmpty(t, snis(), "the support check went to the host's port")
	assert.Contains(t, stdout.String(), ""+
		"case 1: --desync-tls-split-disorder  warn 1\n"+
		"  "+host+"  https  1/1\n"+
		"  "+strings.Repeat(" ", len(host))+"  quic   1/1\n")
	server.mu.Lock()
	defer server.mu.Unlock()
	assert.Equal(t, []string{host, host}, server.dests,
		"the QUIC tries of every case go to the host's port")
}

func TestRun_NoQUIC(t *testing.T) {
	outDir := filepath.Join(t.TempDir(), "logs")
	opts := testOptions(fakeSpoofdpi(t), fakeProxy(t, DefaultUserAgent))
	opts.OutDir = outDir
	var asked []string
	opts.supportsQUIC = func(_ context.Context, s site) bool {
		asked = append(asked, s.String())
		return false
	}

	var stdout, stderr bytes.Buffer
	require.NoError(t, Run(context.Background(), opts, &stdout, &stderr), stderr.String())
	assert.Equal(
		t,
		[]string{"ok.test"},
		asked,
		"the QUIC support of every host is checked",
	)
	assert.NotContains(t, stderr.String(), "note:")
	assert.Contains(t, readLog(t, outDir, "1"), "--app-mode socks5 ")
	assert.Contains(
		t,
		stdout.String(),
		"case 1: --desync-tls-split-disorder  warn 1\n  ok.test  https  2/2",
	)
	assert.NotContains(t, stdout.String(), "quic", "a host without QUIC has no quic row")
}

// TestRun_QUICHosts checks over QUIC only the hosts of QUICHosts, without
// checking which servers speak QUIC.
func TestRun_QUICHosts(t *testing.T) {
	for name, tc := range map[string]struct {
		quicHosts []string
		wantQUIC  []string
	}{
		"listed":           {quicHosts: []string{"ok.test:8080"}, wantQUIC: []string{"ok.test:8080"}},
		"empty":            {quicHosts: []string{}},
		"another spelling": {quicHosts: []string{"OK.test:443"}, wantQUIC: []string{"ok.test:443"}},
	} {
		t.Run(name, func(t *testing.T) {
			server := &fakeSOCKS5{answer: func(_ int, p []byte) [][]byte {
				return [][]byte{quicServerInitial(t, p)}
			}}
			opts := testOptions(fakeSpoofdpi(t), server.start(t))
			opts.Repeat = 1
			opts.Hosts = []string{"ok.test", "ok.test:8080", "other.test"}
			opts.QUICHosts = tc.quicHosts
			var asked atomic.Int32
			opts.supportsQUIC = func(context.Context, site) bool {
				asked.Add(1)
				return true
			}

			var stdout, stderr bytes.Buffer
			require.NoError(t, Run(context.Background(), opts, &stdout, &stderr),
				stderr.String())
			assert.Zero(t, asked.Load(), "no server is checked for QUIC support")
			assert.NotContains(t, stderr.String(), "speak QUIC")
			assert.Equal(t, 2*len(tc.wantQUIC), strings.Count(stdout.String(), "quic   1/1"),
				"each case checks the listed hosts over QUIC")
			server.mu.Lock()
			defer server.mu.Unlock()
			assert.ElementsMatch(t, tc.wantQUIC,
				slices.Compact(slices.Sorted(slices.Values(server.dests))),
				"the QUIC tries go to the listed hosts only")
		})
	}
}

func TestRun_CancelMidQUIC(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Interrupt during the baseline's second QUIC try, which gets no
	// answer.
	server := &fakeSOCKS5{answer: func(n int, p []byte) [][]byte {
		if n == 1 {
			return [][]byte{quicServerInitial(t, p)}
		}
		cancel()
		return nil
	}}
	opts := testOptions(fakeSpoofdpi(t), server.start(t))
	opts.Repeat = 3
	opts.supportsQUIC = quicAt("ok.test")
	opts.Adds = []string{"--desync-tls-split-disorder", "--desync-tls-split-disorder"}

	var stdout, stderr bytes.Buffer
	start := time.Now()
	err := Run(ctx, opts, &stdout, &stderr)
	assert.Less(t, time.Since(start), opts.Timeout, "the try in progress stops at once")

	var interrupted *InterruptedError
	require.ErrorAs(t, err, &interrupted)
	assert.Regexp(
		t,
		`(?m)^  ok\.test\s+(https\s+\d/\d\n\s+)?quic\s+1/1$`,
		stdout.String(),
		"the interrupted try is not counted",
	)
	assert.NotContains(t, stdout.String(), "case 1:", "later cases do not run")
}

func TestRun_CancelDuringQUICSupportCheck(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	opts := testOptions("/nonexistent", "127.0.0.1:1")
	opts.supportsQUIC = func(context.Context, site) bool {
		cancel()
		return false
	}

	var stdout, stderr bytes.Buffer
	err := Run(ctx, opts, &stdout, &stderr)
	var interrupted *InterruptedError
	require.ErrorAs(t, err, &interrupted)
	assert.NotContains(t, stderr.String(), "livetest: case", "no case runs")
	assert.NotContains(t, stderr.String(), "servers that speak QUIC:")
	assert.Empty(t, stdout.String(), "no case ran")
}

func TestRun_NoOutWritesNoLogs(t *testing.T) {
	bin := fakeSpoofdpi(t)
	opts := testOptions(bin, fakeProxy(t, DefaultUserAgent))

	wd := t.TempDir()
	t.Chdir(wd)

	var stdout, stderr bytes.Buffer
	require.NoError(t, Run(context.Background(), opts, &stdout, &stderr), stderr.String())

	assert.Contains(t, stdout.String(), "https  2/2")
	assert.NotContains(t, stdout.String(), "logs:")
	entries, err := os.ReadDir(wd)
	require.NoError(t, err)
	assert.Empty(t, entries, "no log files without --out")
}

func TestRun_SpoofdpiExitsEarly(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "spoofdpi")
	require.NoError(
		t,
		os.WriteFile(bin, []byte("#!/bin/sh\necho 'FTL bad flag'\nexit 1\n"), 0o755),
	)

	var stdout, stderr bytes.Buffer
	err := Run(context.Background(), testOptions(bin, "127.0.0.1:1"), &stdout, &stderr)
	require.NoError(t, err, "a failed case is reported, not fatal")
	assert.NotContains(t, stderr.String(), "exited before starting",
		"the error is in the block only")
	assert.Equal(t, ""+
		"case default\n"+
		"  error: spoofdpi exited before starting: FTL bad flag\n"+
		"\n"+
		"case 1: --desync-tls-split-disorder\n"+
		"  error: spoofdpi exited before starting: FTL bad flag\n"+
		"\n",
		stdout.String(), "a failed case still has its block, and there is no best")
}

// logsAtWrite is a writer that records which case logs exist at each write.
type logsAtWrite struct {
	dir    string
	writes []string
	logs   [][]string
}

func (w *logsAtWrite) Write(p []byte) (int, error) {
	entries, _ := os.ReadDir(w.dir)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	w.writes = append(w.writes, string(p))
	w.logs = append(w.logs, names)
	return len(p), nil
}

func TestRun_BlocksAreWrittenAsCasesFinish(t *testing.T) {
	outDir := filepath.Join(t.TempDir(), "logs")
	opts := testOptions(fakeSpoofdpi(t), fakeProxy(t, DefaultUserAgent))
	opts.OutDir = outDir

	stdout := &logsAtWrite{dir: outDir}
	var stderr bytes.Buffer
	require.NoError(t, Run(context.Background(), opts, stdout, &stderr), stderr.String())

	require.GreaterOrEqual(t, len(stdout.writes), 3)
	assert.Equal(t, []string{"default.log"}, stdout.logs[0],
		"the baseline's block is written before case 1 starts")
	assert.Equal(t, []string{"1.log", "default.log"}, stdout.logs[1])
	assert.True(t, strings.HasPrefix(stdout.writes[0], "case default"))
	assert.True(t, strings.HasPrefix(stdout.writes[1], "case 1: "))
	assert.True(t, strings.HasPrefix(stdout.writes[2], "best\n"))
}

func TestRun_IgnoredFlagsAreWarnedAndDropped(t *testing.T) {
	bin := fakeSpoofdpi(t)
	outDir := filepath.Join(t.TempDir(), "logs")
	opts := testOptions(bin, fakeProxy(t, DefaultUserAgent))
	opts.OutDir = outDir
	opts.Adds = []string{
		"--config /tmp/a -c /tmp/b --log-level=info --tsl-typo --desync-tls-fake-stutter 1",
	}

	var stdout, stderr bytes.Buffer
	require.NoError(t, Run(context.Background(), opts, &stdout, &stderr), stderr.String())

	progress := stderr.String()
	for _, want := range []string{
		"livetest: case 1: ignored --config /tmp/a (set by livetest)",
		"livetest: case 1: ignored -c /tmp/b (set by livetest)",
		"livetest: case 1: ignored --log-level=info (set by livetest)",
		"livetest: case 1: ignored unknown flag --tsl-typo",
	} {
		assert.Contains(t, progress, want+"\n")
	}
	assert.Contains(t, stdout.String(), "case 1: --desync-tls-fake-stutter 1  warn 1\n",
		"the header shows the options that are kept")

	log := readLog(t, outDir, "1")
	assert.Contains(
		t,
		log,
		"--auto-configure-network=false --clean --desync-tls-fake-stutter 1\n",
	)
	for _, dropped := range []string{"/tmp/a", "/tmp/b", "=info", "--tsl-typo"} {
		assert.NotContains(t, log, dropped)
	}
	assert.Contains(t, stdout.String(), "https  2/2")
}

func TestRun_UserAgent(t *testing.T) {
	bin := fakeSpoofdpi(t)
	opts := testOptions(bin, fakeProxy(t, "foo"))
	opts.UserAgent = "foo"

	var stdout, stderr bytes.Buffer
	require.NoError(t, Run(context.Background(), opts, &stdout, &stderr), stderr.String())
	assert.Contains(t, stdout.String(), "https  2/2")
}

func TestRun_CannotCreateOut(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(file, nil, 0o644))
	opts := testOptions("/nonexistent", "127.0.0.1:1")
	opts.OutDir = filepath.Join(file, "logs")

	var stdout, stderr bytes.Buffer
	assert.Error(t, Run(context.Background(), opts, &stdout, &stderr))
}

// TestImportIsolation keeps the livetest package independent of the server: it runs
// spoofdpi as a separate process instead.
func TestImportIsolation(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go command not found")
	}
	out, err := exec.Command(goBin, "list", "-deps", ".").Output()
	require.NoError(t, err)

	deps := strings.Fields(string(out))
	for _, pkg := range []string{"internal/config", "internal/proxy", "internal/desync"} {
		for _, dep := range deps {
			assert.False(t,
				strings.HasPrefix(dep, "github.com/xvzc/spoofdpi/"+pkg),
				"livetest imports %s", dep)
		}
	}
	assert.Contains(t, deps, "github.com/xvzc/spoofdpi/internal/cmd/livetest")
}

// writeScript writes a shell script that stands in for spoofdpi.
func writeScript(t *testing.T, body string) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "spoofdpi")
	require.NoError(t, os.WriteFile(bin, []byte("#!/bin/sh\n"+body), 0o755))
	return bin
}

// newProxy stands in for spoofdpi's SOCKS5 proxy until the test ends: it
// opens every CONNECT tunnel and serves handler on it itself, over TLS
// with the certificate of testTLS. It returns
// the proxy's address and the number of tunnels it opened.
func newProxy(t *testing.T, handler http.HandlerFunc) (string, *atomic.Int64) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	tunnels := &tunnelListener{
		conns: make(chan net.Conn),
		done:  make(chan struct{}),
		addr:  ln.Addr(),
	}
	server := &http.Server{Handler: handler}
	conns := &atomic.Int64{}
	serverTLS, _ := testTLS()
	var wg sync.WaitGroup
	wg.Go(func() { _ = server.Serve(tls.NewListener(tunnels, serverTLS)) })
	wg.Go(func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Go(func() {
				br := bufio.NewReader(conn)
				if !socks5Connect(conn, br, false) {
					_ = conn.Close()
					return
				}
				conns.Add(1)
				select {
				case tunnels.conns <- bufConn{conn, br}:
				case <-tunnels.done:
					_ = conn.Close()
				}
			})
		}
	})
	t.Cleanup(func() {
		_ = ln.Close()
		_ = server.Close()
		wg.Wait()
	})
	return ln.Addr().String(), conns
}

// tunnelListener is a net.Listener that accepts the tunnels newProxy
// opens.
type tunnelListener struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
	addr  net.Addr
}

func (l *tunnelListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.conns:
		return conn, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *tunnelListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *tunnelListener) Addr() net.Addr { return l.addr }

// socks5Connect answers a SOCKS5 CONNECT request on conn, without
// authentication, with success, or with a failure if refuse is set, and
// reports whether the tunnel is open.
func socks5Connect(conn net.Conn, br *bufio.Reader, refuse bool) bool {
	greeting := make([]byte, 2)
	if _, err := io.ReadFull(br, greeting); err != nil {
		return false
	}
	if _, err := io.ReadFull(br, make([]byte, greeting[1])); err != nil {
		return false
	}
	_, _ = conn.Write([]byte{proto.SOCKSVersion, proto.SOCKS5AuthNone})
	if _, err := proto.ReadSocks5Request(bufConn{conn, br}); err != nil {
		return false
	}
	if refuse {
		_ = proto.NewSOCKS5Reply(proto.SOCKS5RCodeHostUnreachable).Write(conn)
		return false
	}
	_ = proto.SOCKS5SuccessResponse().Write(conn)
	return true
}

func TestRun_StartTimeout(t *testing.T) {
	bin := writeScript(t, "echo 'INF starting'\nexec sleep 30\n")
	opts := testOptions(bin, "127.0.0.1:1")
	opts.startTimeout = 200 * time.Millisecond

	var stdout, stderr bytes.Buffer
	start := time.Now()
	require.NoError(t, Run(context.Background(), opts, &stdout, &stderr))
	assert.Less(t, time.Since(start), 5*time.Second)
	assert.Contains(t, stdout.String(), "  error: spoofdpi did not start within 200ms")
	assert.NotContains(t, stderr.String(), "did not start")
}

func TestRun_KillsAfterGracePeriod(t *testing.T) {
	// The script, and the sleep it becomes, ignore SIGINT.
	bin := writeScript(t, "trap '' INT\necho 'INF server started'\nexec sleep 30\n")
	opts := testOptions(bin, fakeProxy(t, DefaultUserAgent))
	opts.stopGrace = 200 * time.Millisecond

	var stdout, stderr bytes.Buffer
	start := time.Now()
	require.NoError(t, Run(context.Background(), opts, &stdout, &stderr), stderr.String())
	assert.Less(t, time.Since(start), 5*time.Second, "spoofdpi is killed")
	assert.Contains(t, stdout.String(), "https  2/2")
}

func TestRun_CancelMidCase(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var okRequests atomic.Int64
	listen, _ := newProxy(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "ok.test" && okRequests.Add(1) == 1 {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		// Interrupt during the baseline's second request for ok.test, and
		// hold every other request until the client gives up.
		if r.Host == "ok.test" {
			cancel()
		}
		<-r.Context().Done()
	})

	bin := fakeSpoofdpi(t)
	opts := testOptions(bin, listen)
	opts.Repeat = 3
	opts.Hosts = []string{"ok.test", "hold.test"}
	opts.Adds = []string{"--desync-tls-split-disorder", "--desync-tls-split-disorder"}

	var stdout, stderr bytes.Buffer
	err := Run(ctx, opts, &stdout, &stderr)

	var interrupted *InterruptedError
	require.ErrorAs(t, err, &interrupted)
	assert.Equal(t, 130, interrupted.ExitStatus())

	report := stdout.String()
	assert.Contains(t, report, "case default  warn 1\n  ok.test    https  1/1\n",
		"the interrupted request is not counted")
	assert.NotContains(t, report, "hold.test", "a host without results has no row")
	assert.Contains(
		t,
		report,
		"best\n  ok.test    https  case default  1/1\n",
		"the results so far are ranked",
	)
	assert.NotContains(t, report, "case 1:", "later cases do not run")
}

func TestRun_CancelBeforeStart(t *testing.T) {
	bin := writeScript(t, "exec sleep 30\n")
	opts := testOptions(bin, "127.0.0.1:1")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	time.AfterFunc(100*time.Millisecond, cancel)

	var stdout, stderr bytes.Buffer
	err := Run(ctx, opts, &stdout, &stderr)

	var interrupted *InterruptedError
	require.ErrorAs(t, err, &interrupted)
	assert.Empty(t, stdout.String(), "a case cut off before it started has no block")
}

func TestInterruptedError_ExitStatus(t *testing.T) {
	for sig, want := range map[os.Signal]int{
		syscall.SIGINT:  130,
		syscall.SIGTERM: 143,
		syscall.SIGHUP:  129,
		nil:             130,
	} {
		assert.Equal(t, want, (&InterruptedError{Signal: sig}).ExitStatus(), sig)
	}
}

func TestStopOnSignal(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGHUP} {
		t.Run(sig.String(), func(t *testing.T) {
			if signal.Ignored(sig) {
				t.Skip("the test process ignores the signal")
			}
			ctx, stop := stopOnSignal(context.Background())
			defer stop()

			require.NoError(t, syscall.Kill(os.Getpid(), sig))
			select {
			case <-ctx.Done():
			case <-time.After(5 * time.Second):
				t.Fatal("the context was not cancelled")
			}
			var interrupted *InterruptedError
			require.True(t, errors.As(context.Cause(ctx), &interrupted))
			assert.Equal(t, sig, interrupted.Signal)
		})
	}
}

func TestInterruptedError_Message(t *testing.T) {
	assert.Equal(
		t,
		"interrupted by SIGINT",
		(&InterruptedError{Signal: syscall.SIGINT}).Error(),
	)
	assert.Equal(
		t,
		"interrupted by SIGTERM",
		(&InterruptedError{Signal: syscall.SIGTERM}).Error(),
	)
	assert.Equal(
		t,
		"interrupted by SIGHUP",
		(&InterruptedError{Signal: syscall.SIGHUP}).Error(),
	)
	assert.Equal(t, "interrupted", (&InterruptedError{}).Error())
}

func TestStopOnSignal_IgnoredSIGHUP(t *testing.T) {
	if signal.Ignored(syscall.SIGHUP) {
		t.Skip("the test process already ignores SIGHUP")
	}
	signal.Ignore(syscall.SIGHUP)
	t.Cleanup(func() {
		// signal.Reset would leave SIGHUP reported as ignored. Notify
		// clears that, and Stop then restores the default action.
		c := make(chan os.Signal, 1)
		signal.Notify(c, syscall.SIGHUP)
		signal.Stop(c)
	})
	require.True(t, signal.Ignored(syscall.SIGHUP))

	ctx, stop := stopOnSignal(context.Background())
	defer stop()

	assert.True(t, signal.Ignored(syscall.SIGHUP), "SIGHUP is still ignored")
	// Were SIGHUP registered, it would no longer be ignored and would
	// cancel the context.
	require.NoError(t, syscall.Kill(os.Getpid(), syscall.SIGHUP))
	select {
	case <-ctx.Done():
		t.Fatal("an ignored SIGHUP cancelled the context")
	case <-time.After(200 * time.Millisecond):
	}
}

var testCaseFlags = SplitServerFlags(testServerFlags)

// fakeSOCKS5 stands in for spoofdpi in socks5 mode. It answers CONNECT
// requests, over TLS with the certificate of testTLS, and plain HTTP proxy
// requests, with a 204 itself, and relays
// each datagram of a UDP association to answer instead of a server.
type fakeSOCKS5 struct {
	// assocRep is the reply code of UDP ASSOCIATE.
	assocRep byte
	// unspecifiedBind makes UDP ASSOCIATE reply with 0.0.0.0 as the
	// relay's address.
	unspecifiedBind bool
	// answer returns the payloads to send back for the datagram payload
	// of the n-th association, counted from 1.
	answer func(n int, payload []byte) [][]byte
	// answerFromElsewhere sends the answers from a socket other than the
	// relay.
	answerFromElsewhere bool

	assocs atomic.Int64
	mu     sync.Mutex
	// dests are the destinations of the datagrams, as host:port.
	dests []string
	// initials are the payloads of the datagrams.
	initials [][]byte
}

// start serves s on a local port until the test ends and returns its
// address.
func (s *fakeSOCKS5) start(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	var wg sync.WaitGroup
	var connsMu sync.Mutex
	var conns []net.Conn
	wg.Go(func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			connsMu.Lock()
			conns = append(conns, conn)
			connsMu.Unlock()
			wg.Go(func() {
				defer func() { _ = conn.Close() }()
				s.serve(t, conn)
			})
		}
	})
	t.Cleanup(func() {
		_ = ln.Close()
		connsMu.Lock()
		for _, conn := range conns {
			_ = conn.Close()
		}
		connsMu.Unlock()
		wg.Wait()
	})
	return ln.Addr().String()
}

// bufConn is a net.Conn whose reads go through a bufio.Reader.
type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (c bufConn) Read(b []byte) (int, error) { return c.r.Read(b) }

func (s *fakeSOCKS5) serve(t *testing.T, conn net.Conn) {
	br := bufio.NewReader(conn)
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	if first[0] != proto.SOCKSVersion {
		serveHTTP(br, conn)
		return
	}

	greeting := make([]byte, 2)
	if _, err := io.ReadFull(br, greeting); err != nil {
		return
	}
	if _, err := io.ReadFull(br, make([]byte, greeting[1])); err != nil {
		return
	}
	_, _ = conn.Write([]byte{proto.SOCKSVersion, proto.SOCKS5AuthNone})

	req, err := proto.ReadSocks5Request(bufConn{conn, br})
	if err != nil {
		return
	}
	switch req.Cmd {
	case proto.SOCKS5CmdConnect:
		_ = proto.SOCKS5SuccessResponse().Write(conn)
		serverTLS, _ := testTLS()
		tlsConn := tls.Server(bufConn{conn, br}, serverTLS)
		serveHTTP(bufio.NewReader(tlsConn), tlsConn)
	case proto.SOCKS5CmdUDPAssociate:
		s.serveUDP(t, conn, br)
	}
}

// serveHTTP answers one HTTP request with a 204.
func serveHTTP(br *bufio.Reader, conn net.Conn) {
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	_, _ = io.Copy(io.Discard, req.Body)
	_, _ = io.WriteString(conn, "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
}

// serveUDP serves a UDP association until the client closes conn.
func (s *fakeSOCKS5) serveUDP(t *testing.T, conn net.Conn, br *bufio.Reader) {
	n := int(s.assocs.Add(1))
	if s.assocRep != proto.SOCKS5RCodeSuccess {
		_ = proto.NewSOCKS5Reply(s.assocRep).Write(conn)
		return
	}
	localIP := conn.LocalAddr().(*net.TCPAddr).IP
	relay, err := net.ListenUDP("udp", &net.UDPAddr{IP: localIP})
	if err != nil {
		t.Error(err)
		return
	}
	bind := relay.LocalAddr().(*net.UDPAddr)
	bindIP := bind.IP
	if s.unspecifiedBind {
		bindIP = net.IPv4zero
	}
	_ = proto.SOCKS5SuccessResponse().Bind(bindIP).Port(bind.Port).Write(conn)

	clientIP := conn.RemoteAddr().(*net.TCPAddr).IP
	sender := relay
	if s.answerFromElsewhere {
		other, err := net.ListenUDP("udp", &net.UDPAddr{IP: localIP})
		if err != nil {
			t.Error(err)
			return
		}
		defer func() { _ = other.Close() }()
		sender = other
	}
	var relayDone sync.WaitGroup
	defer relayDone.Wait()
	defer func() { _ = relay.Close() }()
	relayDone.Go(func() {
		buf := make([]byte, 65535)
		for {
			m, src, err := relay.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if !src.IP.Equal(clientIP) {
				t.Errorf("datagram from %s, want from %s", src.IP, clientIP)
				continue
			}
			b := buf[:m]
			if len(b) < 5 || b[3] != proto.SOCKS5AddrTypeFQDN || len(b) < 5+int(b[4])+2 {
				t.Errorf("datagram header %x is not a domain name header", b[:min(len(b), 8)])
				continue
			}
			hostEnd := 5 + int(b[4])
			dest := net.JoinHostPort(
				string(b[5:hostEnd]),
				strconv.Itoa(int(b[hostEnd])<<8|int(b[hostEnd+1])),
			)
			payload := bytes.Clone(b[hostEnd+2:])
			s.mu.Lock()
			s.dests = append(s.dests, dest)
			s.initials = append(s.initials, payload)
			s.mu.Unlock()

			if s.answer == nil {
				continue
			}
			// The header names the server the answer comes from.
			header := []byte{0, 0, 0, proto.SOCKS5AddrTypeIPv4, 192, 0, 2, 1, 1, 187}
			for _, a := range s.answer(n, payload) {
				_, _ = sender.WriteToUDP(append(bytes.Clone(header), a...), src)
			}
		}
	})
	// The association ends when the client closes the control connection.
	_, _ = io.Copy(io.Discard, br)
}

// quicServerInitial returns a server Initial that answers the client
// Initial clientInitial. It runs on the fake server's goroutines, so it
// reports errors with t.Error.
func quicServerInitial(t *testing.T, clientInitial []byte) []byte {
	h, err := proto.ParseQUICLongHeader(clientInitial)
	if err != nil {
		t.Error(err)
		return nil
	}
	keys, err := proto.QUICInitialKeysFor(h.DCID, true)
	if err != nil {
		t.Error(err)
		return nil
	}
	packet, err := proto.SealQUICInitial(proto.QUICInitialPacket{
		DCID:    h.SCID,
		SCID:    []byte{9, 9, 9, 9, 9, 9, 9, 9},
		PNLen:   2,
		Payload: proto.AppendQUICCryptoFrame(nil, 0, []byte("server hello")),
	}, keys, 0)
	if err != nil {
		t.Error(err)
	}
	return packet
}

// quicVersionNegotiation returns a Version Negotiation packet, listing only
// QUIC v2, that answers the client Initial clientInitial.
func quicVersionNegotiation(t *testing.T, clientInitial []byte) []byte {
	h, err := proto.ParseQUICLongHeader(clientInitial)
	if err != nil {
		t.Error(err)
		return nil
	}
	b := []byte{0xC0, 0, 0, 0, 0, byte(len(h.SCID))}
	b = append(b, h.SCID...)
	b = append(b, byte(len(h.DCID)))
	b = append(b, h.DCID...)
	return append(b, 0x6b, 0x33, 0x43, 0xcf)
}
