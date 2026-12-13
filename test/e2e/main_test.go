//go:build e2e

// Package e2e runs the real spoofdpi binary. It checks where its fake packets
// leave, that TUN mode resets the network on exit, and that the HTTP and
// SOCKS5 modes work on the network the host is on.
package e2e

import (
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// defaultBin is the spoofdpi binary that the tests run without -bin,
// relative to the repository root.
var defaultBin = filepath.Join("out", "e2e", "spoofdpi"+exeSuffix())

// exeSuffix is the file name suffix of an executable on this OS.
func exeSuffix() string {
	if runtime.GOOS == "windows" {
		return ".exe"
	}
	return ""
}

var buildHint = "build it first: go build -o " + defaultBin + " ./cmd/spoofdpi"

// urlList is a repeatable flag that also accepts comma-separated values.
type urlList []string

func (l *urlList) String() string { return strings.Join(*l, ",") }

func (l *urlList) Set(v string) error {
	for _, u := range strings.Split(v, ",") {
		if u = strings.TrimSpace(u); u != "" {
			*l = append(*l, u)
		}
	}
	return nil
}

var (
	binFlag = flag.String(
		"bin",
		"",
		"spoofdpi binary (default "+defaultBin+")",
	)
	proxyModesPortFlag = flag.Int(
		"proxy-modes-port", 18090,
		"proxy listen port of the proxy mode test; it differs from -port because "+
			"macOS refuses a port that connections of another user, such as root, "+
			"keep in TIME_WAIT",
	)
	startTimeout = flag.Duration("start-timeout", 20*time.Second, "startup timeout")
	outFlag      = flag.String(
		"out",
		"",
		"artifacts dir of all tests (default out/e2e/fake-egress-<time>)",
	)
	// appArgsFlag reaches every spoofdpi started with startSpoofdpi, which
	// TestFakeEgress_NonRoot does not use, as it checks how spoofdpi refuses
	// to start without root. An option that a test sets itself, such as
	// --app-mode, breaks that test.
	appArgsFlag = flag.String(
		"app-args",
		"",
		"spoofdpi arguments added to every run, after the test's own; "+
			"split on white space",
	)
	urlsFlag urlList

	repoRoot string
	binPath  string // empty when no binary was found
	outDir   string
)

func TestMain(m *testing.M) {
	flag.Var(&urlsFlag, "url", "URL to fetch; repeatable or comma-separated")
	flag.Parse()

	pkgDir, err := os.Getwd()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	repoRoot = filepath.Join(pkgDir, "..", "..")
	if len(urlsFlag) == 0 {
		urlsFlag = urlList{
			"https://www.youtube.com/",
			"https://discord.com/",
			"https://www.pornhub.com/",
		}
	}

	// The tests never build spoofdpi: under sudo, root has no Go toolchain.
	bin := *binFlag
	if bin == "" {
		bin = filepath.Join(repoRoot, defaultBin)
	}
	if abs, err := filepath.Abs(bin); err == nil {
		if st, err := os.Stat(abs); err == nil && !st.IsDir() {
			binPath = abs
		}
	}

	outDir = *outFlag
	if outDir == "" {
		outDir = filepath.Join(repoRoot, "out", "e2e",
			"fake-egress-"+time.Now().Format("20060102-150405"))
	}
	outDir, _ = filepath.Abs(outDir)

	code := m.Run()
	chownToSudoUser()
	os.Exit(code)
}

// requireBin fails t when no spoofdpi binary was found.
func requireBin(t *testing.T) string {
	t.Helper()
	if binPath == "" {
		t.Fatalf("spoofdpi binary not found; %s (or pass -bin)", buildHint)
	}
	return binPath
}

// artifactDir returns the directory for one test's logs and snapshots.
func artifactDir(t *testing.T, name string) string {
	t.Helper()
	dir := filepath.Join(outDir, name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("create artifacts dir: %v", err)
	}
	return dir
}

// spoofdpiProc is a running spoofdpi child.
type spoofdpiProc struct {
	cmd  *exec.Cmd
	done chan struct{} // closed once the process has exited and been reaped
}

// startSpoofdpi starts the binary with its output in logPath, and kills it when
// the test ends so that it never keeps running.
func startSpoofdpi(t *testing.T, logPath string, args ...string) *spoofdpiProc {
	t.Helper()
	logFile, err := os.Create(logPath)
	if err != nil {
		t.Fatalf("create log: %v", err)
	}
	defer func() { _ = logFile.Close() }()

	args = append(args, strings.Fields(*appArgsFlag)...)
	cmd := exec.Command(requireBin(t), args...)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := startChild(cmd); err != nil {
		t.Fatalf("start spoofdpi: %v", err)
	}
	p := &spoofdpiProc{cmd: cmd, done: make(chan struct{})}
	go func() {
		_ = cmd.Wait()
		close(p.done)
	}()
	t.Cleanup(p.kill)
	t.Logf("started spoofdpi pid=%d, log %s", cmd.Process.Pid, logPath)
	return p
}

func (p *spoofdpiProc) exited() bool {
	select {
	case <-p.done:
		return true
	default:
		return false
	}
}

func (p *spoofdpiProc) kill() {
	if !p.exited() {
		_ = p.cmd.Process.Kill()
		<-p.done
	}
}

// stop interrupts spoofdpi (see interrupt), which makes it reset the network,
// and waits up to timeout. It fails when spoofdpi had to be killed: at once
// when the interrupt cannot be sent, or after timeout.
func (p *spoofdpiProc) stop(timeout time.Duration) error {
	if p.exited() {
		return nil
	}
	if err := interrupt(p.cmd.Process); err != nil {
		// A process that exited since needs no interrupt.
		if errors.Is(err, os.ErrProcessDone) {
			<-p.done
			return nil
		}
		p.kill()
		return fmt.Errorf("interrupt failed, killed: %w", err)
	}
	select {
	case <-p.done:
		return nil
	case <-time.After(timeout):
		p.kill()
		return fmt.Errorf("no exit within %s after the interrupt; killed", timeout)
	}
}

func (p *spoofdpiProc) exitCode() int { return p.cmd.ProcessState.ExitCode() }

// fakeTally counts the low-TTL packets (the fakes) that a capture saw, IPv4
// and IPv6 apart. For IPv6 the TTL is the hop limit.
type fakeTally struct {
	mu       sync.Mutex
	fakes4   int
	fakes6   int
	badSums  int
	ttlsSeen map[uint8]bool
}

func (c *fakeTally) record(packet gopacket.Packet) {
	var ttl uint8
	var src, dst net.IP
	var fakes *int
	switch ip := packet.NetworkLayer().(type) {
	case *layers.IPv4:
		ttl, src, dst, fakes = ip.TTL, ip.SrcIP, ip.DstIP, &c.fakes4
	case *layers.IPv6:
		ttl, src, dst, fakes = ip.HopLimit, ip.SrcIP, ip.DstIP, &c.fakes6
	default:
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	(*fakes)++
	c.ttlsSeen[ttl] = true
	// With checksum offload the host leaves the TCP checksum zero (or only the
	// pseudo-header sum) in packets captured before the NIC. A zero checksum is
	// therefore skipped, and the check only catches a wrong, non-zero value.
	tcp, ok := packet.Layer(layers.LayerTypeTCP).(*layers.TCP)
	if ok && tcp.Checksum != 0 && !tcpChecksumValid(src, dst, tcp.Contents, tcp.Payload) {
		c.badSums++
	}
}

func (c *fakeTally) ttls() []int {
	c.mu.Lock()
	defer c.mu.Unlock()
	var ttls []int
	for ttl := range c.ttlsSeen {
		ttls = append(ttls, int(ttl))
	}
	return ttls
}

// lowTTLs returns the TTLs of ttls that expire at the first hop, or before.
func lowTTLs(ttls []int) []int {
	var low []int
	for _, ttl := range ttls {
		if ttl <= 1 {
			low = append(low, ttl)
		}
	}
	return low
}

func (c *fakeTally) counts() (fakes, badSums int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.fakes4 + c.fakes6, c.badSums
}

// familyCounts returns the number of IPv4 and of IPv6 fakes.
func (c *fakeTally) familyCounts() (fakes4, fakes6 int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.fakes4, c.fakes6
}

// tcpChecksumValid recomputes the TCP checksum over the IPv4 or IPv6 pseudo
// header and the segment (its header and its payload); a valid segment sums to
// 0xffff.
func tcpChecksumValid(src, dst net.IP, header, payload []byte) bool {
	var sum uint32
	add := func(b []byte) {
		for i := 0; i+1 < len(b); i += 2 {
			sum += uint32(b[i])<<8 | uint32(b[i+1])
		}
		if len(b)%2 == 1 {
			sum += uint32(b[len(b)-1]) << 8
		}
	}
	for _, addr := range []net.IP{src, dst} {
		if v4 := addr.To4(); v4 != nil {
			add(v4)
		} else {
			add(addr.To16())
		}
	}
	sum += uint32(layers.IPProtocolTCP) + uint32(len(header)+len(payload))
	// The header has an even length, so the two parts sum like one segment.
	add(header)
	add(payload)
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return sum == 0xffff
}

// browserUserAgent is the User-Agent of every fetch. Some sites answer the
// Go default with 403, which looks like a failed fetch.
const browserUserAgent = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) " +
	"AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

// getStatus sends a GET for rawURL with browserUserAgent and returns the
// response status.
func getStatus(client *http.Client, rawURL string) (int, error) {
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", browserUserAgent)
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	return resp.StatusCode, nil
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(b)
}
