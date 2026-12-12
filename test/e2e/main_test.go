//go:build e2e

// Package e2e runs the real spoofdpi binary. It checks where its fake packets
// leave, that TUN mode resets the network on exit, and that the HTTP and
// SOCKS5 modes work on the network the host is on.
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
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

const buildHint = "build it first: go build -o out/e2e/spoofdpi ./cmd/spoofdpi"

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
		"spoofdpi binary (default out/e2e/spoofdpi)",
	)
	portFlag           = flag.Int("port", 18089, "proxy listen port")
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
		bin = filepath.Join(repoRoot, "out", "e2e", "spoofdpi")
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

// chownToSudoUser gives the artifacts dir, and the parents root created, back
// to the user who ran sudo.
func chownToSudoUser() {
	uid, errU := strconv.Atoi(os.Getenv("SUDO_UID"))
	gid, errG := strconv.Atoi(os.Getenv("SUDO_GID"))
	if errU != nil || errG != nil || os.Geteuid() != 0 {
		return
	}
	if _, err := os.Stat(outDir); err != nil {
		return
	}
	_ = filepath.WalkDir(outDir, func(p string, _ os.DirEntry, err error) error {
		if err == nil {
			_ = os.Lchown(p, uid, gid)
		}
		return nil
	})
	for d := filepath.Dir(outDir); d != filepath.Dir(d); d = filepath.Dir(d) {
		st, err := os.Stat(d)
		if err != nil || st.Sys().(*syscall.Stat_t).Uid != 0 {
			return
		}
		_ = os.Lchown(d, uid, gid)
	}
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

// output runs a command and returns its combined output. The OS commands that
// build snapshots may fail on a bare system; the snapshot then holds the error
// text, the same before and after.
func output(name string, args ...string) string {
	out, _ := exec.Command(name, args...).CombinedOutput()
	return string(out)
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
	setParentDeathSignal(cmd)
	if err := cmd.Start(); err != nil {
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

// stop sends SIGINT, which makes spoofdpi reset the network, and waits up to
// timeout. It reports false when spoofdpi had to be killed.
func (p *spoofdpiProc) stop(timeout time.Duration) bool {
	if p.exited() {
		return true
	}
	_ = p.cmd.Process.Signal(os.Interrupt)
	select {
	case <-p.done:
		return true
	case <-time.After(timeout):
		p.kill()
		return false
	}
}

func (p *spoofdpiProc) exitCode() int { return p.cmd.ProcessState.ExitCode() }

// capture counts the low-TTL packets (the fakes) seen on one interface, IPv4
// and IPv6 apart. For IPv6 the TTL is the hop limit.
type capture struct {
	iface  string
	cancel context.CancelFunc
	done   chan struct{}

	mu       sync.Mutex
	fakes4   int
	fakes6   int
	badSums  int
	ttlsSeen map[uint8]bool
}

// startCapture opens iface with pcap directly rather than through spoofdpi's
// own capture code, so that the check does not depend on the code it checks.
func startCapture(t *testing.T, iface string) *capture {
	t.Helper()
	inactive, err := pcap.NewInactiveHandle(iface)
	if err != nil {
		t.Fatalf("capture %s: %v", iface, err)
	}
	defer inactive.CleanUp()
	for _, err := range []error{
		inactive.SetSnapLen(65535),
		inactive.SetPromisc(false),
		inactive.SetTimeout(50 * time.Millisecond),
		inactive.SetImmediateMode(true),
	} {
		if err != nil {
			t.Fatalf("capture %s: %v", iface, err)
		}
	}
	handle, err := inactive.Activate()
	if err != nil {
		t.Fatalf("capture %s: %v", iface, err)
	}
	if err := handle.SetBPFFilter(fakeFilter); err != nil {
		handle.Close()
		t.Fatalf("capture %s: %v", iface, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	c := &capture{
		iface:    iface,
		cancel:   cancel,
		done:     make(chan struct{}),
		ttlsSeen: map[uint8]bool{},
	}
	go c.run(ctx, handle)
	t.Cleanup(c.stop)
	return c
}

func (c *capture) run(ctx context.Context, handle *pcap.Handle) {
	defer close(c.done)
	defer handle.Close()
	linkType := handle.LinkType() // DLT_NULL/LOOP on utun, Ethernet elsewhere
	for ctx.Err() == nil {
		data, _, err := handle.ReadPacketData()
		if errors.Is(err, pcap.NextErrorTimeoutExpired) {
			continue
		}
		if err != nil {
			return
		}
		c.record(gopacket.NewPacket(data, linkType, gopacket.Default))
	}
}

func (c *capture) record(packet gopacket.Packet) {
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

// stop ends the capture and waits for the reader to finish. It can be called
// more than once.
func (c *capture) stop() {
	c.cancel()
	<-c.done
}

func (c *capture) ttls() []int {
	c.mu.Lock()
	defer c.mu.Unlock()
	var ttls []int
	for ttl := range c.ttlsSeen {
		ttls = append(ttls, int(ttl))
	}
	return ttls
}

// fakeFilter selects the packets to a server on port 443 whose TTL or hop
// limit is below 64, the default of macOS, Linux, and FreeBSD. spoofdpi
// sends its fakes with the learned hop count minus one, so a fake to a
// server 17 or more hops away is still below it, while the host's other
// packets to the server leave with 64. Packets from the server are left
// out, as their TTL is lowered by the path.
const fakeFilter = "tcp dst port 443 and (ip[8] < 64 or ip6[7] < 64)"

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

func (c *capture) counts() (fakes, badSums int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.fakes4 + c.fakes6, c.badSums
}

// familyCounts returns the number of IPv4 and of IPv6 fakes.
func (c *capture) familyCounts() (fakes4, fakes6 int) {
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

// fetchStatus fetches rawURL without following redirects, through proxyURL
// when it is not empty, and returns the status code.
func fetchStatus(rawURL, proxyURL string) (int, error) {
	transport := &http.Transport{DisableKeepAlives: true}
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
