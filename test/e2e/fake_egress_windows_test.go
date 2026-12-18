//go:build e2e

package e2e

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/xvzc/spoofdpi/internal/testutil"
	"golang.org/x/sys/windows"
)

// TestFakeEgress_Proxy_RequireRoot checks, in HTTP proxy mode, that
// spoofdpi's low-TTL (IPv4) or low-hop-limit (IPv6) fake packets leave
// through the physical NICs, with the checks of checkFakeEgress. pktmon
// watches every NIC as one (see startPktmon), so fakes-on-physical counts
// the fakes of both families together and does not check which NIC each
// family leaves through.
//
// It needs an elevated shell, WinDivert (see requireWinDivert), pktmon, and
// an IPv4 or an IPv6 route to the internet (see findPhysicalIfaces), and
// skips without them. The artifacts dir keeps spoofdpi.log, pktmon.etl and
// pktmon.pcapng, the capture, and pktmon-filters.txt, the pktmon filters
// that the run removed (see startPktmon).
func TestFakeEgress_Proxy_RequireRoot(t *testing.T) {
	testutil.RequireRoot(t)
	requireWinDivert(t)
	dir := artifactDir(t, "proxy")

	v4, v6 := findPhysicalIfaces()
	if v4 == "" && v6 == "" {
		t.Skip("no IPv4 and no IPv6 route to the internet; fake packets need one")
	}
	t.Logf("physical interfaces: ipv4=%q ipv6=%q", v4, v6)
	if _, err := exec.LookPath("pktmon"); err != nil {
		t.Skipf("pktmon, which watches the NICs, is not found: %v", err)
	}

	logPath := filepath.Join(dir, "spoofdpi.log")
	spoofdpi := startSpoofdpi(t, logPath, "serve", "--clean", "--no-tui",
		"--app-mode", "http", "--listen-addr", listenAddr(),
		"--desync-tls-fake-preflight", "1", "--log-level", "trace")
	waitStarted(t, spoofdpi, logPath)

	pktmon := startPktmon(t, dir)
	fetches := fetchURLs("http://" + listenAddr())

	// Let the last packets drain, then stop everything.
	time.Sleep(2 * time.Second)
	pktmon.stop()
	if err := spoofdpi.stop(stopTimeout); err != nil {
		t.Logf("stop spoofdpi: %v", err)
	}
	if ttls := pktmon.ttls(); len(ttls) == 1 && ttls[0] == 63 {
		t.Logf("warning: every packet counted as a fake has TTL 63, which "+
			"forwarded traffic has (see isFake); check %s", pktmon.pcapngPath)
	}

	observers := []fakeObserver{pktmon}
	checkFakeEgress(t, logPath, fetches, observers, observers, nil)
}

// nonRootErrorTexts are the texts that TestFakeEgress_NonRoot wants in
// spoofdpi's output: the root requirement, the remedy, and the option,
// desync.tls-fake-preflight.
var nonRootErrorTexts = []string{
	"fake packets need root",
	"run spoofdpi as Administrator",
	"desync.tls-fake-preflight",
}

// requireUnprivileged skips t when it runs elevated, and without WinDivert:
// spoofdpi without the DLL warns and runs without fake packets, so it would
// not reach the check of the rights.
func requireUnprivileged(t *testing.T) {
	t.Helper()
	if windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("must run without elevation")
	}
	requireWinDivert(t)
}

// windivertDirEnv names the directory of WinDivert.dll for spoofdpi, as an
// absolute path.
const windivertDirEnv = "SPOOFDPI_WINDIVERT_DIR"

// requireWinDivert skips t unless spoofdpi can find WinDivert on amd64, the
// only architecture it uses WinDivert on. The spoofdpi under test inherits
// the test's environment, so it loads WinDivert.dll from the directory that
// SPOOFDPI_WINDIVERT_DIR names, which it refuses unless the path is
// absolute, or, without it, from the directory of its binary with symbolic
// links resolved; the DLL needs WinDivert64.sys in its directory.
func requireWinDivert(t *testing.T) {
	t.Helper()
	if runtime.GOARCH != "amd64" {
		t.Skipf("fake packets on Windows need amd64, not %s", runtime.GOARCH)
	}
	dir := os.Getenv(windivertDirEnv)
	switch {
	case dir != "" && !filepath.IsAbs(dir):
		t.Skipf("needs WinDivert: %s=%q is not an absolute path, which spoofdpi "+
			"refuses", windivertDirEnv, dir)
	case dir == "":
		bin, err := filepath.EvalSymlinks(requireBin(t))
		if err != nil {
			t.Fatalf("resolve the spoofdpi binary: %v", err)
		}
		dir = filepath.Dir(bin)
	}
	for _, name := range []string{"WinDivert.dll", "WinDivert64.sys"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Skipf("needs WinDivert: %s is not in %s; run "+
				"'go run ./tools/fetch-windivert' and set %s to the absolute path "+
				"of out\\windivert, or copy WinDivert.dll and WinDivert64.sys "+
				"next to the spoofdpi binary", name, dir, windivertDirEnv)
		}
	}
}

// findPhysicalIfaces returns the aliases of the interfaces of the IPv4 and
// the IPv6 route to the internet, read with PowerShell's Find-NetRoute
// rather than spoofdpi's route code, or "" for a family without one. The
// destinations are those that the Unix tests ask their route commands
// about.
func findPhysicalIfaces() (v4, v6 string) {
	return routeIfaceAlias("1.1.1.1"), routeIfaceAlias("2001:4860:4860::8888")
}

// routeIfaceAlias returns the alias of the interface that Windows routes
// packets to dst through, or "" when it has no route to dst.
func routeIfaceAlias(dst string) string {
	out, err := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command",
		"Find-NetRoute -RemoteIPAddress "+dst+" -ErrorAction SilentlyContinue | "+
			"Select-Object -First 1 -ExpandProperty InterfaceAlias").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// pktmonCapture tallies the fakes that pktmon, the packet monitor built into
// Windows, sees on the NICs. pktmon records packets into an ETL file, which
// stop converts to pcapng and reads. It watches the NIC component, above
// the NIC itself, so it sees packets before the NIC fills the checksums it
// offloads: the IPv4 header checksum of an injected packet reads 0 there,
// and is not checked, while the TCP checksum is as spoofdpi built it.
type pktmonCapture struct {
	fakeTally
	t                   *testing.T
	etlPath, pcapngPath string
	once                sync.Once
}

// startPktmon starts a pktmon capture of every NIC into the artifacts dir
// dir. It first stops a pktmon session that is still running, such as one
// that an aborted run left, which would make the start fail. It then removes
// every pktmon packet filter, so that no filter of another session hides the
// fakes, and adds none; the filters it removes are kept in
// pktmon-filters.txt in dir, from which they can be added back by hand.
func startPktmon(t *testing.T, dir string) *pktmonCapture {
	t.Helper()
	c := &pktmonCapture{
		fakeTally:  fakeTally{ttlsSeen: map[uint8]bool{}},
		t:          t,
		etlPath:    filepath.Join(dir, "pktmon.etl"),
		pcapngPath: filepath.Join(dir, "pktmon.pcapng"),
	}
	// The error of a stop without a running session is of no use.
	if out, err := exec.Command("pktmon", "stop").CombinedOutput(); err == nil {
		t.Logf("pktmon stop before the start: %s", strings.TrimSpace(string(out)))
	}
	filters, err := exec.Command("pktmon", "filter", "list").CombinedOutput()
	if err != nil {
		t.Fatalf("pktmon filter list: %v\n%s", err, filters)
	}
	writeFile(t, filepath.Join(dir, "pktmon-filters.txt"), string(filters))
	if err := runPktmon("filter", "remove"); err != nil {
		t.Fatal(err)
	}
	if err := runPktmon("start", "--capture", "--comp", "nics", "--pkt-size", "0",
		"--file-name", c.etlPath); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.stop)
	t.Logf("pktmon capture %s", c.etlPath)
	return c
}

func (c *pktmonCapture) where() string { return "pktmon nics" }

// stop stops pktmon and tallies the fakes of its capture. It can be called
// more than once.
func (c *pktmonCapture) stop() {
	c.once.Do(func() {
		if err := runPktmon("stop"); err != nil {
			c.t.Error(err)
			return
		}
		if err := runPktmon("etl2pcap", c.etlPath, "--out", c.pcapngPath); err != nil {
			c.t.Error(err)
			return
		}
		f, err := os.Open(c.pcapngPath)
		if err != nil {
			c.t.Error(err)
			return
		}
		defer func() { _ = f.Close() }()
		if err := recordPcapngFakes(f, &c.fakeTally); err != nil {
			c.t.Errorf("read %s: %v", c.pcapngPath, err)
		}
	})
}

// runPktmon runs pktmon with args, and returns an error with its output when
// it fails.
func runPktmon(args ...string) error {
	out, err := exec.Command("pktmon", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("pktmon %s: %w\n%s", strings.Join(args, " "), err, out)
	}
	return nil
}

// recordPcapngFakes records in tally the fakes in the pcapng capture r (see
// isFake).
func recordPcapngFakes(r io.Reader, tally *fakeTally) error {
	ng, err := pcapgo.NewNgReader(r, pcapgo.DefaultNgReaderOptions)
	if err != nil {
		return err
	}
	for {
		data, ci, err := ng.ReadPacketData()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		iface, err := ng.Interface(ci.InterfaceIndex)
		if err != nil {
			return err
		}
		packet := gopacket.NewPacket(data, iface.LinkType, gopacket.Default)
		if isFake(packet) {
			tally.record(packet)
		}
	}
}

// isFake reports whether packet is a TCP segment to a server on port 443
// whose TTL or hop limit is below 64, as the Unix tests' fakeFilter selects.
// spoofdpi sends its fakes with the learned hop count minus one, while
// Windows sends the host's other packets with 128. Traffic that the host
// forwards, such as that of WSL2, Hyper-V or Internet Connection Sharing
// behind NAT, leaves with TTL 63 and counts as fakes too, as a Docker
// host's does on Unix.
func isFake(packet gopacket.Packet) bool {
	tcp, ok := packet.Layer(layers.LayerTypeTCP).(*layers.TCP)
	if !ok || tcp.DstPort != 443 {
		return false
	}
	switch ip := packet.NetworkLayer().(type) {
	case *layers.IPv4:
		return ip.TTL < 64
	case *layers.IPv6:
		return ip.HopLimit < 64
	default:
		return false
	}
}

func TestRecordPcapngFakes_NonRoot(t *testing.T) {
	// ethernet frames a packet of tcpPacket for the capture.
	ethernet := func(p gopacket.Packet, v6 bool) []byte {
		etherType := []byte{0x08, 0x00}
		if v6 {
			etherType = []byte{0x86, 0xdd}
		}
		frame := make([]byte, 12, 14+len(p.Data()))
		frame = append(frame, etherType...)
		return append(frame, p.Data()...)
	}
	toPort80 := tcpPacket(t, false, 5, false, false)
	toPort80.Data()[20+2], toPort80.Data()[20+3] = 0, 80
	frames := [][]byte{
		ethernet(tcpPacket(t, false, 5, false, false), false),
		ethernet(tcpPacket(t, false, 128, false, false), false),
		ethernet(tcpPacket(t, false, 64, false, false), false),
		ethernet(toPort80, false),
		ethernet(tcpPacket(t, true, 7, true, false), true),
	}

	var buf strings.Builder
	w, err := pcapgo.NewNgWriter(&buf, layers.LinkTypeEthernet)
	if err != nil {
		t.Fatal(err)
	}
	for _, frame := range frames {
		ci := gopacket.CaptureInfo{
			Timestamp:     time.Unix(0, 0),
			CaptureLength: len(frame),
			Length:        len(frame),
		}
		if err := w.WritePacket(ci, frame); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}

	tally := &fakeTally{ttlsSeen: map[uint8]bool{}}
	if err := recordPcapngFakes(strings.NewReader(buf.String()), tally); err != nil {
		t.Fatal(err)
	}
	if fakes4, fakes6 := tally.familyCounts(); fakes4 != 1 || fakes6 != 1 {
		t.Errorf("familyCounts = (%d, %d), want (1, 1)", fakes4, fakes6)
	}
	if _, bad := tally.counts(); bad != 1 {
		t.Errorf("bad checksums = %d, want 1", bad)
	}
	ttls := tally.ttls()
	sort.Ints(ttls)
	if !reflect.DeepEqual(ttls, []int{5, 7}) {
		t.Errorf("ttls = %v, want [5 7]", ttls)
	}
}
