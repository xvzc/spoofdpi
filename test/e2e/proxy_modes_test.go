//go:build e2e

package e2e

import (
	"context"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// The sites must differ from each other and from the other hosts of
// proxyCases, as the log checks find a case by its host. They must match no
// rule of ruleConfig, so they must not be example.org or resolve into
// 104.16.0.0/12 or 1.0.0.0/24, or their log/<case>/rule check fails.
var (
	ipv4SiteFlag = flag.String("ipv4-site", "github.com",
		"proxy modes: a site with IPv4 addresses only")
	dualStackSiteFlag = flag.String("dual-stack-site", "www.google.com",
		"proxy modes: a site with IPv4 and IPv6 addresses")
	fetchTimeoutFlag = flag.Duration("fetch-timeout", 10*time.Second,
		"proxy modes: timeout of each fetch and SOCKS5 UDP query")
)

// The destinations below belong with ruleConfig: the rule ones match its
// rules, the others match none.
const (
	// ipv4Literal is fetched as https://1.1.1.1/.
	ipv4Literal = "1.1.1.1"
	// ruleDomain matches the domain rule by name, whatever it resolves to.
	ruleDomain = "example.org"
	// ruleCIDRName has A records in 104.16.0.0/12 and AAAA records
	// outside it, so it matches the cidrs rule by its whole answer.
	ruleCIDRName = "www.cloudflare.com"
	// ruleLiteral is in 1.0.0.0/24.
	ruleLiteral = "1.0.0.1"
	// udpDNSLiteral and udpDNSName take the SOCKS5 UDP DNS queries.
	udpDNSLiteral = "8.8.8.8"
	udpDNSName    = "dns.google"

	// cidrsRuleName and domainRuleName name the rules of ruleConfig in
	// the trace "match" lines.
	cidrsRuleName  = "e2e-cidrs"
	domainRuleName = "e2e-domain"

	// Each connection rule sets the default tcp-timeout, so that every
	// request selects it once without changing what the request does.
	ruleConfig = `[[conn.rules]]
name = "` + cidrsRuleName + `"
match = { cidrs = ["104.16.0.0/12", "1.0.0.0/24"] }
tcp-timeout = 10000

[[conn.rules]]
name = "` + domainRuleName + `"
match = { domains = ["` + ruleDomain + `"] }
tcp-timeout = 10000
`
)

// stopTimeout is how long a run waits for spoofdpi to exit after the
// interrupt (see interrupt): SIGINT, or CTRL_BREAK_EVENT on Windows.
const stopTimeout = 15 * time.Second

// TestProxyModes_NonRoot runs spoofdpi in HTTP and SOCKS5 mode, without fake
// packets, with each DNS mode and with IPv6 on and off, and checks that it
// reaches the sites of every kind on the network the host is on: IPv4-only,
// dual-stack, or IPv6-only with NAT64. The network kind is read from the
// startup log, and the expectations follow it, so it needs no setting per
// network. Without fake packets, it needs no root.
//
// It runs spoofdpi once for each mode (http, socks5), DNS mode (udp, https,
// system), and ip-families (ip-families-default, or ip-families-ipv4 for
// --conn-ip-families ipv4), each run a subtest such as
// http/udp/ip-families-default with a subtest per case (see proxyCases).
// Every run loads the rules of ruleConfig from proxy-modes/spoofdpi.toml in
// the artifacts dir (see proxyRun.args), and keeps its spoofdpi.log in
// proxy-modes/<mode>/<dns mode>/<ip-families> there. To run a part of the
// matrix, narrow -run, such as -run 'TestProxyModes_NonRoot/socks5/udp/' or
// -run 'TestProxyModes_NonRoot/.*/.*/ip-families-ipv4'.
//
// It reaches real sites and DNS servers: -ipv4-site and -dual-stack-site
// (github.com and www.google.com by default), example.org,
// www.cloudflare.com, 1.1.1.1, 1.0.0.1, 8.8.8.8, dns.google, and the system
// resolver. On a dual-stack macOS host, it took about 40 seconds; run it with
// -timeout 30m, as both make targets do (see requireTimeLeft). On macOS,
// check with pgrep -lx spoofdpi that no spoofdpi is left after a killed run.
//
// A fetch or a UDP query can fail because of the network, not spoofdpi: a
// site that is down or changed its addresses, such as an IPv4-only site that
// gained IPv6 or www.cloudflare.com leaving 104.16.0.0/12, or a DNS server
// that is not reachable. The test does not retry. Check the error and the
// run's spoofdpi.log, try the request without spoofdpi, and rerun once; keep
// both results. If a site no longer fits its case, pass another one with
// -ipv4-site or -dual-stack-site.
func TestProxyModes_NonRoot(t *testing.T) {
	requireBin(t)
	if err := distinctHosts(proxyCases("socks5")); err != nil {
		t.Fatalf("%v: the log checks find a case by its host; pass other "+
			"-ipv4-site or -dual-stack-site values", err)
	}
	configPath := filepath.Join(artifactDir(t, "proxy-modes"), "spoofdpi.toml")
	writeFile(t, configPath, ruleConfig)

	for _, mode := range []string{"http", "socks5"} {
		t.Run(mode, func(t *testing.T) {
			for _, dnsMode := range []string{"udp", "https", "system"} {
				t.Run(dnsMode, func(t *testing.T) {
					for _, ipv6Off := range []bool{false, true} {
						run := proxyRun{mode: mode, dnsMode: dnsMode, ipv6Off: ipv6Off}
						t.Run(run.ipv6Label(), func(t *testing.T) {
							requireTimeLeft(t, run.budget())
							runProxyMode(t, run, configPath)
						})
					}
				})
			}
		})
	}
}

// requireTimeLeft fails t when less than need is left before the -timeout
// of go test, which would end the test binary without its cleanups and
// leave spoofdpi running. When every request times out, the twelve runs of
// TestProxyModes_NonRoot take about 22 minutes, more than the default
// -timeout of 10 minutes, so the make targets pass -timeout 30m.
func requireTimeLeft(t *testing.T, need time.Duration) {
	t.Helper()
	if deadline, ok := t.Deadline(); ok && time.Until(deadline) < need {
		t.Fatalf("%s left before -timeout, a run may take %s: raise -timeout",
			time.Until(deadline).Round(time.Second), need)
	}
}

// proxyRun is one combination of the matrix.
type proxyRun struct {
	mode    string // http or socks5
	dnsMode string // udp, https or system
	ipv6Off bool   // --conn-ip-families ipv4
}

// unreachable reports whether every request of r fails on the network
// info tells: ip-families ipv4 alone on an IPv6-only network, where spoofdpi
// does not synthesize NAT64 addresses, so the IPv4 addresses are dialed as
// they are and fail at connect time. Such a run checks that no case reaches
// its destination (see checkUnreachable), skips no case, and runs only the
// log checks that proxyLogChecks gives an unreachable run.
func (r proxyRun) unreachable(info startupInfo) bool {
	return r.ipv6Off && info.kind == kindIPv6Only
}

func (r proxyRun) ipv6Label() string {
	if r.ipv6Off {
		return "ip-families-ipv4"
	}
	return "ip-families-default"
}

// budget is the longest a run can take when every request times out.
func (r proxyRun) budget() time.Duration {
	n := time.Duration(len(proxyCases(r.mode)))
	return *startTimeout + n*(*fetchTimeoutFlag) + stopTimeout + 5*time.Second
}

func (r proxyRun) args(configPath string) []string {
	// --config without --clean loads only that file: an explicit path
	// replaces the search of the default locations. The trace level logs
	// the rule that each request matches.
	args := []string{
		"serve", "--no-tui", "--config", configPath,
		"--app-mode", r.mode, "--listen-addr", proxyModesAddr(),
		"--dns-mode", r.dnsMode, "--log-level", "trace",
		"--desync-tls-fake-preflight", "0", "--desync-udp-fake-preflight", "0",
	}
	if r.ipv6Off {
		args = append(args, "--conn-ip-families", "ipv4")
	}
	return args
}

// proxyCase is one request made through spoofdpi.
type proxyCase struct {
	name string
	host string
	// udp sends a DNS query through SOCKS5 UDP ASSOCIATE to host:53
	// instead of fetching https://host/.
	udp bool
	// rule is the name of the rule of ruleConfig that the case matches, ""
	// for none.
	rule string
	// ipv4Only is a destination without IPv6 addresses.
	ipv4Only bool
}

func (c proxyCase) isLiteral() bool {
	_, err := netip.ParseAddr(c.host)
	return err == nil
}

// proxyCases returns the requests of a run in mode. Each is a subtest, such as
// http/udp/ip-families-default/fetch-ipv4-only-site. In a run that is not
// unreachable (see proxyRun.unreachable), a case passes as follows:
//
//   - A fetch case passes when https://<host>/ answers through spoofdpi with
//     an HTTP response, whatever its status (see checkFetch). In socks5 mode,
//     names are sent as names (ATYP 3) and IP literals as addresses (see
//     proxyFetch); in http mode, a literal is a CONNECT to it, such as
//     CONNECT 1.1.1.1:443.
//   - A udp case, of socks5 mode only, sends a DNS query for example.com A
//     through UDP ASSOCIATE, and passes when a reply with answers arrives
//     from port 53 (see checkUDPDNS).
func proxyCases(mode string) []proxyCase {
	tcs := []proxyCase{
		// A site without IPv6 addresses, -ipv4-site.
		{name: "fetch-ipv4-only-site", host: *ipv4SiteFlag, ipv4Only: true},
		// A site with IPv4 and IPv6 addresses, -dual-stack-site.
		{name: "fetch-dual-stack-site", host: *dualStackSiteFlag},
		{name: "fetch-ipv4-literal", host: ipv4Literal, ipv4Only: true},
		// Selects e2e-domain whatever the name resolves to.
		{name: "rule-domain", host: ruleDomain, rule: domainRuleName},
		// Selects e2e-cidrs through its A records, although its AAAA records
		// are outside the rule's cidrs.
		{name: "rule-cidr-name", host: ruleCIDRName, rule: cidrsRuleName},
		{name: "rule-ipv4-literal", host: ruleLiteral, rule: cidrsRuleName, ipv4Only: true},
	}
	if mode == "socks5" {
		tcs = append(
			tcs,
			// The query goes to 8.8.8.8:53, and its reply must be headed
			// with ATYP 1 and 8.8.8.8:53.
			proxyCase{
				name:     "udp-dns-ipv4-literal",
				host:     udpDNSLiteral,
				udp:      true,
				ipv4Only: true,
			},
			// The query goes to dns.google:53, sent as a name, and its reply
			// must come from an address the network kind allows.
			proxyCase{name: "udp-dns-name", host: udpDNSName, udp: true},
		)
	}
	return tcs
}

// distinctHosts fails when two cases share a host.
func distinctHosts(cases []proxyCase) error {
	seen := map[string]string{}
	for _, c := range cases {
		if other, ok := seen[c.host]; ok {
			return fmt.Errorf("%s and %s both request %s", other, c.name, c.host)
		}
		seen[c.host] = c.name
	}
	return nil
}

// needsNAT64 reports whether c can only work through NAT64 on an IPv6-only
// network: its destination, its name lookup, or both are IPv4.
func needsNAT64(r proxyRun, c proxyCase) bool {
	if !c.isLiteral() && r.dnsMode == "udp" {
		return true // the default DNS server, 8.8.8.8, is IPv4
	}
	return c.ipv4Only
}

// skipReason returns why c cannot be checked in run r on the network info
// tells, or "" when it can. Cases skip on an IPv6-only network only: without
// a NAT64 prefix, those that need IPv4 (see needsNAT64), and on macOS with the
// system DNS mode, rule-cidr-name.
func skipReason(r proxyRun, info startupInfo, c proxyCase, goos string) string {
	if info.kind != kindIPv6Only {
		return ""
	}
	if info.noNAT64 && needsNAT64(r, c) {
		return "IPv6-only network without a NAT64 prefix: this case needs IPv4"
	}
	// The cidrs rule matches the A records of the answer. The system
	// resolver of macOS, getaddrinfo, may leave them out on an IPv6-only
	// host when AAAA records exist; rule-domain still checks rule matching.
	if c.name == "rule-cidr-name" && r.dnsMode == "system" && goos == "darwin" {
		return "the macOS system resolver may give no A records on an " +
			"IPv6-only network, which the cidrs rule needs"
	}
	return ""
}

func runProxyMode(t *testing.T, r proxyRun, configPath string) {
	dir := artifactDir(t, filepath.Join("proxy-modes", r.mode, r.dnsMode, r.ipv6Label()))
	logPath := filepath.Join(dir, "spoofdpi.log")
	spoofdpi := startSpoofdpi(t, logPath, r.args(configPath)...)

	// The run fails when the startup log tells no network kind, or has NAT64
	// lines that do not fit it.
	info, err := parseStartup(waitStarted(t, spoofdpi, logPath), r.ipv6Off)
	if err != nil {
		t.Fatalf("%v; see %s", err, logPath)
	}
	t.Logf("network kind=%s nat64=%v no-nat64-warning=%v",
		info.kind, info.nat64, info.noNAT64)

	unreachable := r.unreachable(info)
	ran := map[string]caseResult{}
	for _, c := range proxyCases(r.mode) {
		reason := ""
		if !unreachable {
			reason = skipReason(r, info, c, runtime.GOOS)
		}
		t.Run(c.name, func(t *testing.T) {
			if reason != "" {
				t.Skip(reason)
			}
			var res caseResult
			// A case that fails is checked in the log too.
			defer func() { ran[c.name] = res }()
			switch {
			case unreachable:
				res = checkUnreachable(t, r, c)
			case c.udp:
				res = checkUDPDNS(t, info, c)
			default:
				checkFetch(t, r, c)
			}
		})
	}

	// graceful-exit passes when spoofdpi exits 0 within stopTimeout of the
	// interrupt.
	stopErr := spoofdpi.stop(stopTimeout)
	t.Run("graceful-exit", func(t *testing.T) {
		if stopErr != nil {
			t.Fatal(stopErr)
		}
		if code := spoofdpi.exitCode(); code != 0 {
			t.Fatalf("exit=%d", code)
		}
		t.Log("exit=0 after the interrupt")
	})

	for _, check := range proxyLogChecks(r, info, logLines(readFile(t, logPath)), ran) {
		t.Run(check.name, func(t *testing.T) {
			for _, e := range check.evidence {
				t.Log(e)
			}
			for _, p := range check.problems {
				t.Error(p)
			}
		})
	}
}

// waitStarted waits until the log at logPath shows that the server started,
// and returns the log up to then.
func waitStarted(t *testing.T, p *spoofdpiProc, logPath string) string {
	t.Helper()
	deadline := time.Now().Add(*startTimeout)
	for time.Now().Before(deadline) && !p.exited() {
		b, _ := os.ReadFile(logPath)
		text := ansiEscape.ReplaceAllString(string(b), "")
		if strings.Contains(text, "server started on") {
			return text
		}
		time.Sleep(200 * time.Millisecond)
	}
	if p.exited() {
		t.Fatalf("spoofdpi exited early; see %s", logPath)
	}
	t.Fatalf("not started after %s; see %s", *startTimeout, logPath)
	return ""
}

// checkFetch fetches https://<host>/ through spoofdpi. For a name that a
// rule matches, it logs the addresses the name resolves to on the host,
// which the rule's log check depends on: spoofdpi logs how many addresses
// a name has, not which.
func checkFetch(t *testing.T, r proxyRun, c proxyCase) {
	if c.rule != "" && !c.isLiteral() {
		ctx, cancel := context.WithTimeout(context.Background(), *fetchTimeoutFlag)
		addrs, err := net.DefaultResolver.LookupHost(ctx, c.host)
		cancel()
		t.Logf("%s resolves here to %v (err=%v)", c.host, addrs, err)
	}

	rawURL := "https://" + c.host + "/"
	status, err := proxyFetch(r.mode, rawURL)
	// Any HTTP response passes: only reaching the site matters, and a site
	// may redirect or refuse the client with a 4xx or 5xx.
	if err != nil {
		t.Fatalf("%s: status=%d err=%v", rawURL, status, err)
	}
	t.Logf("%s status=%d", rawURL, status)
}

// checkUnreachable checks that c fails through spoofdpi in r, a run whose
// requests cannot reach any destination (see proxyRun.unreachable): the
// fetch gets no HTTP response, and the UDP query no reply.
func checkUnreachable(t *testing.T, r proxyRun, c proxyCase) caseResult {
	if c.udp {
		reply, err := socks5UDPQuery(proxyModesAddr(), c.host, 53, *fetchTimeoutFlag)
		res := caseResult{udpRelay: reply.relay.String()}
		if err == nil {
			t.Errorf("query to %s:53: a reply from %s, want none", c.host, reply.from)
			return res
		}
		t.Logf("query to %s:53 failed as expected: %v", c.host, err)
		return res
	}
	rawURL := "https://" + c.host + "/"
	status, err := proxyFetch(r.mode, rawURL)
	if err == nil {
		t.Fatalf("%s: status=%d, want a failure: ip-families ipv4 has no route "+
			"on an IPv6-only network", rawURL, status)
	}
	t.Logf("%s failed as expected: %v", rawURL, err)
	return caseResult{}
}

// proxyFetch fetches rawURL without following redirects through spoofdpi in
// mode, and returns the status code. In socks5 mode, names are sent as
// names (ATYP 3) and IP literals as addresses.
func proxyFetch(mode, rawURL string) (int, error) {
	transport := &http.Transport{DisableKeepAlives: true}
	if mode == "http" {
		transport.Proxy = http.ProxyURL(&url.URL{Scheme: "http", Host: proxyModesAddr()})
	} else {
		transport.DialContext = func(ctx context.Context, _, addr string) (net.Conn, error) {
			return socks5Connect(ctx, proxyModesAddr(), addr)
		}
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   *fetchTimeoutFlag,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return getStatus(client, rawURL)
}

// checkUDPDNS sends a DNS query for example.com A to <host>:53 through
// SOCKS5 UDP ASSOCIATE and checks the reply and the address it comes from.
func checkUDPDNS(t *testing.T, info startupInfo, c proxyCase) caseResult {
	reply, err := socks5UDPQuery(proxyModesAddr(), c.host, 53, *fetchTimeoutFlag)
	res := caseResult{udpRelay: reply.relay.String()}
	if err != nil {
		t.Errorf("query to %s:53: %v", c.host, err)
		return res
	}
	res.udpFrom = reply.from.Addr()
	t.Logf("reply from=%s atyp=%d answers=%d", reply.from, reply.atyp, reply.answers)
	if reply.answers == 0 {
		t.Errorf("no answer records")
	}
	if reply.from.Port() != 53 {
		t.Errorf("reply from port %d, want 53", reply.from.Port())
	}
	from := reply.from.Addr()

	if c.isLiteral() {
		// The reply is headed with the address the client sent to, also when
		// it went through NAT64.
		want, _ := netip.ParseAddr(c.host)
		if reply.atyp != socks5AtypIPv4 || from != want {
			t.Errorf("reply header atyp=%d from=%s, want atyp=1 from=%s",
				reply.atyp, from, want)
		}
		return res
	}

	switch info.kind {
	case kindIPv6Only:
		if !from.Is6() || info.inNAT64(from) {
			t.Errorf("reply from %s, want a native IPv6 address", from)
		}
	case kindDualStack:
		// Either family: the order of RFC 6724 follows the host's sources.
		// log/udp-dns-name/remote checks that it is the address dialed.
	default:
		if !from.Is4() {
			t.Errorf("reply from %s, want an IPv4 address", from)
		}
	}
	return res
}

// proxyModesAddr is the listen address of the proxy mode test.
func proxyModesAddr() string { return fmt.Sprintf("127.0.0.1:%d", *proxyModesPortFlag) }
