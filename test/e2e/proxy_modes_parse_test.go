//go:build e2e

package e2e

import (
	"encoding/binary"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// logLine returns a log line in spoofdpi's console format, without colours.
func logLine(level, trace, text string) string {
	return level + " 2026-11-30T00:21:24+09:00 " + trace + " " + text
}

// The trace ID of startup lines.
const startTrace = "dce28d546ef2c206"

var (
	// logEgress4 keeps its colour codes.
	logEgress4 = "\x1b[32mINF\x1b[0m \x1b[90m2026-11-30T00:21:24+09:00\x1b[0m " +
		startTrace + " \x1b[1megress;\x1b[0m \x1b[36mfamily=\x1b[0mipv4 " +
		"\x1b[36mgateway=\x1b[0m172.20.10.1 \x1b[36minterface=\x1b[0men0"
	logEgress6 = logLine("INF", startTrace,
		"egress; family=ipv6 gateway=fe80::1%en0 interface=en0")
	logNoIPv6 = logLine("WRN", startTrace,
		`no usable IPv6 route was found; error="no route"`)
	// logNoIPv6Debug is the same line when ipv6 is used nowhere.
	logNoIPv6Debug = logLine("DBG", startTrace,
		`no usable IPv6 route was found; error="no route"`)
	logNetwork6 = logLine("INF", startTrace, "network; egress6=ens5 kind=ipv6-only")
	logNAT64    = logLine("INF", startTrace,
		"nat64; prefix=64:ff9b::/96 source=ipv4only.arpa")
	logNoNAT64 = logLine("WRN", startTrace,
		"no NAT64 prefix found (ipv4only.arpa) on this IPv6-only network; "+
			"IPv4-only destinations are unreachable;")
	logStarted = logLine("INF", startTrace, "server started on 127.0.0.1:18089;")
)

var wellKnownPrefix = []netip.Prefix{netip.MustParsePrefix("64:ff9b::/96")}

func TestParseStartup_NonRoot(t *testing.T) {
	tcs := []struct {
		name    string
		lines   []string
		ipv6Off bool
		want    startupInfo
		wantErr bool
	}{
		{
			name:  "dual-stack",
			lines: []string{logEgress4, logEgress6, logStarted},
			want:  startupInfo{kind: kindDualStack},
		},
		{
			name:  "ipv4-only",
			lines: []string{logEgress4, logNoIPv6, logStarted},
			want:  startupInfo{kind: kindIPv4Only},
		},
		{
			name:    "ipv4 with ipv6 off",
			lines:   []string{logEgress4, logStarted},
			ipv6Off: true,
			want:    startupInfo{kind: kindIPv4},
		},
		{
			name:  "ipv6-only with nat64",
			lines: []string{logEgress6, logNetwork6, logNAT64, logStarted},
			want:  startupInfo{kind: kindIPv6Only, nat64: wellKnownPrefix},
		},
		{
			name:  "ipv6-only without nat64",
			lines: []string{logEgress6, logNetwork6, logNoNAT64, logStarted},
			want:  startupInfo{kind: kindIPv6Only, noNAT64: true},
		},
		{
			// Without ipv6, spoofdpi looks for no NAT64 prefix.
			name:    "ipv6-only with ipv6 off",
			lines:   []string{logNetwork6, logEgress6, logStarted},
			ipv6Off: true,
			want:    startupInfo{kind: kindIPv6Only},
		},
		{
			name:    "ipv6-only with ipv6 off and a nat64 line",
			lines:   []string{logNetwork6, logEgress6, logNAT64, logStarted},
			ipv6Off: true,
			wantErr: true,
		},
		{
			name:    "ipv4 with ipv6 off and the debug line of no ipv6 route",
			lines:   []string{logEgress4, logNoIPv6Debug, logStarted},
			ipv6Off: true,
			want:    startupInfo{kind: kindIPv4},
		},
		{
			name:    "ipv6-only without its nat64 lines",
			lines:   []string{logEgress6, logNetwork6, logStarted},
			wantErr: true,
		},
		{
			name:    "ipv4 egress alone with ipv6 on",
			lines:   []string{logEgress4, logStarted},
			wantErr: true,
		},
		{
			name:    "nat64 on a dual-stack network",
			lines:   []string{logEgress4, logEgress6, logNAT64, logStarted},
			wantErr: true,
		},
		{
			name:    "no egress and no network line",
			lines:   []string{logStarted},
			ipv6Off: true,
			wantErr: true,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseStartup(strings.Join(tc.lines, "\n"), tc.ipv6Off)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("want an error, got %+v", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

// The request lines below follow spoofdpi's debug log in socks5 mode, one
// trace ID per request.
var (
	logGitHubRequest = logLine("DBG", "27178a149dbdb8f0",
		"socks5; new request; cmd=1 fqdn=github.com ip=<nil> port=443")
	logLiteralRequest = logLine("DBG", "d9f677ae9bb05639",
		"socks5; new request; cmd=1 fqdn= ip=1.1.1.1 port=443")
	logRuleRequest = logLine("DBG", "8745f1915c68e067",
		"socks5; new request; cmd=1 fqdn= ip=1.0.0.1 port=443")
	logRuleMatch    = matchLine("8745f1915c68e067", cidrsRuleName)
	logUDPAssociate = logLine("DBG", "053eea6da3fa4257",
		"udp_associate; socks5 udp associate established; bind_addr=127.0.0.1:58271")
)

// matchLine is the trace `match` line of trace to 1.0.0.1, for the rule
// named rule alone.
func matchLine(trace, rule string) string {
	origin := "connection.rules[0]"
	if rule == domainRuleName {
		origin = "connection.rules[1]"
	}
	return logLine("TRC", trace, `connect; match; summary={"kind":"connection",`+
		`"rules":[{"by":"addr","name":"`+rule+`","pattern":"1.0.0.0/24",`+
		`"rule":"`+origin+`"}],`+
		`"settings":{"ip-family":{"from":"base","value":["ipv4","ipv6"]},`+
		`"tcp-timeout":{"from":"`+origin+`","value":"10s"},`+
		`"udp-idle-timeout":{"from":"base","value":"2m0s"}},`+
		`"target":{"addrs":["1.0.0.1"],"name":"","sni":""}}`)
}

// remoteLine is the `new remote conn` line of trace, to remote.
func remoteLine(trace, remote string) string {
	return logLine("DBG", trace,
		"connect; new remote conn; local=172.20.10.4:58111 remote="+remote)
}

// checkProblems returns the problems of the check name, and whether it ran.
func checkProblems(checks []logCheck, name string) ([]string, bool) {
	for _, c := range checks {
		if c.name == name {
			return c.problems, true
		}
	}
	return nil, false
}

func TestProxyLogChecks_NonRoot(t *testing.T) {
	socks5 := proxyRun{mode: "socks5", dnsMode: "https"}
	socks5Off := proxyRun{mode: "socks5", dnsMode: "https", ipv6Off: true}
	dualStack := startupInfo{kind: kindDualStack}
	ipv6Only := startupInfo{kind: kindIPv6Only, nat64: wellKnownPrefix}
	ipv6OnlyNoNAT64 := startupInfo{kind: kindIPv6Only, noNAT64: true}
	ipv6OnlyOff := startupInfo{kind: kindIPv6Only}
	ranTCP := map[string]caseResult{
		"fetch-ipv4-only-site": {},
		"fetch-ipv4-literal":   {},
		"rule-ipv4-literal":    {},
	}
	dualStackLog := []string{
		logEgress4, logEgress6, logStarted,
		logGitHubRequest, remoteLine("27178a149dbdb8f0", "20.200.245.247:443"),
		logLiteralRequest, remoteLine("d9f677ae9bb05639", "1.1.1.1:443"),
		logRuleRequest, logRuleMatch, remoteLine("8745f1915c68e067", "1.0.0.1:443"),
	}
	ipv6OnlyLog := []string{
		logNetwork6, logNAT64, logStarted,
		logGitHubRequest,
		logLine("DBG", "27178a149dbdb8f0",
			"connect; dial via nat64; name=github.com via=64:ff9b::14c8:f5f7"),
		remoteLine("27178a149dbdb8f0", "[64:ff9b::14c8:f5f7]:443"),
		logLiteralRequest,
		logLine("DBG", "d9f677ae9bb05639",
			"socks5; dial via nat64; dst=1.1.1.1 via=64:ff9b::101:101"),
		remoteLine("d9f677ae9bb05639", "[64:ff9b::101:101]:443"),
		logRuleRequest,
		logLine("DBG", "8745f1915c68e067",
			"socks5; dial via nat64; dst=1.0.0.1 via=64:ff9b::100:1"),
		logRuleMatch,
		remoteLine("8745f1915c68e067", "[64:ff9b::100:1]:443"),
	}
	without := func(lines []string, drop string) []string {
		var out []string
		for _, l := range lines {
			if !strings.Contains(l, drop) {
				out = append(out, l)
			}
		}
		return out
	}

	tcs := []struct {
		name  string
		run   proxyRun
		info  startupInfo
		lines []string
		ran   map[string]caseResult
		// failing are the checks that must fail; all others must pass.
		failing []string
	}{
		{
			name:  "dual-stack: all pass",
			run:   socks5,
			info:  dualStack,
			lines: dualStackLog,
			ran:   ranTCP,
		},
		{
			name:    "dual-stack: match line missing",
			run:     socks5,
			info:    dualStack,
			lines:   without(dualStackLog, " match;"),
			ran:     ranTCP,
			failing: []string{"log/rule-ipv4-literal/rule"},
		},
		{
			name: "dual-stack: another rule matched",
			run:  socks5,
			info: dualStack,
			lines: append(
				without(dualStackLog, " match;"),
				matchLine("8745f1915c68e067", domainRuleName),
			),
			ran:     ranTCP,
			failing: []string{"log/rule-ipv4-literal/rule"},
		},
		{
			name: "dual-stack: a rule matched a case without one",
			run:  socks5,
			info: dualStack,
			lines: append(
				slices.Clone(dualStackLog),
				matchLine("27178a149dbdb8f0", cidrsRuleName),
			),
			ran:     ranTCP,
			failing: []string{"log/fetch-ipv4-only-site/rule"},
		},
		{
			name: "dual-stack: literal dialed elsewhere, error line",
			run:  socks5,
			info: dualStack,
			lines: append(
				without(dualStackLog, "remote=1.1.1.1"),
				remoteLine("d9f677ae9bb05639", "1.0.0.9:443"),
				logLine("ERR", startTrace, "boom;"),
			),
			ran:     ranTCP,
			failing: []string{"log/fetch-ipv4-literal/remote", "log/no-errors"},
		},
		{
			name: "dual-stack: nat64 line",
			run:  socks5,
			info: dualStack,
			lines: append(
				slices.Clone(dualStackLog),
				logLine(
					"DBG",
					"d9f677ae9bb05639",
					"socks5; dial via nat64; dst=1.1.1.1 via=x",
				),
			),
			ran:     ranTCP,
			failing: []string{"log/no-nat64"},
		},
		{
			name:  "ipv6-only: all pass",
			run:   socks5,
			info:  ipv6Only,
			lines: ipv6OnlyLog,
			ran:   ranTCP,
		},
		{
			// A DNS64 answer is dialed as it is, without a line.
			name:  "ipv6-only: DNS64 answer, no name nat64 line",
			run:   socks5,
			info:  ipv6Only,
			lines: without(ipv6OnlyLog, "name=github.com"),
			ran:   ranTCP,
		},
		{
			name: "ipv6-only: no name nat64 line, remote outside the prefix",
			run:  socks5,
			info: ipv6Only,
			lines: append(
				without(without(ipv6OnlyLog, "name=github.com"), "64:ff9b::14c8:f5f7"),
				remoteLine("27178a149dbdb8f0", "[2001:db8::14]:443"),
			),
			ran: ranTCP,
			failing: []string{
				"log/fetch-ipv4-only-site/dial-via-nat64",
				"log/fetch-ipv4-only-site/remote",
			},
		},
		{
			name:  "ipv6-only: no name nat64 line, not dialed",
			run:   socks5,
			info:  ipv6Only,
			lines: without(without(ipv6OnlyLog, "name=github.com"), "64:ff9b::14c8:f5f7"),
			ran:   ranTCP,
			failing: []string{
				"log/fetch-ipv4-only-site/dial-via-nat64",
				"log/fetch-ipv4-only-site/remote",
			},
		},
		{
			name:    "ipv6-only: prefix logged twice",
			run:     socks5,
			info:    ipv6Only,
			lines:   append(slices.Clone(ipv6OnlyLog), logNAT64),
			ran:     ranTCP,
			failing: []string{"log/nat64-prefix"},
		},
		{
			name: "ipv6-only: IPv4 remote",
			run:  socks5,
			info: ipv6Only,
			lines: append(
				slices.Clone(ipv6OnlyLog),
				remoteLine("27178a149dbdb8f0", "20.0.0.1:443"),
			),
			ran:     ranTCP,
			failing: []string{"log/fetch-ipv4-only-site/remote"},
		},
		{
			name:  "ipv6-only, no prefix: all pass",
			run:   socks5,
			info:  ipv6OnlyNoNAT64,
			lines: []string{logNetwork6, logEgress6, logNoNAT64, logStarted},
			ran:   map[string]caseResult{},
		},
		{
			name:  "ipv4, ipv6 off: all pass",
			run:   socks5Off,
			info:  startupInfo{kind: kindIPv4},
			lines: []string{logEgress4, logStarted},
			ran:   map[string]caseResult{},
		},
		{
			name:  "ipv4, ipv6 off: the missing ipv6 route at debug level",
			run:   socks5Off,
			info:  startupInfo{kind: kindIPv4},
			lines: []string{logEgress4, logNoIPv6Debug, logStarted},
			ran:   map[string]caseResult{},
		},
		{
			name:    "ipv4, ipv6 off: a warning about ipv6",
			run:     socks5Off,
			info:    startupInfo{kind: kindIPv4},
			lines:   []string{logEgress4, logNoIPv6, logStarted},
			ran:     map[string]caseResult{},
			failing: []string{"log/no-ipv6-warning"},
		},
		{
			// The failed requests log errors, which this run expects.
			name: "ipv6-only, ipv6 off: no remote, errors allowed",
			run:  socks5Off,
			info: ipv6OnlyOff,
			lines: []string{
				logNetwork6, logEgress6, logStarted,
				logGitHubRequest,
				logLine("ERR", "27178a149dbdb8f0", "socks5; failed to dial; error=unreachable"),
				logLiteralRequest,
			},
			ran: ranTCP,
		},
		{
			name: "ipv6-only, ipv6 off: a connection",
			run:  socks5Off,
			info: ipv6OnlyOff,
			lines: []string{
				logNetwork6, logEgress6, logStarted,
				logLiteralRequest, remoteLine("d9f677ae9bb05639", "1.1.1.1:443"),
			},
			ran:     ranTCP,
			failing: []string{"log/fetch-ipv4-literal/no-remote"},
		},
		{
			name: "ipv6-only, ipv6 off: a nat64 line",
			run:  socks5Off,
			info: ipv6OnlyOff,
			lines: []string{
				logNetwork6, logEgress6, logStarted,
				logLiteralRequest,
				logLine("DBG", "d9f677ae9bb05639",
					"socks5; dial via nat64; dst=1.1.1.1 via=64:ff9b::101:101"),
			},
			ran:     ranTCP,
			failing: []string{"log/no-nat64"},
		},
		{
			name: "ipv6-only: udp reply from another address",
			run:  socks5,
			info: ipv6Only,
			lines: []string{
				logNetwork6, logEgress6, logNAT64, logStarted, logUDPAssociate,
				logLine("DBG", "053eea6da3fa4257",
					"udp_associate; new remote conn; local=[2001:db8::1]:5 "+
						"remote=[2001:4860:4860::8888]:53"),
			},
			ran: map[string]caseResult{"udp-dns-name": {
				udpRelay: "127.0.0.1:58271",
				udpFrom:  netip.MustParseAddr("2001:4860:4860::8844"),
			}},
			failing: []string{"log/udp-dns-name/remote"},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			checks := proxyLogChecks(tc.run, tc.info, logLines(strings.Join(tc.lines, "\n")),
				tc.ran)
			for _, name := range tc.failing {
				if problems, ok := checkProblems(checks, name); !ok || len(problems) == 0 {
					t.Errorf("%s: want problems, ran=%v", name, ok)
				}
			}
			for _, c := range checks {
				if len(c.problems) > 0 && !slices.Contains(tc.failing, c.name) {
					t.Errorf("%s: unexpected problems %q", c.name, c.problems)
				}
			}
		})
	}
}

func TestDistinctHosts_NonRoot(t *testing.T) {
	if err := distinctHosts(proxyCases("socks5")); err != nil {
		t.Errorf("default cases: %v", err)
	}
	dup := append(proxyCases("socks5"), proxyCase{name: "again", host: udpDNSName})
	if err := distinctHosts(dup); err == nil {
		t.Error("want an error for a host that two cases share")
	}
}

func TestNeedsNAT64_NonRoot(t *testing.T) {
	tcs := []struct {
		name string
		run  proxyRun
		c    proxyCase
		want bool
	}{
		{
			name: "dual-stack name with https dns",
			run:  proxyRun{dnsMode: "https"},
			c:    proxyCase{host: "www.google.com"},
			want: false,
		},
		{
			name: "dual-stack name with udp dns",
			run:  proxyRun{dnsMode: "udp"},
			c:    proxyCase{host: "www.google.com"},
			want: true,
		},
		{
			// ipv4 alone is never synthesized: the run is unreachable.
			name: "dual-stack name with ipv6 off",
			run:  proxyRun{dnsMode: "system", ipv6Off: true},
			c:    proxyCase{host: "www.google.com"},
			want: false,
		},
		{
			name: "ipv4-only site",
			run:  proxyRun{dnsMode: "system"},
			c:    proxyCase{host: "github.com", ipv4Only: true},
			want: true,
		},
		{
			name: "ipv4 literal with udp dns",
			run:  proxyRun{dnsMode: "udp"},
			c:    proxyCase{host: "1.1.1.1", ipv4Only: true},
			want: true,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			if got := needsNAT64(tc.run, tc.c); got != tc.want {
				t.Errorf("needsNAT64 = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestProxyRunUnreachable_NonRoot(t *testing.T) {
	ipv6Only := startupInfo{kind: kindIPv6Only, nat64: wellKnownPrefix}
	tcs := []struct {
		name string
		run  proxyRun
		info startupInfo
		want bool
	}{
		{"ipv4 alone on ipv6-only", proxyRun{ipv6Off: true}, ipv6Only, true},
		{"default on ipv6-only", proxyRun{}, ipv6Only, false},
		{
			"ipv4 alone with ipv4",
			proxyRun{ipv6Off: true},
			startupInfo{kind: kindIPv4},
			false,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.run.unreachable(tc.info); got != tc.want {
				t.Errorf("unreachable = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestSkipReason_NonRoot(t *testing.T) {
	cidrName := proxyCase{name: "rule-cidr-name", host: ruleCIDRName, rule: cidrsRuleName}
	github := proxyCase{name: "fetch-ipv4-only-site", host: "github.com", ipv4Only: true}
	system := proxyRun{mode: "http", dnsMode: "system"}
	ipv6Only := startupInfo{kind: kindIPv6Only, nat64: wellKnownPrefix}
	tcs := []struct {
		name     string
		run      proxyRun
		info     startupInfo
		c        proxyCase
		goos     string
		wantSkip bool
	}{
		{"dual-stack", system, startupInfo{kind: kindDualStack}, cidrName, "darwin", false},
		{
			"ipv6-only cidr name, darwin system dns",
			system,
			ipv6Only,
			cidrName,
			"darwin",
			true,
		},
		{
			"ipv6-only cidr name, linux system dns",
			system,
			ipv6Only,
			cidrName,
			"linux",
			false,
		},
		{
			"ipv6-only cidr name, darwin https dns",
			proxyRun{mode: "http", dnsMode: "https"},
			ipv6Only, cidrName, "darwin", false,
		},
		{"ipv6-only with nat64", system, ipv6Only, github, "linux", false},
		{
			"ipv6-only without nat64",
			system,
			startupInfo{kind: kindIPv6Only, noNAT64: true},
			github, "linux", true,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			got := skipReason(tc.run, tc.info, tc.c, tc.goos)
			if (got != "") != tc.wantSkip {
				t.Errorf("skipReason = %q, want skip=%v", got, tc.wantSkip)
			}
		})
	}
}

func TestParseUDPDNSReply_NonRoot(t *testing.T) {
	// datagramWithID is a DNS reply with ID id and one answer, headed by
	// host:53.
	datagramWithID := func(host string, id uint16) []byte {
		addr, err := socks5Addr(host, 53)
		if err != nil {
			t.Fatal(err)
		}
		dnsReply := binary.BigEndian.AppendUint16(nil, id)
		dnsReply = append(dnsReply, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0)
		return append(append([]byte{0, 0, 0}, addr...), dnsReply...)
	}
	datagram := func(host string) []byte { return datagramWithID(host, dnsQueryID) }

	tcs := []struct {
		name     string
		datagram []byte
		want     udpDNSReply
		wantErr  bool
	}{
		{
			name:     "ipv4",
			datagram: datagram("8.8.8.8"),
			want: udpDNSReply{
				atyp:    socks5AtypIPv4,
				from:    netip.MustParseAddrPort("8.8.8.8:53"),
				answers: 1,
			},
		},
		{
			name:     "ipv6",
			datagram: datagram("64:ff9b::808:808"),
			want: udpDNSReply{
				atyp:    socks5AtypIPv6,
				from:    netip.MustParseAddrPort("[64:ff9b::808:808]:53"),
				answers: 1,
			},
		},
		{name: "name header", datagram: datagram("dns.google"), wantErr: true},
		{name: "short", datagram: []byte{0, 0}, wantErr: true},
		{name: "other id", datagram: datagramWithID("8.8.8.8", 0), wantErr: true},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseUDPDNSReply(tc.datagram)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("want an error, got %+v", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Errorf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}
