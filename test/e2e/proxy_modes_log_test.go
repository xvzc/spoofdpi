//go:build e2e

package e2e

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

// The startup log of the proxy mode test tells the network kind, and its
// request-scoped lines, which share a trace ID, tell what spoofdpi did for
// each case.

// Log texts that spoofdpi writes about the IP families it can use.
const (
	// noNAT64Warning starts the warning that no NAT64 prefix was found on
	// an IPv6-only network where ipv6 is in use.
	noNAT64Warning = "no NAT64 prefix found (ipv4only.arpa)"
	// noIPv6Route is the message of the line that the host has no IPv6
	// egress: a warning when ipv6 is in use, a debug line otherwise.
	noIPv6Route = "no usable IPv6 route was found"
)

// proxyNetKind is the kind of network a run of spoofdpi found, as its startup
// log tells.
type proxyNetKind string

const (
	kindIPv6Only  proxyNetKind = "ipv6-only"
	kindDualStack proxyNetKind = "dual-stack"
	kindIPv4Only  proxyNetKind = "ipv4-only"
	// kindIPv4 is a network with IPv4 in a run with IPv6 off, which the
	// test does not tell apart as dual-stack or IPv4-only: spoofdpi uses
	// IPv4 alone in both.
	kindIPv4 proxyNetKind = "ipv4 (ipv6 off)"
)

// startupInfo is what the startup log of a run tells about the network.
type startupInfo struct {
	kind proxyNetKind
	// nat64 holds the prefixes of the nat64 lines.
	nat64 []netip.Prefix
	// noNAT64 is the warning that no NAT64 prefix was found.
	noNAT64 bool
}

func (s startupInfo) inNAT64(a netip.Addr) bool {
	for _, p := range s.nat64 {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// parseStartup reads the network kind and the NAT64 prefixes from text, the
// startup log of a run with IPv6 off when ipv6Off is set:
//
//   - A `network; kind=ipv6-only` line: IPv6-only, with IPv6 on or off. With
//     IPv6 on, a nat64 line or the no-NAT64 warning follows; with IPv6 off,
//     spoofdpi looks for no NAT64 prefix, so neither does.
//   - Else an `egress; family=ipv4` line: the network has IPv4. With IPv6 off
//     it is kindIPv4; else the warning `no usable IPv6 route was found` makes
//     it IPv4-only, and an `egress; family=ipv6` line dual-stack.
func parseStartup(text string, ipv6Off bool) (startupInfo, error) {
	lines := logLines(text)
	var info startupInfo
	for _, line := range linesWith(lines, " nat64; prefix=") {
		p, err := netip.ParsePrefix(fieldValue(line, "prefix"))
		if err != nil {
			return info, fmt.Errorf("bad nat64 line: %s", line)
		}
		info.nat64 = append(info.nat64, p)
	}
	info.noNAT64 = len(linesWith(lines, noNAT64Warning)) > 0

	hasLine := func(substr, key, value string) bool {
		for _, line := range linesWith(lines, substr) {
			if fieldValue(line, key) == value {
				return true
			}
		}
		return false
	}
	hasEgress4 := hasLine(" egress;", "family", "ipv4")
	switch {
	case hasLine(" network;", "kind", string(kindIPv6Only)):
		info.kind = kindIPv6Only
	case hasEgress4 && ipv6Off:
		info.kind = kindIPv4
	case hasEgress4 && len(linesWith(lines, noIPv6Route)) > 0:
		info.kind = kindIPv4Only
	case hasEgress4 && hasLine(" egress;", "family", "ipv6"):
		info.kind = kindDualStack
	default:
		return info, errors.New("cannot tell the network kind from the startup log: " +
			"no 'network; kind=ipv6-only' line, and no IPv4 egress with an IPv6 " +
			"egress or the warning of its absence")
	}
	hasNAT64Lines := len(info.nat64) > 0 || info.noNAT64
	if info.kind != kindIPv6Only && hasNAT64Lines {
		return info, fmt.Errorf("NAT64 lines on a %s network", info.kind)
	}
	if info.kind == kindIPv6Only && ipv6Off && hasNAT64Lines {
		return info, errors.New("NAT64 lines in a run without ipv6, " +
			"which has no NAT64 translator")
	}
	if info.kind == kindIPv6Only && !ipv6Off && !hasNAT64Lines {
		return info, errors.New("IPv6-only, but neither a nat64 line nor " +
			"the no-NAT64 warning in the startup log")
	}
	return info, nil
}

// ansiEscape matches the colour codes of spoofdpi's console log.
var ansiEscape = regexp.MustCompile(`\x1b\[[0-9;]*m`)

// logLines returns the lines of a spoofdpi log without colours, each as
// `LVL <time> <trace id> [<scope>;] <message>; <key>=<value> ...`.
func logLines(text string) []string {
	var lines []string
	for _, line := range strings.Split(ansiEscape.ReplaceAllString(text, ""), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

// linesWith returns the lines that contain any of substrs.
func linesWith(lines []string, substrs ...string) []string {
	var found []string
	for _, line := range lines {
		for _, s := range substrs {
			if strings.Contains(line, s) {
				found = append(found, line)
				break
			}
		}
	}
	return found
}

// fieldValue returns the value of the field key in a log line, or "".
func fieldValue(line, key string) string {
	for _, f := range strings.Fields(line) {
		if v, ok := strings.CutPrefix(f, key+"="); ok {
			return strings.Trim(v, `"`)
		}
	}
	return ""
}

var traceIDPattern = regexp.MustCompile(`^[0-9a-f]{16}$`)

// traceID returns the trace ID of a log line, or "".
func traceID(line string) string {
	if f := strings.Fields(line); len(f) > 2 && traceIDPattern.MatchString(f[2]) {
		return f[2]
	}
	return ""
}

// fieldAddr parses the field key of line as an address, or an address and
// port.
func fieldAddr(line, key string) (netip.Addr, bool) {
	v := fieldValue(line, key)
	if ap, err := netip.ParseAddrPort(v); err == nil {
		return ap.Addr().Unmap(), true
	}
	a, err := netip.ParseAddr(v)
	return a.Unmap(), err == nil
}

// caseResult is what the test knows of a case that ran.
type caseResult struct {
	// udpRelay is the relay address of a UDP case's association.
	udpRelay string
	// udpFrom is the address that heads the reply of a UDP case, when one
	// came.
	udpFrom netip.Addr
}

// caseLines returns the lines of the requests that c made, found by the
// request's own line and then by its trace ID.
func caseLines(lines []string, mode string, c proxyCase, res caseResult) []string {
	isRequest := func(line string) bool {
		switch {
		case c.udp:
			return strings.Contains(line, "socks5 udp associate established;") &&
				fieldValue(line, "bind_addr") == res.udpRelay
		case mode == "http":
			return strings.Contains(line, "new request;") &&
				fieldValue(line, "host") == c.host+":443"
		default:
			return strings.Contains(line, "new request;") &&
				fieldValue(line, "cmd") == "1" &&
				(fieldValue(line, "fqdn") == c.host || fieldValue(line, "ip") == c.host)
		}
	}
	var ids []string
	for _, line := range lines {
		if id := traceID(line); id != "" && isRequest(line) {
			ids = append(ids, id)
		}
	}
	var found []string
	for _, line := range lines {
		if slices.Contains(ids, traceID(line)) {
			found = append(found, line)
		}
	}
	return found
}

// logCheck is the outcome of one check of a run's log.
type logCheck struct {
	name     string
	evidence []string
	problems []string
}

func (c *logCheck) fail(format string, args ...any) {
	c.problems = append(c.problems, fmt.Sprintf(format, args...))
}

// proxyLogChecks checks lines, the log of a finished run r, given info from
// its startup and the cases that ran.
func proxyLogChecks(
	r proxyRun,
	info startupInfo,
	lines []string,
	ran map[string]caseResult,
) []logCheck {
	var checks []logCheck
	add := func(name string, check func(c *logCheck)) {
		c := logCheck{name: name}
		check(&c)
		checks = append(checks, c)
	}

	// spoofdpi warns about a missing egress only for a family in use.
	if r.ipv6Off {
		add("log/no-ipv6-warning", func(lc *logCheck) {
			for _, line := range linesWith(lines, noIPv6Route) {
				if strings.HasPrefix(line, "WRN ") {
					lc.fail("ipv6 is not in use: %s", line)
				}
			}
		})
	}

	// Without ipv6, spoofdpi has no NAT64 translator, so on an IPv6-only
	// network every request fails at connect time and logs its error.
	if r.unreachable(info) {
		addNoNAT64(add, info, lines)
		for _, c := range proxyCases(r.mode) {
			res, ok := ran[c.name]
			if !ok {
				continue
			}
			cl := caseLines(lines, r.mode, c, res)
			add("log/"+c.name+"/no-remote", func(lc *logCheck) {
				for _, line := range linesWith(cl, "new remote conn;") {
					lc.fail("connected without a route: %s", line)
				}
			})
		}
		return checks
	}

	add("log/no-errors", func(lc *logCheck) {
		for _, line := range lines {
			if lvl, _, _ := strings.Cut(line, " "); slices.Contains(
				[]string{"ERR", "FTL", "PNC"}, lvl) {
				lc.fail("%s", line)
			}
		}
	})

	for _, c := range proxyCases(r.mode) {
		res, ok := ran[c.name]
		if !ok {
			continue
		}
		cl := caseLines(lines, r.mode, c, res)
		add("log/"+c.name+"/remote", func(lc *logCheck) {
			checkRemotes(lc, info, c, res, cl)
		})
		add("log/"+c.name+"/rule", func(lc *logCheck) { checkRule(lc, c, cl) })
		if info.kind == kindIPv6Only && !info.noNAT64 {
			add("log/"+c.name+"/dial-via-nat64", func(lc *logCheck) {
				checkDialViaNAT64(lc, info, c, cl)
			})
		}
	}

	if info.kind != kindIPv6Only {
		addNoNAT64(add, info, lines)
		return checks
	}

	add("log/nat64-prefix", func(lc *logCheck) { checkNAT64Prefix(lc, info, lines) })
	if r.dnsMode == "udp" && !info.noNAT64 {
		add("log/dns-server-via-nat64", func(lc *logCheck) {
			for _, line := range linesWith(lines, "dns server via nat64;") {
				via, ok := fieldAddr(line, "via")
				if fieldValue(line, "server") == udpDNSLiteral+":53" && ok &&
					info.inNAT64(via) {
					lc.evidence = []string{line}
					return
				}
			}
			lc.fail("no 'dns server via nat64' line for %s:53 with a via in %v",
				udpDNSLiteral, info.nat64)
		})
	}
	return checks
}

// addNoNAT64 adds, with add, the check that lines, the log of a run
// without a NAT64 translator, have no NAT64 line.
func addNoNAT64(add func(string, func(*logCheck)), info startupInfo, lines []string) {
	add("log/no-nat64", func(lc *logCheck) {
		for _, line := range linesWith(lines, "nat64; prefix=", "via nat64;", noNAT64Warning) {
			lc.fail("NAT64 without a translator on a %s network: %s", info.kind, line)
		}
	})
}

// checkRule checks the trace `match` lines of c, which name the rules each
// request matched: the most specific of them, which applies last, is the
// rule of c, and c that matches no rule has none.
func checkRule(lc *logCheck, c proxyCase, cl []string) {
	matches := linesWith(cl, " match; summary=")
	if c.rule != "" && len(matches) == 0 {
		lc.fail("no 'match' line for %s", c.host)
	}
	for _, line := range matches {
		// The summary is JSON with spaces in its values, such as
		// "1 items", so it is decoded from the rest of the line.
		_, rest, _ := strings.Cut(line, " summary=")
		var summary struct {
			Rules []struct {
				Name string `json:"name"`
			} `json:"rules"`
		}
		if err := json.NewDecoder(strings.NewReader(rest)).Decode(&summary); err != nil {
			lc.fail("bad match summary (%v): %s", err, line)
			continue
		}
		if len(summary.Rules) == 0 {
			lc.fail("match summary without rules: %s", line)
			continue
		}
		name := summary.Rules[len(summary.Rules)-1].Name
		if name != c.rule {
			lc.fail("%s matched the rule %q, want %q", c.host, name, c.rule)
		}
		lc.evidence = append(lc.evidence, "rule="+name)
	}
}

// checkRemotes checks the addresses that c was dialed at, from its
// `new remote conn` lines, against the network kind. On a dual-stack
// network a name may be dialed at either family, even an IPv4-only one: a
// DNS64 resolver, such as that of a phone's hotspot, answers it with NAT64
// addresses, which the network reaches without spoofdpi translating.
func checkRemotes(
	lc *logCheck,
	info startupInfo,
	c proxyCase,
	res caseResult,
	cl []string,
) {
	conns := linesWith(cl, "new remote conn;")
	if len(conns) == 0 {
		lc.fail("no 'new remote conn' line for %s", c.host)
	}
	literal, _ := netip.ParseAddr(c.host)
	for _, line := range conns {
		a, ok := fieldAddr(line, "remote")
		if !ok {
			lc.fail("no remote address: %s", line)
			continue
		}
		lc.evidence = append(lc.evidence, a.String())
		switch {
		case info.kind == kindIPv6Only && !a.Is6():
			lc.fail("%s: IPv4 on an IPv6-only network", a)
		case info.kind == kindIPv6Only && c.ipv4Only && !info.inNAT64(a):
			lc.fail("%s: want an address in the NAT64 prefixes %v", a, info.nat64)
		case info.kind == kindIPv6Only && !c.ipv4Only && info.inNAT64(a):
			lc.fail("%s: NAT64 for a destination with IPv6", a)
		case (info.kind == kindIPv4Only || info.kind == kindIPv4) && !a.Is4():
			lc.fail("%s: IPv6 with IPv6 unused", a)
		case info.kind != kindIPv6Only && literal.IsValid() && a != literal:
			lc.fail("%s: want the literal %s", a, literal)
		case c.udp && !literal.IsValid() && res.udpFrom.IsValid() && a != res.udpFrom:
			// The reply to a name is headed with the address it was sent to.
			lc.fail("%s: the reply came from %s", a, res.udpFrom)
		}
	}
}

// checkDialViaNAT64 checks, on an IPv6-only network with a NAT64 prefix,
// that c logs a `dial via nat64` line exactly when spoofdpi dials it through
// NAT64: an IPv4 literal, with its dst, and a name with IPv4 addresses
// only, with its name. A DNS64 resolver, such as the system one, answers such a name with NAT64
// addresses itself, which spoofdpi dials without a line; then every
// address the case was dialed at must be in the prefix.
func checkDialViaNAT64(
	lc *logCheck,
	info startupInfo,
	c proxyCase,
	cl []string,
) {
	key := "name"
	if c.isLiteral() {
		key = "dst"
	}
	via := linesWith(cl, "dial via nat64;")
	if !c.isLiteral() && !c.ipv4Only {
		for _, line := range via {
			lc.fail("not dialed through NAT64, but logged: %s", line)
		}
		return
	}
	for _, line := range via {
		if a, ok := fieldAddr(line, "via"); ok && fieldValue(line, key) == c.host &&
			info.inNAT64(a) {
			lc.evidence = []string{line}
			return
		}
	}
	if !c.isLiteral() && len(via) == 0 {
		remotes := 0
		for _, line := range linesWith(cl, "new remote conn;") {
			a, ok := fieldAddr(line, "remote")
			if !ok || !info.inNAT64(a) {
				lc.fail("no 'dial via nat64' line, and %s dialed outside %v: %s",
					c.host, info.nat64, line)
				return
			}
			remotes++
		}
		if remotes > 0 {
			lc.evidence = []string{"no line: the answer held NAT64 addresses (DNS64)"}
			return
		}
	}
	lc.fail(
		"no 'dial via nat64' line with %s=%s and a via in %v",
		key,
		c.host,
		info.nat64,
	)
}

// checkNAT64Prefix checks the NAT64 lines of the whole log: one line for each
// prefix, from ipv4only.arpa, or one no-NAT64 warning instead.
func checkNAT64Prefix(lc *logCheck, info startupInfo, lines []string) {
	prefixLines := linesWith(lines, " nat64; prefix=")
	warnings := linesWith(lines, noNAT64Warning)
	if info.noNAT64 {
		if len(warnings) != 1 || len(prefixLines) != 0 {
			lc.fail("want one no-NAT64 warning and no nat64 line, got %q and %q",
				warnings, prefixLines)
		}
		lc.evidence = warnings
		return
	}
	if len(warnings) != 0 {
		lc.fail("a nat64 line and the no-NAT64 warning: %q", warnings)
	}
	var seen []string
	for _, line := range prefixLines {
		prefix := fieldValue(line, "prefix")
		if slices.Contains(seen, prefix) {
			lc.fail("prefix %s logged more than once", prefix)
		}
		seen = append(seen, prefix)
		if fieldValue(line, "source") != "ipv4only.arpa" {
			lc.fail("source is not ipv4only.arpa: %s", line)
		}
		lc.evidence = append(lc.evidence, line)
	}
}
