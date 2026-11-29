package nat64

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// ResolvConfPath is the file that lists the system's DNS servers. macOS
// keeps it in step with the primary resolver, and Linux and FreeBSD use it
// natively.
const ResolvConfPath = "/etc/resolv.conf"

// serverTimeout caps the time that one DNS server gets to answer over UDP
// and TCP together, so that a dead server leaves room for the next one.
const serverTimeout = 700 * time.Millisecond

// directBudget caps the time that LookupResolvConf gets as a whole, and
// directBudgetShare is the share of the time left to the context that it
// takes at most, so that a lookup that follows it, such as the system
// resolver, keeps the rest of DiscoveryTimeout.
const (
	directBudget      = 1200 * time.Millisecond
	directBudgetShare = 0.6
)

// FirstLookup returns a LookupFunc that tries lookups in order and returns
// the answer of the first that succeeds. It fails with the errors of all
// of them when none does.
func FirstLookup(lookups ...LookupFunc) LookupFunc {
	return func(ctx context.Context, host string) ([]netip.Addr, error) {
		var errs []error
		for _, lookup := range lookups {
			addrs, err := lookup(ctx, host)
			if err == nil {
				return addrs, nil
			}
			errs = append(errs, err)
		}
		return nil, errors.Join(errs...)
	}
}

// ResolvConfLookup returns a LookupFunc that asks the DNS servers of the
// resolv.conf file at path directly, as dig does, because the system
// resolver can fail to return the AAAA records that a DNS64 server
// synthesizes, such as on macOS with CLAT.
func ResolvConfLookup(path string) LookupFunc {
	return func(ctx context.Context, host string) ([]netip.Addr, error) {
		addrs, _, err := LookupResolvConf(ctx, path, host)
		return addrs, err
	}
}

// LookupResolvConf asks the DNS servers of the resolv.conf file at path in
// order for the AAAA records of host, and returns the records of the first
// server that has any, with that server's address. A server gets
// serverTimeout for UDP and TCP together, a truncated UDP answer is asked
// again over TCP, and the whole lookup gets about directBudget, at most
// directBudgetShare of the time that ctx has left. It fails when the file
// lists no server or none answers with AAAA records.
func LookupResolvConf(
	ctx context.Context,
	path, host string,
) ([]netip.Addr, string, error) {
	return lookupResolvConf(
		ctx, path, dns.Fqdn(host),
		func(int) string { return "53" }, serverTimeout, directBudget,
	)
}

// lookupResolvConf is LookupResolvConf with the port of the i-th server, the
// time of a server and the time of the whole lookup as parameters.
func lookupResolvConf(
	ctx context.Context,
	path, fqdn string,
	port func(i int) string,
	timeout, budget time.Duration,
) ([]netip.Addr, string, error) {
	conf, err := dns.ClientConfigFromFile(path)
	if err != nil {
		return nil, "", fmt.Errorf("failed to read %s: %w", path, err)
	}
	if len(conf.Servers) == 0 {
		return nil, "", fmt.Errorf("no nameserver in %s", path)
	}
	if deadline, ok := ctx.Deadline(); ok {
		budget = min(budget, time.Duration(float64(time.Until(deadline))*directBudgetShare))
	}
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	var errs []error
	for i, server := range conf.Servers {
		addr := net.JoinHostPort(server, port(i))
		addrs, err := queryAAAA(ctx, addr, fqdn, timeout)
		if err == nil {
			return addrs, server, nil
		}
		errs = append(errs, fmt.Errorf("%s: %w", server, err))
		if ctx.Err() != nil {
			break
		}
	}
	return nil, "", errors.Join(errs...)
}

// queryAAAA asks the DNS server at addr for the AAAA records of fqdn over
// UDP, and over TCP when the answer is truncated.
func queryAAAA(
	ctx context.Context,
	addr, fqdn string,
	timeout time.Duration,
) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	msg := new(dns.Msg)
	msg.SetQuestion(fqdn, dns.TypeAAAA)
	msg.RecursionDesired = true
	var resp *dns.Msg
	for _, network := range [...]string{"udp", "tcp"} {
		client := dns.Client{Net: network, Timeout: timeout}
		var err error
		resp, _, err = client.ExchangeContext(ctx, msg, addr)
		if err != nil {
			return nil, err
		}
		if !resp.Truncated {
			break
		}
	}
	if resp.Truncated {
		return nil, errors.New("answered a truncated reply over TCP")
	}
	if len(resp.Question) != 1 ||
		resp.Question[0].Qtype != dns.TypeAAAA ||
		!strings.EqualFold(resp.Question[0].Name, fqdn) {
		return nil, errors.New("answered a different question")
	}
	if resp.Rcode != dns.RcodeSuccess {
		return nil, fmt.Errorf("answered %s", dns.RcodeToString[resp.Rcode])
	}
	addrs := aaaaAnswers(resp.Answer, fqdn)
	if len(addrs) == 0 {
		return nil, errors.New("answered no AAAA record")
	}
	return addrs, nil
}

// aaaaAnswers returns the addresses of the AAAA records of answer that
// belong to fqdn or to a name that fqdn reaches through CNAME records.
func aaaaAnswers(answer []dns.RR, fqdn string) []netip.Addr {
	names := map[string]bool{dns.CanonicalName(fqdn): true}
	for grew := true; grew; {
		grew = false
		for _, rr := range answer {
			cname, ok := rr.(*dns.CNAME)
			if ok && names[dns.CanonicalName(cname.Hdr.Name)] &&
				!names[dns.CanonicalName(cname.Target)] {
				names[dns.CanonicalName(cname.Target)] = true
				grew = true
			}
		}
	}
	var addrs []netip.Addr
	for _, rr := range answer {
		aaaa, ok := rr.(*dns.AAAA)
		if !ok || !names[dns.CanonicalName(aaaa.Hdr.Name)] {
			continue
		}
		if a, ok := netip.AddrFromSlice(aaaa.AAAA); ok {
			addrs = append(addrs, a)
		}
	}
	return addrs
}
