package dns64

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// ResolvConfPath is the file that lists the system's DNS servers. macOS
// keeps it in step with the primary resolver, and Linux and FreeBSD use it
// natively.
const ResolvConfPath = "/etc/resolv.conf"

// directBudget caps the time that LookupResolvConf gets, and every server
// with it, because the servers are asked at the same time.
// directBudgetShare is the share of the time left to the context that it
// takes at most, so that a lookup that follows it, such as the system
// resolver, keeps the rest of discoveryTimeout.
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

// resolvConfLookup returns a LookupFunc that asks the DNS servers of the
// resolv.conf file at path directly, as dig does, because the system
// resolver can fail to return the AAAA records that a DNS64 server
// synthesizes, such as on macOS with CLAT.
func resolvConfLookup(path string) LookupFunc {
	return func(ctx context.Context, host string) ([]netip.Addr, error) {
		addrs, _, err := LookupResolvConf(ctx, path, host)
		return addrs, err
	}
}

// LookupResolvConf asks all DNS servers of the resolv.conf file at path for
// the AAAA records of host at the same time, and returns the records of
// every server that has any, without duplicates and in the order of the
// servers in the file, with the addresses of those servers in the same
// order. A server that fails is ignored. A truncated UDP answer is asked
// again over TCP, and the whole lookup gets about directBudget, at most
// directBudgetShare of the time that ctx has left, so a server that does
// not answer in time costs that time. It fails when the file lists no
// server or none answers with AAAA records.
func LookupResolvConf(
	ctx context.Context,
	path, host string,
) ([]netip.Addr, []string, error) {
	return lookupResolvConf(
		ctx, path, dns.Fqdn(host), func(int) string { return "53" }, directBudget,
	)
}

// lookupResolvConf is LookupResolvConf with the port of the i-th server and
// the time of the lookup as parameters.
func lookupResolvConf(
	ctx context.Context,
	path, fqdn string,
	port func(i int) string,
	budget time.Duration,
) ([]netip.Addr, []string, error) {
	conf, err := dns.ClientConfigFromFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to read %s: %w", path, err)
	}
	if len(conf.Servers) == 0 {
		return nil, nil, fmt.Errorf("no nameserver in %s", path)
	}
	if deadline, ok := ctx.Deadline(); ok {
		budget = min(budget, time.Duration(float64(time.Until(deadline))*directBudgetShare))
	}
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()

	// Every goroutine ends by the deadline of ctx at the latest, as the
	// exchange honors it, and writes only its own slot.
	type reply struct {
		addrs []netip.Addr
		err   error
	}
	replies := make([]reply, len(conf.Servers))
	var wg sync.WaitGroup
	for i, server := range conf.Servers {
		wg.Go(func() {
			addr := net.JoinHostPort(server, port(i))
			replies[i].addrs, replies[i].err = queryAAAA(ctx, addr, fqdn)
		})
	}
	wg.Wait()

	var (
		addrs   []netip.Addr
		servers []string
		errs    []error
		seen    = map[netip.Addr]bool{}
	)
	for i, server := range conf.Servers {
		if replies[i].err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", server, replies[i].err))
			continue
		}
		servers = append(servers, server)
		for _, a := range replies[i].addrs {
			if !seen[a] {
				seen[a] = true
				addrs = append(addrs, a)
			}
		}
	}
	if len(servers) == 0 {
		return nil, nil, errors.Join(errs...)
	}
	return addrs, servers, nil
}

// queryAAAA asks the DNS server at addr for the AAAA records of fqdn over
// UDP, and over TCP when the answer is truncated, until ctx ends.
func queryAAAA(ctx context.Context, addr, fqdn string) ([]netip.Addr, error) {
	msg := new(dns.Msg)
	msg.SetQuestion(fqdn, dns.TypeAAAA)
	msg.RecursionDesired = true
	var resp *dns.Msg
	for _, network := range [...]string{"udp", "tcp"} {
		client := dns.Client{Net: network}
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
