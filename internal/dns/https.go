package dns

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"
	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/logging"
	"github.com/xvzc/spoofdpi/internal/nat64"
	"github.com/xvzc/spoofdpi/internal/netutil"
)

type httpsResolver struct {
	logger zerolog.Logger
	client *http.Client
}

// newHTTPSResolver creates an httpsResolver whose client has no overall
// timeout of its own: each lookup is bounded by its request's context.
// translator, nil on a network with IPv4, makes the DoH server reachable
// through NAT64 on an IPv6-only network (see nat64DialContext).
func newHTTPSResolver(
	logger zerolog.Logger,
	translator *nat64.Translator,
) *httpsResolver {
	dial := (&net.Dialer{
		KeepAlive: 30 * time.Second,
	}).DialContext
	if translator.Active() {
		dial = nat64DialContext(translator, net.DefaultResolver.LookupNetIP)
	}
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			NextProtos: []string{"h2", "http/1.1"},
		},
		DialContext:         dial,
		TLSHandshakeTimeout: 9 * time.Second,
		MaxIdleConnsPerHost: 100,
		MaxIdleConns:        100,
		ForceAttemptHTTP2:   true,
	}

	// Offer HTTP/2 and HTTP/1.1, as NextProtos does, so that the resolver
	// can reuse one HTTP/2 connection for its queries.
	tr.Protocols = new(http.Protocols)
	tr.Protocols.SetHTTP1(true)
	tr.Protocols.SetHTTP2(true)

	return &httpsResolver{
		logger: logger,
		client: &http.Client{
			Transport: tr,
		},
	}
}

// dialContextFunc dials addr on network, as net.Dialer.DialContext does.
type dialContextFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// lookupNetIPFunc returns the addresses of host for network, as
// net.Resolver.LookupNetIP does.
type lookupNetIPFunc func(ctx context.Context, network, host string) ([]netip.Addr, error)

// nat64DialContext returns a dial function that dials addr, a host and a
// port, with Happy Eyeballs (netutil.DialFastest) at the addresses that
// lookup returns for the host, each IPv4 one at the address translator
// gives it, without duplicates. It reaches the DoH server on an IPv6-only
// network when its URL has an IPv4 literal or the system resolver gives
// its name IPv4 addresses only.
func nat64DialContext(
	translator *nat64.Translator,
	lookup lookupNetIPFunc,
) dialContextFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		port, err := strconv.Atoi(portStr)
		if err != nil {
			return nil, fmt.Errorf("invalid port in %s: %w", addr, err)
		}
		resolved, err := lookup(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
		dst := &netutil.Destination{
			Host:  host,
			Addrs: nat64DialAddrs(translator, resolved),
			Port:  port,
		}
		if len(dst.Addrs) == 0 {
			return nil, fmt.Errorf("no address for %s", host)
		}
		if len(resolved) > 0 {
			dst.Zone = resolved[0].Zone()
		}
		return netutil.DialFastest(ctx, dst, network, netutil.DialOptions{})
	}
}

// nat64DialAddrs returns the addresses to dial for addrs: each IPv4 one at
// the address translator gives it, in order and without duplicates, as a
// DNS64 resolver can return a NAT64 address and the IPv4 address it
// embeds.
func nat64DialAddrs(translator *nat64.Translator, addrs []netip.Addr) []net.IP {
	var out []net.IP
	for _, a := range addrs {
		ip := translator.DialAddr(a.Unmap().AsSlice())
		if !slices.ContainsFunc(out, ip.Equal) {
			out = append(out, ip)
		}
	}
	return out
}

func (hr *httpsResolver) resolve(
	ctx context.Context,
	server string,
	domain string,
	qTypes []uint16,
) ([]netip.Addr, uint32, error) {
	resCh := lookupAllTypes(ctx, domain, server, qTypes, hr.exchange)
	return processMessages(ctx, resCh)
}

func (hr *httpsResolver) exchange(
	ctx context.Context,
	msg *dns.Msg,
	upstream string,
) (*dns.Msg, error) {
	logger := logging.WithLocalScope(ctx, hr.logger, "doh_exchange")

	pack, err := msg.Pack()
	if err != nil {
		return nil, err
	}

	const maxRetries = 2
	var resp *http.Response
	var reqErr error

	for i := 0; i < maxRetries; i++ {
		req, err := http.NewRequestWithContext(
			ctx,
			http.MethodPost,
			upstream,
			bytes.NewReader(pack),
		)
		if err != nil {
			return nil, err
		}

		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("Accept", "application/dns-message")

		resp, reqErr = hr.client.Do(req)
		if reqErr == nil {
			break
		}

		if i < maxRetries-1 && isRetryableError(reqErr) {
			continue
		}
	}

	if reqErr != nil {
		return nil, reqErr
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	if resp.StatusCode != http.StatusOK {
		logger.Trace().
			Int("len", len(body)).
			Int("status", resp.StatusCode).
			Str("body", string(body)).
			Msg("doh status not ok")
		return nil, fmt.Errorf("status code(%d)", resp.StatusCode)
	}

	resultMsg := new(dns.Msg)
	if err := resultMsg.Unpack(body); err != nil {
		return nil, err
	}

	if resultMsg.Rcode != dns.RcodeSuccess && resultMsg.Rcode != dns.RcodeNameError {
		logger.Trace().
			Int("rcode", resultMsg.Rcode).
			Str("msg", resultMsg.String()).
			Msg("doh rcode not ok")
		return nil, fmt.Errorf("Rcode(%d)", resultMsg.Rcode)
	}

	return resultMsg, nil
}

func isRetryableError(err error) bool {
	msg := err.Error()
	return strings.Contains(msg, "unexpected EOF") ||
		strings.Contains(msg, "connection reset") ||
		strings.Contains(msg, "broken pipe")
}
