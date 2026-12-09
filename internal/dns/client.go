package dns

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"strings"
	"time"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/cache"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/ipv6/nat64"
	"github.com/xvzc/spoofdpi/internal/logging"
)

// internalResolver is the interface implemented by the three DNS backends.
type internalResolver interface {
	resolve(
		ctx context.Context,
		server, domain string,
		qTypes []uint16,
	) ([]netip.Addr, uint32, error)
}

// cacheKey identifies a cached answer: the name and the options that
// decide which answer a lookup gets. The same name can be looked up with
// different options, and a lookup must not be served an answer obtained
// with other options: for example a DoH lookup an answer obtained over
// plain UDP, or an IPv4-only lookup the IPv6 addresses of a lookup for
// both families.
type cacheKey struct {
	domain   string
	mode     config.DNSModeType
	server   string
	families config.IPFamily
}

// Bytes only selects the shard, so the mode and families are left out; keys
// that differ only in them still compare unequal.
func (k cacheKey) Bytes() []byte { return []byte(k.domain + "\x00" + k.server) }

// systemCacheTTL is how long an answer of the system resolver is cached.
// Neither getaddrinfo nor the Go resolver reports the records' TTLs. The
// answer is cached anyway, as the Go resolver, which builds without cgo
// use on Linux and FreeBSD, has no cache of its own, and many servers,
// routers, containers and default FreeBSD installs run no local caching
// resolver. 30s keeps a stale answer short where the system does cache.
const systemCacheTTL = 30 * time.Second

// partialAnswerTTL caps how long an answer is cached when some of its
// queries failed, such as an AAAA query that got SERVFAIL while the A query
// succeeded, so that the missing addresses are asked for again soon.
const partialAnswerTTL = 30 * time.Second

// maxCacheTTL caps how long any answer is cached, so that a poisoned or
// broken answer with a huge TTL does not stick for the life of the
// process.
const maxCacheTTL = 24 * time.Hour

// Client is the top-level DNS resolver. It holds the three backends and a
// shared cache; the options of each lookup are passed to Resolve.
//
// Every answer is cached, keyed by the name and the options that decide
// it (see cacheKey): with the records' TTL for the udp and https modes,
// and for systemCacheTTL for the system mode. Caching is not optional, as
// callers resolve per connection and per datagram: SOCKS5 UDP ASSOCIATE
// resolves the name of every datagram, which would otherwise send a DNS
// query for each one.
type Client struct {
	logger zerolog.Logger
	https  internalResolver
	udp    internalResolver
	system internalResolver
	cache  cache.Cache[cacheKey, []netip.Addr]
	// systemTTL is how long an answer of the system resolver is cached.
	systemTTL time.Duration
}

// NewClient creates a Client. Each lookup uses the options passed to
// Resolve. translator, nil on a network with IPv4, makes the DNS servers
// reachable through NAT64 on an IPv6-only network. The answers are returned
// as the servers give them; the callers turn them into the addresses to dial
// (proxy.HostResolver.Resolve).
func NewClient(
	logger zerolog.Logger,
	translator *nat64.Translator,
) *Client {
	https := newHTTPSResolver(logger, translator)
	udp := newUDPResolver(logger, translator)
	system := newSystemResolver(logger)

	return &Client{
		logger: logger,
		https:  https,
		udp:    udp,
		system: system,
		cache: cache.NewTTLCache[cacheKey, []netip.Addr](cache.TTLCacheAttrs{
			NumOfShards:     64,
			CleanupInterval: 3 * time.Minute,
		}),
		systemTTL: systemCacheTTL,
	}
}

// Resolve returns the addresses of domain of the given families, looked up
// as opts says, or as cached from an earlier lookup with the same families
// and options. It is an error for families to be empty. An IP literal is
// returned as is. The addresses of a name are unmapped and stripped of
// zones, in a slice that the caller owns. The lookup is bounded by
// opts.Timeout (an unset, zero Timeout leaves it unbounded).
func (c *Client) Resolve(
	ctx context.Context,
	domain string,
	families config.IPFamily,
	opts *config.DNSOptions,
) ([]netip.Addr, error) {
	logger := logging.WithLocalScope(ctx, c.logger, "client")

	qTypes := queryTypes(families)
	if len(qTypes) == 0 {
		return nil, errors.New("no ip family to look up")
	}

	if ip, err := netip.ParseAddr(domain); err == nil {
		return []netip.Addr{ip}, nil
	}

	key := cacheKey{
		domain:   domain,
		mode:     opts.Mode,
		server:   c.serverFor(opts),
		families: families,
	}
	if addrs, ok := c.cache.Get(key); ok {
		logger.Debug().Str("domain", domain).Msg("cache hit")
		return canonicalAnswer(addrs), nil
	}
	logger.Debug().Str("domain", domain).Msg("cache miss")

	if opts.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, opts.Timeout)
		defer cancel()
	}

	resolver := c.pick(opts.Mode)
	t1 := time.Now()
	addrs, ttl, err := resolver.resolve(ctx, key.server, domain, qTypes)
	if err != nil {
		return nil, err
	}

	logger.Debug().
		Str("domain", domain).
		Int("len", len(addrs)).
		Str("took", fmt.Sprintf("%.3fms", float64(time.Since(t1).Microseconds())/1000.0)).
		Msg("dns lookup ok")

	// An empty answer, and one with a zero TTL, is not cached.
	cacheTTL := recordCacheTTL(ttl)
	if resolver == c.system {
		cacheTTL = c.systemTTL
	}
	if len(addrs) > 0 {
		_ = c.cache.Set(key, addrs, cache.Options().WithTTL(cacheTTL))
	}

	return canonicalAnswer(addrs), nil
}

// canonicalAnswer returns a new slice of addrs, unmapped and stripped of
// zones, so that a caller does not share the cached answer.
//
// TODO: keep the zone of a link-local answer so that it can be dialed; see
// the TODO in systemResolver.resolve.
func canonicalAnswer(addrs []netip.Addr) []netip.Addr {
	canonical := make([]netip.Addr, len(addrs))
	for i, a := range addrs {
		canonical[i] = a.Unmap().WithZone("")
	}
	return canonical
}

func (c *Client) pick(mode config.DNSModeType) internalResolver {
	switch mode {
	case config.DNSModeHTTPS:
		return c.https
	case config.DNSModeUDP:
		return c.udp
	default:
		return c.system
	}
}

func (c *Client) serverFor(opts *config.DNSOptions) string {
	switch opts.Mode {
	case config.DNSModeHTTPS:
		upstream := opts.HTTPSURL
		if !strings.HasPrefix(upstream, "https://") {
			upstream = "https://" + upstream + "/dns-query"
		}
		return upstream
	case config.DNSModeUDP:
		return opts.Addr.String()
	default:
		return ""
	}
}

// recordCacheTTL returns how long to cache an answer whose records have the
// TTL ttl, in seconds. A TTL above 2^31-1 counts as 0 (RFC 2181, section
// 8), and a TTL longer than maxCacheTTL is cut to it.
func recordCacheTTL(ttl uint32) time.Duration {
	if ttl > math.MaxInt32 {
		return 0
	}
	return min(time.Duration(ttl)*time.Second, maxCacheTTL)
}
