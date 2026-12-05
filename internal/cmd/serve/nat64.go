package serve

import (
	"context"
	"net/netip"
	"slices"
	"sync"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/ipv6/dns64"
	"github.com/xvzc/spoofdpi/internal/ipv6/nat64"
	"github.com/xvzc/spoofdpi/internal/netconfig"
	"github.com/xvzc/spoofdpi/internal/netutil"
)

// discoverNAT64 returns the usable NAT64 prefixes of the network, found
// through lookup as dns64.Discover does and checked with
// nat64.CheckUsable. It returns none when the network has no DNS64, which
// is common. The prefixes are logged once used (nat64Discovery.logUsed).
func discoverNAT64(
	ctx context.Context,
	logger zerolog.Logger,
	lookup dns64.LookupFunc,
) []nat64.Prefix {
	found, err := dns64.Discover(ctx, lookup)
	if err != nil {
		logger.Debug().Err(err).Msg("no nat64 prefix found")
		return nil
	}
	var usable []nat64.Prefix
	for _, p := range found {
		if err := nat64.CheckUsable(p); err != nil {
			logger.Debug().Err(err).Msg("nat64 prefix ignored")
			continue
		}
		usable = append(usable, p)
	}
	return usable
}

// nat64Discovery gives the NAT64 prefixes of the network to the NAT64
// translator and TUN mode, which createProxy sets up one after the
// other. It looks them up once, at the first call of prefixes, and logs
// each prefix that a consumer uses once.
type nat64Discovery struct {
	logger   zerolog.Logger
	prefixes func() []nat64.Prefix
	logged   []netip.Prefix
}

// newNAT64Discovery returns a nat64Discovery whose prefixes are those that
// discover returns, called at most once.
func newNAT64Discovery(
	logger zerolog.Logger,
	discover func() []nat64.Prefix,
) *nat64Discovery {
	return &nat64Discovery{logger: logger, prefixes: sync.OnceValue(discover)}
}

// logUsed logs, in a nat64 line each, the prefixes of used that a consumer
// uses and that are not logged yet.
func (d *nat64Discovery) logUsed(used []netip.Prefix) {
	for _, p := range used {
		if slices.Contains(d.logged, p) {
			continue
		}
		d.logged = append(d.logged, p)
		d.logger.Info().
			Stringer("prefix", p).
			Str("source", dns64.DiscoveryHost).
			Msg("nat64")
	}
}

// newNAT64Translator returns the NAT64 translator of the run, with the
// prefixes that discovery finds, which it logs, on an IPv6-only network, as kind tells,
// and nil without discovering anything on any other network. When no
// prefix is found, it warns that IPv4-only destinations are unreachable,
// as noNAT64Warning says for cfg, and returns nil. With IPv6 off in cfg,
// which only the proxy modes without fake packets allow there, it also
// warns as ipv6OnlyIPv6OffWarning says.
func newNAT64Translator(
	logger zerolog.Logger,
	kind netKind,
	cfg *config.Config,
	discovery *nat64Discovery,
) *nat64.Translator {
	if kind != netIPv6Only {
		return nil
	}
	prefixes := discovery.prefixes()
	if !cfg.IPv6Enabled() {
		logger.Warn().Msg(ipv6OnlyIPv6OffWarning(len(prefixes) > 0))
	}
	if len(prefixes) == 0 {
		logger.Warn().Msg(noNAT64Warning(cfg))
		return nil
	}
	used := make([]netip.Prefix, len(prefixes))
	for i, p := range prefixes {
		used[i] = p.Prefix()
	}
	discovery.logUsed(used)
	return nat64.NewTranslator(prefixes)
}

// noNAT64Warning is the warning of an IPv6-only network without a NAT64
// prefix. In the proxy modes, which resolve names themselves, it adds a
// hint when the DNS server of cfg's udp mode is an IPv4 address, which is
// unreachable too.
func noNAT64Warning(cfg *config.Config) string {
	msg := "no NAT64 prefix found (" + dns64.DiscoveryHost + "); " +
		"IPv4-only destinations are unreachable"
	dnsOpts := &cfg.DNS
	if cfg.App.Mode != config.AppModeTUN &&
		dnsOpts.Mode == config.DNSModeUDP && netutil.FamilyOfIP(dnsOpts.Addr.IP) == netutil.FamilyV4 {
		msg += "; the DNS server " + dnsOpts.Addr.String() + " is IPv4: " +
			"set --dns-addr [2001:4860:4860::8888]:53 or --dns-mode system"
	}
	return msg
}

// tunNAT64Prefixes returns the NAT64 prefixes of the network that TUN mode
// routes into the TUN with IPv6, so that IPv4-only sites reached through
// NAT64 go through spoofdpi too: those that discovery finds, as chosen by
// netconfig.SelectNAT64Prefixes, which it logs. It returns none without
// discovering them unless ipv6Capture tells that TUN mode routes IPv6 into
// the TUN.
func tunNAT64Prefixes(
	logger zerolog.Logger,
	ipv6Capture bool,
	discovery *nat64Discovery,
) []netip.Prefix {
	if !ipv6Capture {
		return nil
	}
	selected := netconfig.SelectNAT64Prefixes(logger, discovery.prefixes())
	discovery.logUsed(selected)
	return selected
}

// nat64Lookup returns the lookup that discoverNAT64 is given. It
// asks the DNS servers of resolv.conf directly, as dig does, before the
// system resolver, which can miss the AAAA records that DNS64 synthesizes,
// such as on macOS with CLAT. It logs at debug level which one answered and
// why the other did not.
func nat64Lookup(logger zerolog.Logger) dns64.LookupFunc {
	direct := func(ctx context.Context, host string) ([]netip.Addr, error) {
		addrs, servers, err := dns64.LookupResolvConf(ctx, dns64.ResolvConfPath, host)
		if err != nil {
			logger.Debug().Err(err).Msg("nat64; direct lookup failed")
			return nil, err
		}
		logger.Debug().Strs("servers", servers).Msg("nat64; answered by resolv.conf server")
		return addrs, nil
	}
	system := func(ctx context.Context, host string) ([]netip.Addr, error) {
		addrs, err := dns64.SystemLookup(ctx, host)
		if err != nil {
			logger.Debug().Err(err).Msg("nat64; system resolver lookup failed")
			return nil, err
		}
		logger.Debug().Msg("nat64; answered by the system resolver")
		return addrs, nil
	}
	return dns64.FirstLookup(direct, system)
}
