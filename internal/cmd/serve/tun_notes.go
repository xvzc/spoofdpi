package serve

import (
	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/config"
)

// logTUNNotes logs how TUN mode treats the ip-family and DNS settings of
// cfg on the network that startup found. TUN mode captures a family when it
// is in the global ip-family and the host has an egress for it: the IPv4
// egress of startup, and for IPv6 that of startup when hasIPv6Egress tells
// that the host has an IPv6 route to the internet with a source address it
// can use, as TUN mode needs. It warns about a family in the global
// ip-family without an egress, which TUN mode does not capture, and about
// a family with an egress that the global ip-family leaves out, whose
// traffic bypasses spoofdpi.
func logTUNNotes(
	logger zerolog.Logger,
	startup startupNet,
	hasIPv6Egress bool,
	cfg *config.Config,
) {
	global := cfg.Conn.IPFamily
	hasEgress4 := startup.V4 != nil
	switch {
	case global.Has(config.IPFamilyIPv4) && !hasEgress4:
		logger.Warn().Msg("the host has no IPv4 egress; TUN mode does not capture IPv4")
	case !global.Has(config.IPFamilyIPv4) && hasEgress4:
		logger.Warn().Msg(
			"IPv4 traffic bypasses spoofdpi in TUN mode; " +
				"add ipv4 to ip-family (--ip-family ipv4,ipv6)",
		)
	}
	hasEgress6 := startup.V6 != nil && hasIPv6Egress
	switch {
	case global.Has(config.IPFamilyIPv6) && !hasEgress6:
		logger.Warn().Msg("the host has no IPv6 egress; TUN mode does not capture IPv6")
	case !global.Has(config.IPFamilyIPv6) && hasEgress6:
		logger.Warn().Msg(
			"IPv6 traffic bypasses spoofdpi in TUN mode; " +
				"add ipv6 to ip-family (--ip-family ipv4,ipv6), or disable IPv6 on the system",
		)
	}
	if tunIgnoresSettings(cfg) {
		logger.Info().
			Msg("the rules' ip-family and the dns settings are ignored in TUN mode")
	}
}

// tunIgnoresSettings reports whether cfg has settings that the proxy modes
// apply and TUN mode ignores, as the OS and the applications resolve names
// and choose the address family there: a [[connection.rules]] entry that
// sets its own ip-family, any [[dns.rules]] entry, or DNS settings other than the
// defaults.
func tunIgnoresSettings(cfg *config.Config) bool {
	defaultDNS := config.DefaultConfig().DNS
	if !sameDNSSettings(cfg.DNS, defaultDNS) {
		return true
	}
	if len(cfg.Rules.DNS) > 0 {
		return true
	}
	for i := range cfg.Rules.Conn {
		if cfg.Rules.Conn[i].IsSet("ip-family") {
			return true
		}
	}
	return false
}

// sameDNSSettings reports whether a and b have the same DNS settings.
// QType is not one of them: it follows the ip-family option.
func sameDNSSettings(a, b config.DNSOptions) bool {
	return a.Mode == b.Mode &&
		a.Addr.String() == b.Addr.String() &&
		a.HTTPSURL == b.HTTPSURL &&
		a.Timeout == b.Timeout
}
