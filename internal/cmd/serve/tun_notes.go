package serve

import (
	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/config"
)

// logTUNNotes logs how TUN mode treats the IPv6 and DNS settings of cfg.
// hasIPv6Egress tells whether the host has an IPv6 route to the internet,
// and ipv6Off why IPv6 was turned off at startup, if it was. IPv6 traffic
// bypasses spoofdpi in TUN mode whenever IPv6 is off and the host has an
// IPv6 route.
func logTUNNotes(
	logger zerolog.Logger,
	cfg *config.Config,
	hasIPv6Egress bool,
	ipv6Off ipv6OffCause,
) {
	switch {
	case cfg.IPv6Enabled():
	case !hasIPv6Egress:
	case ipv6Off == ipv6OffNoRoute:
		logger.Warn().Msg(
			"IPv6 was disabled because no usable IPv6 route was found; " +
				"IPv6 traffic bypasses spoofdpi in TUN mode; " +
				"disable IPv6 on the system to keep it from leaking",
		)
	default:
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
