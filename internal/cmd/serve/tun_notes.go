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
				"remove `ipv6 = false` or --ipv6=false, or disable IPv6 on the system",
		)
	}
	if tunIgnoresSettings(cfg) {
		logger.Info().Msg("the rules' ipv6 and the dns settings are ignored in TUN mode")
	}
}

// tunIgnoresSettings reports whether cfg has settings that the proxy modes
// apply and TUN mode ignores, as the OS and the applications resolve names
// and choose the address family there: a [[connection.rules]] entry that
// sets its own ipv6, any [[dns.rules]] entry, or DNS settings other than the
// defaults.
func tunIgnoresSettings(cfg *config.Config) bool {
	defaultDNS := config.DefaultConfig().DNS
	if !sameDNSSettings(cfg.DNS, defaultDNS) {
		return true
	}
	if len(cfg.RuleSets.DNS) > 0 {
		return true
	}
	for i := range cfg.RuleSets.Conn {
		if cfg.RuleSets.Conn[i].IsSet("ipv6") {
			return true
		}
	}
	return false
}

// sameDNSSettings reports whether a and b have the same DNS settings.
// QType is not one of them: it follows the ipv6 option.
func sameDNSSettings(a, b config.DNSOptions) bool {
	return a.Mode == b.Mode &&
		a.Addr.String() == b.Addr.String() &&
		a.HTTPSURL == b.HTTPSURL &&
		a.Timeout == b.Timeout
}
