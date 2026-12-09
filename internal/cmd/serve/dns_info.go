package serve

import (
	"strings"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/config"
)

// logDNSInfo logs the IP families to look names up for and the resolvers
// that opts sets up.
func logDNSInfo(
	logger zerolog.Logger,
	families config.IPFamily,
	opts *config.DNSOptions,
) {
	logger.Info().Msg("dns info")
	logger.Info().Msgf(" ip families '%s'", strings.Join(families.Strings(), ", "))
	logger.Info().Msgf(" resolvers")
	for _, info := range []struct{ name, dst string }{
		{"udp", opts.Addr.String()},
		{"https", opts.HTTPSURL},
		{"system", "builtin"},
		{"cache", "dynamic"},
	} {
		logger.Info().Str("dst", info.dst).Msgf("  %s", info.name)
	}
}
