package serve

import (
	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/config"
)

// logDNSInfo logs the DNS query type and the resolvers that opts sets up.
func logDNSInfo(logger zerolog.Logger, opts *config.DNSOptions) {
	logger.Info().Msg("dns info")
	logger.Info().Msgf(" query type '%s'", opts.QType.String())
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
