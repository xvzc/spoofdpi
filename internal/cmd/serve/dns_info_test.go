package serve

import (
	"bytes"
	"net"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/xvzc/spoofdpi/internal/config"
)

func TestLogDNSInfo(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	opts := &config.DNSOptions{
		Addr:     net.TCPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 53},
		HTTPSURL: "https://x.test/dns-query",
	}

	logDNSInfo(zerolog.New(&buf), config.IPFamilyIPv4|config.IPFamilyIPv6, opts)

	assert.Equal(t, `{"level":"info","message":"dns info"}
{"level":"info","message":" ip families 'ipv4, ipv6'"}
{"level":"info","message":" resolvers"}
{"level":"info","dst":"1.1.1.1:53","message":"  udp"}
{"level":"info","dst":"https://x.test/dns-query","message":"  https"}
{"level":"info","dst":"builtin","message":"  system"}
{"level":"info","dst":"dynamic","message":"  cache"}
`, buf.String())
}
