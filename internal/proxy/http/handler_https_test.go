package http

import (
	"bufio"
	"io"
	"net"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
)

// A CONNECT whose first record is a TLS record other than a ClientHello is
// relayed as it is, and the tunnel carries data both ways after it.
func TestHTTPSHandler_Handle_NonClientHelloFirstRecord(t *testing.T) {
	tcs := []struct {
		name   string
		record []byte
	}{
		{
			name:   "application data record",
			record: []byte{0x17, 0x03, 0x03, 0x00, 0x03, 'a', 'b', 'c'},
		},
		{
			name:   "alert record",
			record: []byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28},
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			echo, accepted := startTCPEcho(t)
			p := newTestProxy(
				t,
				zerolog.Nop(),
				&fakeResolver{},
				config.RuleSets{},
				&config.RuntimeConfig{},
				net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1},
			)

			client, done := runConn(t, p)
			br := bufio.NewReader(client)
			_, err := client.Write([]byte(connectRequest(echo.IP.String(), echo.Port)))
			require.NoError(t, err)
			assert.Equal(t, "200 Connection Established", readStatus(t, br))

			// The upstream echoes the record back, byte for byte.
			_, err = client.Write(tc.record)
			require.NoError(t, err)
			got := make([]byte, len(tc.record))
			_, err = io.ReadFull(br, got)
			require.NoError(t, err)
			assert.Equal(t, tc.record, got)

			// Then the conns are tunneled.
			_, err = client.Write([]byte("ping"))
			require.NoError(t, err)
			got = make([]byte, 4)
			_, err = io.ReadFull(br, got)
			require.NoError(t, err)
			assert.Equal(t, "ping", string(got))

			_ = client.Close()
			<-done

			assert.Equal(t, int32(1), accepted.Load())
		})
	}
}
