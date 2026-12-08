package http

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/proto"
)

// A CONNECT whose first record is a TLS record other than a ClientHello, or a
// malformed ClientHello, is relayed as it is, and the tunnel carries data both
// ways after it.
func TestHTTPSHandler_Handle_UnusableClientHelloFirstRecord(t *testing.T) {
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
		{
			name:   "malformed client hello",
			record: []byte{0x16, 0x03, 0x01, 0x00, 0x01, 0x01},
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
				baseWithFamily(bothFamilies),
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

// A first record that is not a usable ClientHello is relayed as it is, never
// desynchronized, even when the split mode needs no SNI: the default
// tls settings split in chunks, and the upstream still gets the bytes whole.
// A malformed ClientHello is logged at warn level, a record that is not a
// ClientHello at debug level.
func TestHTTPSHandler_Handle_UnusableClientHelloIsNotDesynced(t *testing.T) {
	hello := clientHelloRecord(t)
	const prefixLen = 100 // cuts the extensions short
	malformed := append([]byte{}, hello[:proto.TLSHeaderLen+prefixLen]...)
	malformed[3], malformed[4] = 0, prefixLen
	notHello := append([]byte{}, malformed...)
	notHello[0] = byte(proto.TLSApplicationData)

	tcs := []struct {
		name  string
		first []byte
		level string
	}{
		{name: "malformed client hello", first: malformed, level: "warn"},
		{name: "not a client hello", first: notHello, level: "debug"},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			echo, _ := startTCPEcho(t)
			base := baseWithFamily(bothFamilies)
			base.Desync.TLSSplit = config.TLSSplit{
				Mode:       config.TLSSplitChunk,
				ChunkSizes: []int{5},
			}
			var logs bytes.Buffer
			p := newTestProxy(
				t,
				zerolog.New(zerolog.SyncWriter(&logs)).Level(zerolog.DebugLevel),
				&fakeResolver{},
				config.RuleSets{},
				base,
				net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1},
			)

			client, done := runConn(t, p)
			br := bufio.NewReader(client)
			_, err := client.Write([]byte(connectRequest(echo.IP.String(), echo.Port)))
			require.NoError(t, err)
			assert.Equal(t, "200 Connection Established", readStatus(t, br))

			_, err = client.Write(tc.first)
			require.NoError(t, err)
			got := make([]byte, len(tc.first))
			_, err = io.ReadFull(br, got)
			require.NoError(t, err)
			assert.Equal(t, tc.first, got)
			_ = client.Close()
			<-done

			out := logs.String()
			var levels []string
			for _, line := range strings.Split(out, "\n") {
				if strings.Contains(line, "not a usable client hello. fallback to pure tcp") {
					var entry struct{ Level string }
					require.NoError(t, json.Unmarshal([]byte(line), &entry))
					levels = append(levels, entry.Level)
				}
			}
			assert.Equal(t, []string{tc.level}, levels, "the fallback is logged once")
			assert.NotContains(t, out, "client hello received", "the desyncer is not reached")
			assert.NotContains(t, out, "sent client hello")
		})
	}
}
