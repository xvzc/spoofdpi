package proxy

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestServeTCP_HandlesConnectionsUntilCancelled(t *testing.T) {
	ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)

	var logs bytes.Buffer
	var conns ConnTracker
	handled := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	returned := make(chan struct{})
	go func() {
		defer close(returned)
		ServeTCP(ctx, zerolog.New(zerolog.SyncWriter(&logs)), ln, &conns,
			func(_ context.Context, conn net.Conn) {
				defer func() { _ = conn.Close() }()
				close(handled)
			})
	}()

	client, err := net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	defer func() { _ = client.Close() }()
	select {
	case <-handled:
	case <-time.After(5 * time.Second):
		t.Fatal("handle was not run for the accepted connection")
	}

	cancel()
	select {
	case <-returned:
	case <-time.After(5 * time.Second):
		t.Fatal("ServeTCP did not return after ctx was cancelled")
	}

	_, err = net.DialTimeout("tcp", ln.Addr().String(), time.Second)
	assert.Error(t, err, "the listener is closed once ServeTCP returns")
	assert.Empty(t, logs.String())
}
