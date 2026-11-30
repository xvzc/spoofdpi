package desync

import (
	"context"
	"net"
	"net/netip"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/proto"
)

// writeRecorder is a net.Conn that records what is written to it.
type writeRecorder struct {
	net.Conn
	written []byte
	writes  int
}

func (c *writeRecorder) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP("192.168.1.11"), Port: 50000}
}

func (c *writeRecorder) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP("203.0.113.7"), Port: 443}
}

func (c *writeRecorder) Write(b []byte) (int, error) {
	c.written = append(c.written, b...)
	c.writes++
	return len(b), nil
}

func TestUDPDesyncer_Skip(t *testing.T) {
	w := &udpWriter{}
	d := NewUDPDesyncer(zerolog.Nop(), w, stubHops{}, NewStaticGate(nil, nil))
	conn := udpConn{
		local:  &net.UDPAddr{IP: net.ParseIP("203.0.113.1"), Port: 50000},
		remote: &net.UDPAddr{IP: net.ParseIP("203.0.113.7"), Port: 443},
	}
	opts := &config.UDPOptions{Skip: true, FakePreflight: 2, FakePacket: []byte("quic")}

	n, err := d.Desync(context.Background(), conn, opts, baseConnOpts())

	require.NoError(t, err)
	assert.Zero(t, n)
	assert.Zero(t, w.n)
}

func TestUDPDesyncer_NilReceiver(t *testing.T) {
	var d *UDPDesyncer
	addrs := []netip.Addr{netip.MustParseAddr("203.0.113.7")}
	opts := &config.UDPOptions{FakePreflight: 2, FakePacket: []byte("quic")}

	assert.NotPanics(t, func() { d.PrepareHopTrack(addrs, opts) })
	n, err := d.Desync(context.Background(), nil, opts, baseConnOpts())
	require.NoError(t, err)
	assert.Zero(t, n)
}

func TestTLSDesyncer_NilReceiver(t *testing.T) {
	var d *TLSDesyncer
	addrs := []netip.Addr{netip.MustParseAddr("203.0.113.7")}
	raw := []byte("client hello")
	conn := &writeRecorder{}

	assert.NotPanics(t, func() { d.PrepareHopTrack(addrs, &config.HTTPSOptions{}) })
	n, err := d.Desync(
		context.Background(),
		conn,
		proto.NewFakeTLSMessage(raw),
		&config.HTTPSOptions{},
		baseConnOpts(),
	)
	require.NoError(t, err)
	assert.Equal(t, len(raw), n)
	assert.Equal(t, raw, conn.written)
}

// skipHTTPSOptions returns options that would split, disorder and send fakes
// if Skip did not override them.
func skipHTTPSOptions() *config.HTTPSOptions {
	return &config.HTTPSOptions{
		Skip:          true,
		Disorder:      true,
		FakePreflight: 2,
		FakePacket:    proto.NewFakeTLSMessage([]byte(config.FakeClientHello)),
		SplitMode:     config.HTTPSSplitModeChunk,
		ChunkSize:     3,
	}
}

func TestTLSDesyncer_Skip(t *testing.T) {
	raw := []byte("client hello bytes")

	t.Run("sends the raw message in one write without fakes", func(t *testing.T) {
		w := &recordingWriter{}
		d := NewTLSDesyncer(zerolog.Nop(), w, stubHops{}, nil, nil)
		conn := &writeRecorder{}

		n, err := d.Desync(
			context.Background(),
			conn,
			proto.NewFakeTLSMessage(raw),
			skipHTTPSOptions(),
			baseConnOpts(),
		)

		require.NoError(t, err)
		assert.Equal(t, len(raw), n)
		assert.Equal(t, 1, conn.writes)
		assert.Equal(t, raw, conn.written)
		assert.Empty(t, w.packets)
	})

	t.Run("nil desyncer", func(t *testing.T) {
		var d *TLSDesyncer
		conn := &writeRecorder{}

		n, err := d.Desync(
			context.Background(),
			conn,
			proto.NewFakeTLSMessage(raw),
			skipHTTPSOptions(),
			baseConnOpts(),
		)

		require.NoError(t, err)
		assert.Equal(t, len(raw), n)
		assert.Equal(t, 1, conn.writes)
		assert.Equal(t, raw, conn.written)
	})
}
