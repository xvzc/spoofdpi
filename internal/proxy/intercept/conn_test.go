package intercept

import (
	"net"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/packetio/inject"
	"github.com/xvzc/spoofdpi/internal/packetio/inject/injecttest"
)

// newTestConn returns the flowConn of a test flow whose packets carry at
// most mss bytes, sent through sender.
func newTestConn(sender *injecttest.Sender, mss int) *flowConn {
	f := &flow{
		src:      testSrc,
		dst:      testDst,
		isn:      testISN,
		tmpl:     data(testSrc, testDst, 0, nil).TCP,
		hopLimit: testHopLimit,
		mss:      mss,
	}
	return newFlowConn(inject.Senders{V4: sender}, f)
}

func TestFlowConn_Write(t *testing.T) {
	t.Run("cut to the mss at consecutive sequence numbers", func(t *testing.T) {
		sender := &injecttest.Sender{}
		c := newTestConn(sender, 4)
		n, err := c.Write([]byte("abcdefghij"))
		require.NoError(t, err)
		assert.Equal(t, 10, n)
		n, err = c.Write([]byte("k"))
		require.NoError(t, err)
		assert.Equal(t, 1, n)

		sent := sender.Packets()
		assert.Equal(t,
			[][]byte{[]byte("abcd"), []byte("efgh"), []byte("ij"), []byte("k")},
			payloads(t, sent))
		seq := testISN
		for _, p := range sent {
			assert.Equal(t, testHopLimit, p.HopLimit)
			tcp := decodeTCP(t, p)
			assert.Equal(t, seq, tcp.Seq)
			seq += uint32(len(tcp.Payload))
			assert.Equal(t, testAck, tcp.Ack)
			assert.Equal(t, testWindow, tcp.Window)
			assert.Equal(t, testTCPOptions(), tcp.Options)
		}
		assert.Zero(t, c.tmpl.Seq, "the template is not modified")
	})

	t.Run("every packet pushed", func(t *testing.T) {
		sender := &injecttest.Sender{}
		c := newTestConn(sender, 4)
		c.tmpl.PSH = false
		_, err := c.Write([]byte("abcdefghij"))
		require.NoError(t, err)

		sent := sender.Packets()
		require.Len(t, sent, 3)
		for _, p := range sent {
			tcp := decodeTCP(t, p)
			assert.True(t, tcp.PSH)
			assert.True(t, tcp.ACK)
		}
		assert.False(t, c.tmpl.PSH, "the template is not modified")
	})

	t.Run("a failed send", func(t *testing.T) {
		sender := &injecttest.Sender{}
		c := newTestConn(sender, 4)
		sender.SetErr(syscall.EPERM)
		n, err := c.Write([]byte("abcdef"))
		assert.ErrorIs(t, err, syscall.EPERM)
		assert.Zero(t, n)
	})
}

// Delayed writes are held until flush, which sends them the last first,
// after the writes that were not delayed.
func TestFlowConn_DelayWrites(t *testing.T) {
	sender := &injecttest.Sender{}
	c := newTestConn(sender, 2)
	write := func(s string) {
		_, err := c.Write([]byte(s))
		require.NoError(t, err)
	}
	write("ab")
	require.NoError(t, c.DelayWrites(true))
	write("cdef")
	require.NoError(t, c.DelayWrites(false))
	write("gh")
	assert.Equal(t, [][]byte{[]byte("ab"), []byte("gh")}, payloads(t, sender.Packets()))

	require.NoError(t, c.flush())
	sent := sender.Packets()
	assert.Equal(t,
		[][]byte{[]byte("ab"), []byte("gh"), []byte("ef"), []byte("cd")},
		payloads(t, sent))
	assert.Equal(t, testISN+4, decodeTCP(t, sent[2]).Seq)
	assert.Equal(t, testISN+2, decodeTCP(t, sent[3]).Seq)
	assert.True(t, decodeTCP(t, sent[2]).PSH, "held packets are pushed too")
	assert.True(t, decodeTCP(t, sent[3]).PSH, "held packets are pushed too")

	require.NoError(t, c.flush())
	assert.Len(t, sender.Packets(), 4, "a flush sends the held packets once")
}

func TestFlowConn_Addr(t *testing.T) {
	c := newTestConn(&injecttest.Sender{}, 1)
	local, ok := c.LocalAddr().(*net.TCPAddr)
	require.True(t, ok)
	assert.Equal(t, testSrc, local.AddrPort())
	remote, ok := c.RemoteAddr().(*net.TCPAddr)
	require.True(t, ok)
	assert.Equal(t, testDst, remote.AddrPort())
	assert.Equal(t, 1, c.MSS())
}
