package intercept

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/netip"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/desync"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/packetio/inject"
	pktintercept "github.com/xvzc/spoofdpi/internal/packetio/intercept"
	"github.com/xvzc/spoofdpi/internal/proxy"
	"github.com/xvzc/spoofdpi/internal/testutil"
	"golang.org/x/sys/unix"
)

// loopbackMark is the mark of the packets the root test sends itself.
const loopbackMark = 0x30d6

// fixedHops reports 5 hops to every destination, so that fakes go out on
// loopback, where the learned hop count would be 0.
type fixedHops struct{}

func (fixedHops) Register(desync.Proto, []netip.Addr) {}

func (fixedHops) Lookup(desync.Proto, net.IP) desync.HopEstimate {
	return desync.HopEstimate{Hops: 5, Source: desync.HopSourceLearned}
}

// countingWriter counts the fakes it sends through senders.
type countingWriter struct {
	senders inject.Senders
	sent    atomic.Int32
}

func (w *countingWriter) WriteTCP(seg inject.TCPSegment) error {
	w.sent.Add(1)
	return w.senders.WriteTCP(seg)
}

// selfSigned returns a certificate for example.com, signed by itself.
func selfSigned(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example.com"},
		DNSNames:     []string{"example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// listenTLS serves TLS on 127.0.0.2, so that the server's packets to a
// client on 127.0.0.1 come from another address than they go to, and
// echoes what it reads. It returns the port, and the channel that gets the
// TCP connection of the first handshake that completes.
func listenTLS(t *testing.T) (uint16, <-chan *net.TCPConn) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.2:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	cfg := &tls.Config{Certificates: []tls.Certificate{selfSigned(t)}}
	handshaken := make(chan *net.TCPConn, 1)
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				c := tls.Server(raw, cfg)
				defer func() { _ = c.Close() }()
				if c.Handshake() != nil {
					return
				}
				select {
				case handshaken <- raw.(*net.TCPConn):
				default:
				}
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return uint16(ln.Addr().(*net.TCPAddr).Port), handshaken
}

// tcpInfo returns the TCP_INFO of c.
func tcpInfo(t *testing.T, c *net.TCPConn) *unix.TCPInfo {
	t.Helper()
	rc, err := c.SyscallConn()
	require.NoError(t, err)
	var info *unix.TCPInfo
	var infoErr error
	require.NoError(t, rc.Control(func(fd uintptr) {
		info, infoErr = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
	}))
	require.NoError(t, infoErr)
	return info
}

// loopbackDialer dials from 127.0.0.1 with an MSS of 536, so that the
// Client Hello takes several segments.
func loopbackDialer() *net.Dialer {
	return &net.Dialer{
		LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)},
		Timeout:   5 * time.Second,
		Control: func(_, _ string, rc syscall.RawConn) error {
			var err error
			ctlErr := rc.Control(func(fd uintptr) {
				err = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_MAXSEG, 536)
			})
			return errors.Join(ctlErr, err)
		},
	}
}

// flowOf returns the flow of the connection c, or nil.
func flowOf(p *Proxy, c net.Conn) *flow {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.flows[flowKey(
		c.LocalAddr().(*net.TCPAddr).AddrPort(),
		c.RemoteAddr().(*net.TCPAddr).AddrPort(),
	)]
}

// A TLS handshake through a real Interceptor completes with split,
// disorder and fakes: the server gets the Client Hello from the packets
// the Proxy builds.
func TestProxy_Loopback_RequireRoot(t *testing.T) {
	testutil.RequireRoot(t)

	sender, err := inject.Open(netutil.FamilyV4, inject.Options{
		Control: pktintercept.SenderControl(loopbackMark),
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = sender.Close() })
	senders := inject.Senders{V4: sender}

	port, handshaken := listenTLS(t)
	cfg := config.DefaultConfig().RuntimeConfig
	cfg.Desync.TLSSplit = config.TLSSplit{
		Mode:       config.TLSSplitChunk,
		ChunkSizes: []int{100},
	}
	cfg.Desync.TLSSplitDisorder = true
	cfg.Desync.TLSFakePreflight = 1
	// Loopback has no router to stop a low TTL: fakes far behind the
	// window are dropped by the server as old data instead.
	cfg.Desync.TLSFakeSeqOffset = -1 << 20
	policy, err := proxy.NewPolicy(&cfg, config.RuleSets{}, nil)
	require.NoError(t, err)
	fakes := &countingWriter{senders: senders}
	cursors := desync.NewTCPFlowCursorStore(time.Second)
	desyncer := desync.NewTLSDesyncer(zerolog.Nop(), fakes, fixedHops{}, cursors, nil)
	q := pktintercept.New(pktintercept.Options{
		Port:     port,
		QueueNum: pktintercept.DefaultQueueNum,
		Mark:     loopbackMark,
		Loopback: true,
		Logger:   zerolog.Nop(),
	})
	p := NewProxy(zerolog.Nop(), q, desyncer, policy, senders, cursors)

	ctx, cancel := context.WithCancel(context.Background())
	require.NoError(t, p.Start(ctx))
	t.Cleanup(func() {
		cancel()
		assert.NoError(t, p.Wait())
	})

	// The queue lets packets pass until the run starts: once it has, the
	// SYN of a connection makes a flow before the connection is set up.
	require.Eventually(t, func() bool {
		c, err := loopbackDialer().Dial("tcp4", serverAddr(port))
		if err != nil {
			return false
		}
		defer func() { _ = c.Close() }()
		return flowOf(p, c) != nil
	}, 5*time.Second, 50*time.Millisecond, "the run starts")

	raw, err := loopbackDialer().Dial("tcp4", serverAddr(port))
	require.NoError(t, err)
	t.Cleanup(func() { _ = raw.Close() })
	require.NoError(t, raw.SetDeadline(time.Now().Add(10*time.Second)))
	c := tls.Client(raw, &tls.Config{ServerName: "example.com", InsecureSkipVerify: true})
	require.NoError(t, c.Handshake())
	_, err = c.Write([]byte("ping"))
	require.NoError(t, err)
	buf := make([]byte, 4)
	_, err = io.ReadFull(c, buf)
	require.NoError(t, err)
	assert.Equal(t, "ping", string(buf))

	f := flowOf(p, raw)
	require.NotNil(t, f)
	p.mu.Lock()
	assert.Equal(t, stateDone, f.state, "the hello was sent desynchronized")
	assert.Greater(t, len(f.buf), f.mss, "the hello took several segments")
	p.mu.Unlock()
	assert.Equal(t, uint64(1), p.StartedConns())
	assert.Positive(t, fakes.sent.Load(), "fakes were sent")

	// The handshake would complete even if the server rejected every packet
	// the Proxy builds: the kernel sends the hello again, and the Proxy lets
	// it pass in the end. Only the Proxy's pieces arrive out of order, as
	// disorder sends the first piece after the others, while the kernel
	// sends and resends its own segments in order: out-of-order packets at
	// the server (tcpi_rcv_ooopack, Linux 5.4 and later) show that the
	// server took them. The client's retransmissions, the number of
	// redesyncs and the time the handshake takes do not tell: on loopback,
	// a tail loss probe of the kernel can fire within milliseconds whether
	// or not the pieces got through.
	var server *net.TCPConn
	select {
	case server = <-handshaken:
	case <-time.After(5 * time.Second):
		require.Fail(t, "the server completed no handshake")
	}
	assert.Positive(t, tcpInfo(t, server).Rcv_ooopack,
		"the server took the pieces the Proxy sent out of order")
}

// serverAddr returns the address of the server listenTLS serves on port.
func serverAddr(port uint16) string {
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 2}), port).String()
}
