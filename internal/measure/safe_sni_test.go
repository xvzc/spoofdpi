package measure

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"regexp"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newCert returns a certificate for dnsName, signed by parent (self-signed
// when parent is nil), with the pool of the root that verifies it.
func newCert(
	t *testing.T,
	dnsName string,
	parent *tls.Certificate,
) (cert tls.Certificate, leaf *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: dnsName},
		DNSNames:              []string{dnsName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  parent == nil,
	}
	signer, signerKey := tmpl, any(key)
	if parent != nil {
		signer, err = x509.ParseCertificate(parent.Certificate[0])
		require.NoError(t, err)
		signerKey = parent.PrivateKey
	}
	der, err := x509.CreateCertificate(
		rand.Reader,
		tmpl,
		signer,
		&key.PublicKey,
		signerKey,
	)
	require.NoError(t, err)
	leaf, err = x509.ParseCertificate(der)
	require.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, leaf
}

// tlsListener serves cert on a loopback listener and returns its address.
func tlsListener(t *testing.T, cert tls.Certificate) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				_ = conn.(*tls.Conn).Handshake()
			}()
		}
	}()
	return ln.Addr().String()
}

// dialMap dials the address a name maps to; a name that maps to "hang"
// waits for ctx, and any other name is refused.
func dialMap(addrs map[string]string) func(context.Context, string) (net.Conn, error) {
	return func(ctx context.Context, name string) (net.Conn, error) {
		addr, ok := addrs[name]
		if !ok {
			return nil, &net.OpError{Op: "dial", Err: assert.AnError}
		}
		if addr == "hang" {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	}
}

// dialCounter counts the attempts a dial function starts and the ones that
// have ended: a dial that failed, or a connection that was closed.
type dialCounter struct{ started, ended atomic.Int32 }

type countedConn struct {
	net.Conn
	once sync.Once
	a    *dialCounter
}

func (c *countedConn) Close() error {
	c.once.Do(func() { c.a.ended.Add(1) })
	return c.Conn.Close()
}

// track wraps dial to count its attempts.
func (a *dialCounter) track(
	dial func(context.Context, string) (net.Conn, error),
) func(context.Context, string) (net.Conn, error) {
	return func(ctx context.Context, name string) (net.Conn, error) {
		a.started.Add(1)
		conn, err := dial(ctx, name)
		if err != nil {
			a.ended.Add(1)
			return nil, err
		}
		return &countedConn{Conn: conn, a: a}, nil
	}
}

// requireAllEnded fails unless every attempt has ended, with no wait: the
// search must not return before its goroutines are done.
func (a *dialCounter) requireAllEnded(t *testing.T, want int) {
	t.Helper()
	assert.Equal(t, int32(want), a.started.Load(), "attempts started")
	assert.Equal(t, a.started.Load(), a.ended.Load(), "attempts ended")
}

func TestFindSafeSNI(t *testing.T) {
	root, rootLeaf := newCert(t, "root.test", nil)
	roots := x509.NewCertPool()
	roots.AddCert(rootLeaf)
	good, _ := newCert(t, "good.test", &root)
	wrong, _ := newCert(t, "other.test", &root)
	selfSigned, _ := newCert(t, "block.test", nil)

	goodAddr := tlsListener(t, good)
	wrongAddr := tlsListener(t, wrong)
	selfAddr := tlsListener(t, selfSigned)

	// A server that accepts and never answers, so a handshake stalls.
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = silent.Close() })
	go func() {
		for {
			conn, err := silent.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = conn.Close() })
		}
	}()
	silentAddr := silent.Addr().String()

	// search runs findSafeSNI over addrs and checks that, on return, every
	// attempt it started has ended.
	search := func(
		ctx context.Context,
		names []string,
		timeout time.Duration,
		addrs map[string]string,
	) (string, error) {
		var at dialCounter
		got, err := findSafeSNI(ctx, names, timeout, at.track(dialMap(addrs)), roots)
		at.requireAllEnded(t, len(names))
		return got, err
	}

	t.Run("a verified name beats block pages", func(t *testing.T) {
		got, err := search(
			context.Background(),
			[]string{"block.test", "wrong.test", "good.test"},
			3*time.Second,
			map[string]string{
				"good.test":  goodAddr,
				"wrong.test": wrongAddr, // verifies for other.test only
				"block.test": selfAddr,  // self-signed
			},
		)
		require.NoError(t, err)
		assert.Equal(t, "good.test", got)
	})

	t.Run("none verifies", func(t *testing.T) {
		_, err := search(
			context.Background(),
			[]string{"block.test", "wrong.test", "refused.test"},
			3*time.Second,
			map[string]string{"wrong.test": wrongAddr, "block.test": selfAddr},
		)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "none of 3 names verified within 3s")
		assert.ErrorIs(t, err, context.DeadlineExceeded)
	})

	t.Run("a hanging dial is abandoned", func(t *testing.T) {
		start := time.Now()
		got, err := search(
			context.Background(),
			[]string{"hang.test", "good.test"},
			10*time.Second,
			map[string]string{"good.test": goodAddr, "hang.test": "hang"},
		)
		require.NoError(t, err)
		assert.Equal(t, "good.test", got)
		assert.Less(t, time.Since(start), 3*time.Second)
	})

	t.Run("the timeout ends a hang", func(t *testing.T) {
		start := time.Now()
		_, err := search(
			context.Background(), []string{"hang.test"},
			100*time.Millisecond, map[string]string{"hang.test": "hang"},
		)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "100ms")
		assert.ErrorIs(t, err, context.DeadlineExceeded)
		assert.Less(t, time.Since(start), 2*time.Second)
	})

	t.Run("the timeout cancels a stalled handshake", func(t *testing.T) {
		start := time.Now()
		_, err := search(
			context.Background(), []string{"silent.test"},
			100*time.Millisecond, map[string]string{"silent.test": silentAddr},
		)
		require.Error(t, err)
		assert.ErrorIs(t, err, context.DeadlineExceeded)
		assert.Less(t, time.Since(start), 2*time.Second)
	})

	t.Run("a cancelled context returns its error", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(50*time.Millisecond, cancel)
		start := time.Now()
		_, err := search(
			ctx, []string{"hang.test"}, 10*time.Second,
			map[string]string{"hang.test": "hang"},
		)
		assert.ErrorIs(t, err, context.Canceled)
		assert.Less(t, time.Since(start), 2*time.Second)
	})

	t.Run("an expired parent deadline returns its error", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		start := time.Now()
		_, err := search(
			ctx, []string{"hang.test"}, 10*time.Second,
			map[string]string{"hang.test": "hang"},
		)
		require.Error(t, err)
		assert.ErrorIs(t, err, context.DeadlineExceeded)
		assert.NotContains(
			t,
			err.Error(),
			"none of",
			"the parent's error, not the search's",
		)
		assert.Less(t, time.Since(start), 2*time.Second)
	})
}

// The config package's host name check is unexported and measure may not
// import config, so the candidates are held to the same rule here: labels of
// 1 to 63 letters, digits and hyphens, not starting or ending with a hyphen.
func TestSafeSNICandidates(t *testing.T) {
	label := regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
	seen := map[string]bool{}
	for _, name := range SafeSNICandidates {
		assert.False(t, seen[name], "duplicate %s", name)
		seen[name] = true
		assert.LessOrEqual(t, len(name), 253, name)
		assert.Nil(t, net.ParseIP(name), "%s is an IP", name)
		start := 0
		for i := 0; i <= len(name); i++ {
			if i == len(name) || name[i] == '.' {
				assert.True(t, label.MatchString(name[start:i]), "%s: bad label", name)
				start = i + 1
			}
		}
	}
	assert.NotContains(t, SafeSNICandidates, FallbackSafeSNI)
}
