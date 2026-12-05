package measure

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"time"
)

// FallbackSafeSNI is the safe-sni used when no candidate verifies.
const FallbackSafeSNI = "www.google.com"

// SafeSNICandidates are well-known names a DPI is unlikely to block.
var SafeSNICandidates = []string{
	"www.microsoft.com", "www.apple.com", "www.icloud.com", "www.bing.com",
	"login.microsoftonline.com", "www.office.com", "www.amazon.com", "aws.amazon.com",
	"www.akamai.com", "www.samsung.com", "www.intel.com", "www.amd.com",
	"www.nvidia.com", "www.qualcomm.com", "www.oracle.com", "www.ibm.com",
	"www.cisco.com", "www.hp.com", "www.dell.com", "www.lenovo.com",
	"www.sony.com", "www.adobe.com", "www.siemens.com", "www.visa.com",
	"www.mastercard.com", "www.mozilla.org", "www.w3.org", "www.ietf.org",
	"www.iana.org", "www.python.org",
}

// SafeSNITimeout bounds the whole search.
const SafeSNITimeout = 5 * time.Second

// FindSafeSNI connects to every name in names at once, on port 443,
// resolving it with the system resolver, and does a TLS handshake for it
// that verifies the certificate with the system roots. It returns the first
// name whose handshake verifies and cancels the others. It fails when none
// verifies within timeout or when ctx ends.
func FindSafeSNI(
	ctx context.Context,
	names []string,
	timeout time.Duration,
) (string, error) {
	dialer := &net.Dialer{}
	dial := func(ctx context.Context, name string) (net.Conn, error) {
		return dialer.DialContext(ctx, "tcp", net.JoinHostPort(name, "443"))
	}
	return findSafeSNI(ctx, names, timeout, dial, nil)
}

// findSafeSNI is FindSafeSNI with the dial of a name and the roots that
// verify the certificates passed in. nil roots mean the system's.
func findSafeSNI(
	ctx context.Context,
	names []string,
	timeout time.Duration,
	dial func(ctx context.Context, name string) (net.Conn, error),
	roots *x509.CertPool,
) (string, error) {
	parent := ctx
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()

	// Buffered for every name, so no goroutine blocks on its report.
	type result struct {
		name string
		ok   bool
	}
	results := make(chan result, len(names))
	for _, name := range names {
		go func() {
			results <- result{name, verifies(ctx, name, dial, roots)}
		}()
	}

	// Every goroutine ends once ctx is done: the dial and the handshake
	// both honor it. Cancel and drain them before returning.
	received := 0
	defer func() {
		cancel()
		for ; received < len(names); received++ {
			<-results
		}
	}()

	for received < len(names) {
		r := <-results
		received++
		if r.ok {
			return r.name, nil
		}
		if ctx.Err() != nil {
			break
		}
	}
	if err := parent.Err(); err != nil {
		return "", err
	}
	return "", fmt.Errorf(
		"none of %d names verified within %s: %w",
		len(names), timeout, context.DeadlineExceeded,
	)
}

// verifies reports whether a TLS handshake for name over a connection from
// dial succeeds, with the certificate verified against roots.
func verifies(
	ctx context.Context,
	name string,
	dial func(ctx context.Context, name string) (net.Conn, error),
	roots *x509.CertPool,
) bool {
	conn, err := dial(ctx, name)
	if err != nil {
		return false
	}
	defer func() { _ = conn.Close() }()
	client := tls.Client(conn, &tls.Config{
		ServerName: name,
		RootCAs:    roots,
		MinVersion: tls.VersionTLS12,
	})
	return client.HandshakeContext(ctx) == nil
}
