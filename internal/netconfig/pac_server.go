//go:build darwin || windows

package netconfig

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/xvzc/spoofdpi/internal/netutil"
)

// pacFileContent returns the PAC file that routes traffic through
// pacDirective (e.g. "PROXY 127.0.0.1:8080"), falling back to a direct
// connection.
func pacFileContent(pacDirective string) string {
	return fmt.Sprintf(
		pacMarkerComment+"\nfunction FindProxyForURL(url, host) {\n    return \"%s; DIRECT\";\n}",
		pacDirective,
	)
}

func runPACServer(content string) (string, *http.Server, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}

	mux := http.NewServeMux()
	servePAC := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/x-ns-proxy-autoconfig")
		w.Header().Set(pacMarkerHeader, pacMarkerValue)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(content))
	}
	mux.HandleFunc("/spoofdpi.pac", servePAC)
	// Older versions served /proxy.pac, which a crashed old run may still
	// point at.
	mux.HandleFunc("/proxy.pac", servePAC)

	server := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	go func() {
		_ = server.Serve(listener)
	}()

	addr := listener.Addr().(*net.TCPAddr)
	url := fmt.Sprintf("http://127.0.0.1:%d/spoofdpi.pac", addr.Port)

	return url, server, nil
}

// The PAC server marks its responses so that a later run can tell a live
// spoofdpi instance from another server on the same port.
const (
	pacMarkerHeader  = "X-Spoofdpi"
	pacMarkerValue   = "pac"
	pacMarkerComment = "// spoofdpi"
)

// spoofdpiPACURL matches the PAC URL of a spoofdpi run. The older
// /proxy.pac path is still recognized.
var spoofdpiPACURL = regexp.MustCompile(
	`^http://127\.0\.0\.1:\d+/(spoofdpi|proxy)\.pac$`,
)

type pacKind int

const (
	// pacDead: the connection was refused, so no server listens there.
	pacDead pacKind = iota
	// pacLive: a spoofdpi PAC server answered.
	pacLive
	// pacUnknown: something else answered, or the state is unclear.
	pacUnknown
)

type pacState struct {
	kind pacKind
	// reason tells why the state is pacUnknown.
	reason string
}

const pacProbeBodyLimit = 512

// probePAC asks the PAC server at url whether it is a live spoofdpi. Only a
// refused connection counts as dead; a timeout or any other error leaves the
// state unknown.
func probePAC(url string) pacState {
	client := &http.Client{
		Timeout: pacProbeTimeout,
		// The proxy settings of the environment must not route the probe, and
		// the connection is not reused.
		Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Get(url)
	if err != nil {
		if netutil.IsErrno(err, syscall.ECONNREFUSED) {
			return pacState{kind: pacDead}
		}
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			return pacState{
				kind:   pacUnknown,
				reason: fmt.Sprintf("PAC server did not answer within %s", pacProbeTimeout),
			}
		}
		return pacState{
			kind:   pacUnknown,
			reason: "PAC server not reachable: " + err.Error(),
		}
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return pacState{
			kind:   pacUnknown,
			reason: "port answered by a non-spoofdpi server: " + resp.Status,
		}
	}
	if resp.Header.Get(pacMarkerHeader) == pacMarkerValue {
		return pacState{kind: pacLive}
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, pacProbeBodyLimit))
	if strings.HasPrefix(string(body), pacMarkerComment) {
		return pacState{kind: pacLive}
	}
	return pacState{
		kind: pacUnknown,
		reason: "answered without the spoofdpi marker " +
			"(possibly an older spoofdpi still running)",
	}
}
