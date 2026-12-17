//go:build darwin || windows

package netconfig

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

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

// spoofdpiPACURL matches the PAC URL of a spoofdpi run, with or without the
// query that carries the previous setting (see pacURLWithPrevious). The
// older /proxy.pac path, which had no query, is still recognized.
var spoofdpiPACURL = regexp.MustCompile(
	`^http://127\.0\.0\.1:\d+/(spoofdpi\.pac(\?[A-Za-z0-9%+=&._~-]*)?|proxy\.pac)$`,
)

// A PAC URL of spoofdpi carries in its query the auto proxy setting that it
// replaced, so that the setting can come back even when the run that
// replaced it cannot restore it, such as after a crash, or after another run
// replaced its URL in turn:
//
//	http://127.0.0.1:53157/spoofdpi.pac?enabled=1&prev=http%3A%2F%2Fwpad.example%2Fproxy.pac
//
// prev is the replaced URL, verbatim. The other parameters depend on the
// system: enabled ("1" or "0") on macOS, and type ("expand_sz" for a
// REG_EXPAND_SZ value, none for REG_SZ) on Windows. A URL without prev, such
// as one of an older version, carries no previous setting.
const pacPreviousURLParam = "prev"

// maxPACURLLength bounds a PAC URL that carries a previous setting. It stays
// below INTERNET_MAX_URL_LENGTH (2083), the longest URL that WinINet takes;
// a PAC URL that would be longer is set without the previous setting.
const maxPACURLLength = 2048

// maxPreviousChain bounds how many PAC URLs of spoofdpi, each carrying the
// one it replaced, are looked through to find the setting to restore.
const maxPreviousChain = 4

// pacUnwrapTimeout bounds the time that the probes of one look through a
// chain of PAC URLs take together, as a reset runs while spoofdpi exits, and
// Windows ends a console program about 5 seconds after its window is closed.
// A URL that is not probed in time counts as one whose state is unknown, and
// is kept: a dead one is left for the next start to clean up.
const pacUnwrapTimeout = pacProbeTimeout + time.Second/2

// samePACURL tells whether a and b are the same URL, up to how their queries
// are encoded and the order of their parameters, so that a system that
// stores a PAC URL with its query re-encoded still holds the URL it was
// given. Anything before the query must match exactly. It assumes that a
// system re-encodes no more than the order of the parameters, the case of
// the escapes, and a space as + or %20: a query with : or / unescaped would
// not match spoofdpiPACURL, and no system is known to write one.
func samePACURL(a, b string) bool {
	if a == b {
		return true
	}
	baseA, rawQueryA, _ := strings.Cut(a, "?")
	baseB, rawQueryB, _ := strings.Cut(b, "?")
	if baseA != baseB {
		return false
	}
	queryA, errA := url.ParseQuery(rawQueryA)
	queryB, errB := url.ParseQuery(rawQueryB)
	if errA != nil || errB != nil {
		return false
	}
	return maps.EqualFunc(queryA, queryB, slices.Equal)
}

// pacURLWithPrevious returns pacURL with previousURL, the auto proxy URL it
// replaces, and attrs, the system's parameters, in its query. It fails when
// previousURL may not be carried (see checkPreviousURL), or when the result
// would be longer than maxPACURLLength.
func pacURLWithPrevious(pacURL, previousURL string, attrs url.Values) (string, error) {
	if err := checkPreviousURL(previousURL); err != nil {
		return "", err
	}
	query := url.Values{pacPreviousURLParam: {previousURL}}
	for name, values := range attrs {
		query[name] = values
	}
	withPrevious := pacURL + "?" + query.Encode()
	if len(withPrevious) > maxPACURLLength {
		return "", fmt.Errorf(
			"the PAC URL with the previous URL would be %d characters long, over %d",
			len(withPrevious),
			maxPACURLLength,
		)
	}
	return withPrevious, nil
}

// previousInPACURL returns the previous URL that pacURL, a PAC URL of
// spoofdpi, carries, and its whole query, which holds the system's
// parameters. ok is false when pacURL carries none, or one that
// pacURLWithPrevious would not have written.
func previousInPACURL(pacURL string) (previousURL string, query url.Values, ok bool) {
	_, rawQuery, found := strings.Cut(pacURL, "?")
	if !found || len(pacURL) > maxPACURLLength {
		return "", nil, false
	}
	query, err := url.ParseQuery(rawQuery)
	if err != nil || len(query[pacPreviousURLParam]) != 1 {
		return "", nil, false
	}
	previousURL = query.Get(pacPreviousURLParam)
	if checkPreviousURL(previousURL) != nil {
		return "", nil, false
	}
	return previousURL, query, true
}

// checkPreviousURL checks that s may be carried as a previous URL: valid
// UTF-8 without control characters, with the http, https or file scheme.
// The text is otherwise kept as it is, such as the %VAR% of a REG_EXPAND_SZ
// value, as it only ever goes back into the same setting.
func checkPreviousURL(s string) error {
	if !utf8.ValidString(s) || strings.ContainsFunc(s, unicode.IsControl) {
		return errors.New("the previous URL is not valid UTF-8 without control characters")
	}
	scheme, _, ok := strings.Cut(s, "://")
	if !ok ||
		!slices.Contains([]string{"http", "https", "file"}, strings.ToLower(scheme)) {
		return errors.New("the previous URL has none of the schemes http, https and file")
	}
	return nil
}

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

// probePAC probes a PAC server for the leftover clean-up and the reset. It
// is probePACServer, which unit tests replace so that their decisions do not
// depend on closed ports staying closed.
var probePAC = probePACServer

// probePACServer asks the PAC server at pacURL whether it is a live spoofdpi,
// waiting up to timeout for it. Only a refused connection counts as dead; a
// timeout or any other error leaves the state unknown.
func probePACServer(pacURL string, timeout time.Duration) pacState {
	client := &http.Client{
		Timeout: timeout,
		// The proxy settings of the environment must not route the probe, and
		// the connection is not reused.
		Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Get(pacURL)
	if err != nil {
		if netutil.IsErrno(err, syscall.ECONNREFUSED) {
			return pacState{kind: pacDead}
		}
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			return pacState{
				kind:   pacUnknown,
				reason: fmt.Sprintf("PAC server did not answer within %s", timeout),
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
