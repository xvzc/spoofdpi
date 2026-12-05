package livetest

import (
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// defaultPort is the port of a --host value that names none.
const defaultPort = 443

// SplitHost splits a --host value, host[:port], into its host, without the
// brackets of an IPv6 address, and its port, 443 when it names none. An
// IPv6 address must be in brackets, as in [::1] or [::1]:8443. A host name
// may have letters, digits, '-', '.', '_' and non-ASCII characters, which
// an internationalized name has. Its errors do not name the flag: the
// caller adds it.
func SplitHost(v string) (host string, port int, err error) {
	switch {
	case v == "":
		return "", 0, errors.New("host is missing")
	case strings.Contains(v, "://"):
		return "", 0, fmt.Errorf("%q: give host[:port], without a scheme", v)
	case strings.ContainsAny(v, "/?#"):
		return "", 0, fmt.Errorf("%q: give host[:port], without a path or query", v)
	case strings.Contains(v, "@"):
		return "", 0, fmt.Errorf("%q: give host[:port], without user info", v)
	case strings.Contains(v, ","):
		return "", 0, fmt.Errorf("%q: give one host per flag", v)
	case strings.ContainsFunc(v, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}):
		return "", 0, fmt.Errorf("%q: not a host", v)
	}

	host = v
	portText, hasPort, bracketed := "", false, false
	if rest, ok := strings.CutPrefix(v, "["); ok {
		inner, after, found := strings.Cut(rest, "]")
		if !found || !strings.Contains(inner, ":") || net.ParseIP(inner) == nil {
			return "", 0, fmt.Errorf("%q: only an IPv6 address goes in brackets", v)
		}
		host, bracketed = inner, true
		portText, hasPort = strings.CutPrefix(after, ":")
		if !hasPort && after != "" {
			return "", 0, fmt.Errorf("%q: not a host", v)
		}
	} else if strings.Count(v, ":") > 1 {
		if net.ParseIP(v) != nil {
			return "", 0, fmt.Errorf("%q: put an IPv6 address in brackets, as in [::1]", v)
		}
		return "", 0, fmt.Errorf("%q: not host[:port]", v)
	} else {
		host, portText, hasPort = strings.Cut(v, ":")
	}

	port = defaultPort
	if hasPort {
		n, err := strconv.Atoi(portText)
		if err != nil || n < 1 || n > 65535 || strings.Trim(portText, "0123456789") != "" {
			return "", 0, fmt.Errorf("%q: the port must be from 1 to 65535", v)
		}
		port = n
	}
	if host == "" {
		return "", 0, fmt.Errorf("%q: host is missing", v)
	}
	if !bracketed && strings.ContainsFunc(host, notHostNameASCII) {
		return "", 0, fmt.Errorf("%q: not a host", v)
	}
	return host, port, nil
}

// notHostNameASCII reports whether r is an ASCII character that a host
// name or an IPv4 address cannot have.
func notHostNameASCII(r rune) bool {
	switch {
	case r >= unicode.MaxASCII+1:
		return false
	case 'a' <= r && r <= 'z', 'A' <= r && r <= 'Z', '0' <= r && r <= '9':
		return false
	}
	return r != '-' && r != '.' && r != '_'
}

// JoinHost returns host and port in the form of a --host value: host, in
// brackets when it is an IPv6 address, then ":port" unless port is 443.
func JoinHost(host string, port int) string {
	if port == defaultPort {
		if strings.Contains(host, ":") {
			return "[" + host + "]"
		}
		return host
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

// site is a host that every case requests.
type site struct {
	// host is the host as given, without the brackets of an IPv6
	// address.
	host string
	port int
}

// String returns the site as the report shows it.
func (s site) String() string { return JoinHost(s.host, s.port) }

// url returns the URL each request for s goes to.
func (s site) url() string { return "https://" + s.String() + "/" }

// key returns what two values naming the same site share.
func (s site) key() string {
	host := strings.ToLower(s.host)
	if ip := net.ParseIP(host); ip != nil {
		host = ip.String()
	}
	return JoinHost(host, s.port)
}

// parseHosts parses the --host values, in order, and rejects a host given
// twice.
func parseHosts(values []string) ([]site, error) {
	sites := make([]site, 0, len(values))
	seen := map[string]bool{}
	for _, v := range values {
		host, port, err := SplitHost(v)
		if err != nil {
			return nil, fmt.Errorf("--host: %w", err)
		}
		s := site{host: host, port: port}
		if seen[s.key()] {
			return nil, fmt.Errorf("--host: %q is given twice", v)
		}
		seen[s.key()] = true
		sites = append(sites, s)
	}
	return sites, nil
}

// matchSites returns the sites of sites that values name, as host[:port]
// values, in the order of values. It rejects a value that names none of
// them and a site named twice. Its errors do not name the flag: the caller
// adds it. The result is not nil, even for no values.
func matchSites(values []string, sites []site) ([]site, error) {
	matched := make([]site, 0, len(values))
	for _, v := range values {
		host, port, err := SplitHost(v)
		if err != nil {
			return nil, err
		}
		key := site{host: host, port: port}.key()
		i := slices.IndexFunc(sites, func(s site) bool { return s.key() == key })
		switch {
		case i < 0:
			return nil, fmt.Errorf("%q is not a --host", v)
		case slices.Contains(matched, sites[i]):
			return nil, fmt.Errorf("%q is given twice", v)
		}
		matched = append(matched, sites[i])
	}
	return matched, nil
}

// parseAdds parses the --add values, in order: the spoofdpi options of each
// case, split on white space, without interpreting quotes.
func parseAdds(values []string) ([][]string, error) {
	argsList := make([][]string, 0, len(values))
	for _, v := range values {
		args := strings.Fields(v)
		if len(args) == 0 {
			return nil, fmt.Errorf("--add %q: give the options of the case", v)
		}
		argsList = append(argsList, args)
	}
	return argsList, nil
}
