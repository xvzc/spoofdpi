package livetest

import (
	"errors"
	"fmt"
	"net"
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

// site is a host and port that a case requests.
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

// target is a site that a case requests, with the protocols it tries.
type target struct {
	site site
	// https is set for HTTPS requests and quic for QUIC checks.
	https, quic bool
}

// The schemes of a --host value; SchemeNone is a value without one.
const (
	SchemeNone  = ""
	SchemeHTTPS = "https"
	SchemeQUIC  = "quic"
)

// parseHosts parses the --host values, in order, into the targets that
// every case requests, and returns the sites given without a scheme, whose
// servers are to be checked for QUIC support. A value without a scheme or
// with https:// gives a target with HTTPS, and one with quic:// a target
// with QUIC. An https:// and a quic:// value of one site make one target
// with both, in the place of the first.
func parseHosts(values []string) (targets []target, bare []site, err error) {
	// given maps the key of each site to its values by scheme.
	given := map[string]HostSchemes{}
	index := map[string]int{}
	for _, v := range values {
		scheme, s, err := parseHost(v)
		if err != nil {
			return nil, nil, fmt.Errorf("--host: %w", err)
		}
		key := s.key()
		schemes := given[key]
		if schemes == nil {
			schemes = HostSchemes{}
			given[key] = schemes
		}
		if err := schemes.Add(scheme, v); err != nil {
			return nil, nil, fmt.Errorf("--host: %w", err)
		}

		i, ok := index[key]
		if !ok {
			i = len(targets)
			index[key] = i
			targets = append(targets, target{site: s})
		}
		switch scheme {
		case SchemeNone:
			targets[i].https = true
			bare = append(bare, s)
		case SchemeHTTPS:
			targets[i].https = true
		case SchemeQUIC:
			targets[i].quic = true
		}
	}
	return targets, bare, nil
}

// HostSchemes maps the schemes of the --host values given for one site
// to those values.
type HostSchemes map[string]string

// Add records v, a --host value of the site with scheme. It fails when
// the site already has a value with that scheme, or when one of v and a
// value the site already has has a scheme and the other has none. Its
// errors do not name the flag: the caller adds it.
func (s HostSchemes) Add(scheme, v string) error {
	if _, ok := s[scheme]; ok {
		return fmt.Errorf("%q is given twice", v)
	}
	for _, other := range []string{SchemeNone, SchemeHTTPS, SchemeQUIC} {
		otherValue, ok := s[other]
		if ok && (other == SchemeNone) != (scheme == SchemeNone) {
			return fmt.Errorf("%q and %q name the same site: "+
				"give it once without a scheme, or as https:// and quic:// values",
				otherValue, v)
		}
	}
	s[scheme] = v
	return nil
}

// CutScheme splits a --host value, [scheme://]rest, into its scheme, in
// lower case and SchemeNone when it has none, and the rest. The scheme,
// in any case, must be https or quic. Its errors do not name the flag:
// the caller adds it.
func CutScheme(v string) (scheme, rest string, err error) {
	before, after, ok := strings.Cut(v, "://")
	if !ok {
		return SchemeNone, v, nil
	}
	scheme = strings.ToLower(before)
	if scheme != SchemeHTTPS && scheme != SchemeQUIC {
		return "", "", fmt.Errorf("%q: the scheme must be https:// or quic://", v)
	}
	return scheme, after, nil
}

// parseHost parses a --host value, [scheme://]host[:port], whose scheme,
// in any case, is https or quic, and returns the scheme in lower case.
// Its errors do not name the flag: the caller adds it.
func parseHost(v string) (scheme string, s site, err error) {
	scheme, rest, err := CutScheme(v)
	if err != nil {
		return "", site{}, err
	}
	host, port, err := SplitHost(rest)
	switch {
	case err != nil && scheme != SchemeNone:
		return "", site{}, fmt.Errorf("%q: %w", v, err)
	case err != nil:
		return "", site{}, err
	}
	return scheme, site{host: host, port: port}, nil
}
