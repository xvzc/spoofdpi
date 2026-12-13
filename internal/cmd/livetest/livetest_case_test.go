package livetest

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSplitHost(t *testing.T) {
	tcs := []struct {
		in   string
		host string
		port int
	}{
		{in: "example.org", host: "example.org", port: 443},
		{in: "Example.ORG", host: "Example.ORG", port: 443},
		{in: "example.org:8443", host: "example.org", port: 8443},
		{in: "example.org:443", host: "example.org", port: 443},
		{in: "a.test:1", host: "a.test", port: 1},
		{in: "a.test:65535", host: "a.test", port: 65535},
		{in: "192.0.2.1", host: "192.0.2.1", port: 443},
		{in: "192.0.2.1:80", host: "192.0.2.1", port: 80},
		{in: "[::1]", host: "::1", port: 443},
		{in: "[::1]:8443", host: "::1", port: 8443},
		{in: "[2001:DB8::1]:443", host: "2001:DB8::1", port: 443},
		{in: "[::ffff:192.0.2.1]", host: "::ffff:192.0.2.1", port: 443},
		{in: "under_score.test", host: "under_score.test", port: 443},
		{in: "bücher.example:8443", host: "bücher.example", port: 8443},
	}
	for _, tc := range tcs {
		t.Run(tc.in, func(t *testing.T) {
			host, port, err := SplitHost(tc.in)
			require.NoError(t, err)
			assert.Equal(t, tc.host, host)
			assert.Equal(t, tc.port, port)
		})
	}
}

func TestSplitHost_Errors(t *testing.T) {
	tcs := []struct {
		in      string
		wantErr string
	}{
		{in: "", wantErr: "host is missing"},
		{
			in:      "https://a.test",
			wantErr: `"https://a.test": give host[:port], without a scheme`,
		},
		{in: "quic://a.test:443", wantErr: "without a scheme"},
		{in: "a.test/", wantErr: `"a.test/": give host[:port], without a path or query`},
		{in: "a.test/x", wantErr: "without a path or query"},
		{in: "a.test?q=1", wantErr: "without a path or query"},
		{in: "a.test#x", wantErr: "without a path or query"},
		{in: "u@a.test", wantErr: `"u@a.test": give host[:port], without user info`},
		{in: "a test", wantErr: `"a test": not a host`},
		{in: "a.test\n", wantErr: "not a host"},
		{in: ":443", wantErr: `":443": host is missing`},
		{in: "a.test:", wantErr: `"a.test:": the port must be from 1 to 65535`},
		{in: "a.test:0", wantErr: "the port must be from 1 to 65535"},
		{in: "a.test:65536", wantErr: "the port must be from 1 to 65535"},
		{in: "a.test:x", wantErr: "the port must be from 1 to 65535"},
		{in: "a.test:+5", wantErr: "the port must be from 1 to 65535"},
		{in: "a.test:-5", wantErr: "the port must be from 1 to 65535"},
		{in: "a.test,b.test", wantErr: `"a.test,b.test": give one host per flag`},
		{in: "a.test]", wantErr: `"a.test]": not a host`},
		{in: "a.test%en0", wantErr: `"a.test%en0": not a host`},
		{in: `a\test`, wantErr: `"a\\test": not a host`},
		{in: "a*.test:8443", wantErr: `"a*.test:8443": not a host`},
		{in: "[::1%en0]", wantErr: "only an IPv6 address goes in brackets"},
		{in: "fe80::1%en0", wantErr: `"fe80::1%en0": not host[:port]`},
		{in: "a.test:443:1", wantErr: `"a.test:443:1": not host[:port]`},
		{in: "::1", wantErr: `"::1": put an IPv6 address in brackets, as in [::1]`},
		{in: "2001:db8::1:443", wantErr: "put an IPv6 address in brackets"},
		{in: "[a.test]", wantErr: `"[a.test]": only an IPv6 address goes in brackets`},
		{in: "[192.0.2.1]", wantErr: "only an IPv6 address goes in brackets"},
		{in: "[]", wantErr: "only an IPv6 address goes in brackets"},
		{in: "[::1", wantErr: "only an IPv6 address goes in brackets"},
		{in: "[::1]x", wantErr: `"[::1]x": not a host`},
		{in: "[::1]:", wantErr: "the port must be from 1 to 65535"},
		{in: "[::1]:70000", wantErr: "the port must be from 1 to 65535"},
	}
	for _, tc := range tcs {
		t.Run(tc.in, func(t *testing.T) {
			_, _, err := SplitHost(tc.in)
			assert.ErrorContains(t, err, tc.wantErr)
		})
	}
}

func TestJoinHost(t *testing.T) {
	assert.Equal(t, "a.test", JoinHost("a.test", 443))
	assert.Equal(t, "a.test:8443", JoinHost("a.test", 8443))
	assert.Equal(t, "[::1]", JoinHost("::1", 443))
	assert.Equal(t, "[::1]:8443", JoinHost("::1", 8443))
}

func TestSite(t *testing.T) {
	assert.Equal(t, "https://a.test/", site{host: "a.test", port: 443}.url())
	assert.Equal(t, "https://A.test:8443/", site{host: "A.test", port: 8443}.url())
	assert.Equal(t, "https://[::1]/", site{host: "::1", port: 443}.url())
	assert.Equal(t, "A.test:8443", site{host: "A.test", port: 8443}.String(),
		"the host as given")
}

func TestParseHosts(t *testing.T) {
	tcs := []struct {
		name    string
		values  []string
		targets []target
		bare    []site
	}{
		{
			name:    "bare host, default port",
			values:  []string{"a.test"},
			targets: []target{{site: at("a.test"), https: true}},
			bare:    []site{at("a.test")},
		},
		{
			name:    "https only",
			values:  []string{"https://a.test:8443"},
			targets: []target{{site: site{host: "a.test", port: 8443}, https: true}},
		},
		{
			name:    "quic only",
			values:  []string{"quic://a.test"},
			targets: []target{{site: at("a.test"), quic: true}},
		},
		{
			name:   "upper-case schemes",
			values: []string{"HTTPS://a.test", "QUIC://b.test", "Quic://c.test"},
			targets: []target{
				{site: at("a.test"), https: true},
				{site: at("b.test"), quic: true},
				{site: at("c.test"), quic: true},
			},
		},
		{
			name:    "quic ipv6 with port",
			values:  []string{"quic://[2001:db8::1]:8443"},
			targets: []target{{site: site{host: "2001:db8::1", port: 8443}, quic: true}},
		},
		{
			name:   "https and quic of one site merge in the place of the first",
			values: []string{"quic://a.test", "b.test", "https://A.test:443"},
			targets: []target{
				{site: at("a.test"), https: true, quic: true},
				{site: at("b.test"), https: true},
			},
			bare: []site{at("b.test")},
		},
		{
			name:   "in order, with ports",
			values: []string{"a.test", "a.test:8443", "[::1]", "https://B.test"},
			targets: []target{
				{site: at("a.test"), https: true},
				{site: site{host: "a.test", port: 8443}, https: true},
				{site: at("::1"), https: true},
				{site: at("B.test"), https: true},
			},
			bare: []site{at("a.test"), {host: "a.test", port: 8443}, at("::1")},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			targets, bare, err := parseHosts(tc.values)
			require.NoError(t, err)
			assert.Equal(t, tc.targets, targets)
			assert.Equal(t, tc.bare, bare)
		})
	}
}

func TestParseHosts_Errors(t *testing.T) {
	tcs := []struct {
		name    string
		values  []string
		wantErr string
	}{
		{
			name:    "http scheme",
			values:  []string{"http://a.test"},
			wantErr: `--host: "http://a.test": the scheme must be https:// or quic://`,
		},
		{
			name:    "ftp scheme",
			values:  []string{"ftp://a.test"},
			wantErr: `--host: "ftp://a.test": the scheme must be https:// or quic://`,
		},
		{
			name:    "path",
			values:  []string{"https://a.test/x"},
			wantErr: `--host: "https://a.test/x": "a.test/x": give host[:port], without a path or query`,
		},
		{
			name:    "trailing slash",
			values:  []string{"quic://a.test/"},
			wantErr: `"a.test/": give host[:port], without a path or query`,
		},
		{
			name:    "query",
			values:  []string{"https://a.test?q"},
			wantErr: "without a path or query",
		},
		{
			name:    "fragment",
			values:  []string{"https://a.test#f"},
			wantErr: "without a path or query",
		},
		{
			name:    "user info",
			values:  []string{"https://u@a.test"},
			wantErr: `"u@a.test": give host[:port], without user info`,
		},
		{
			name:    "bad port",
			values:  []string{"quic://a.test:0"},
			wantErr: `"a.test:0": the port must be from 1 to 65535`,
		},
		{
			name:    "bad bare host",
			values:  []string{"a.test", "a.test/x"},
			wantErr: `--host: "a.test/x": give host[:port]`,
		},
		{
			name:    "missing host",
			values:  []string{"https://"},
			wantErr: `--host: "https://": host is missing`,
		},
		{
			name:    "same bare host twice",
			values:  []string{"a.test", "A.TEST:443"},
			wantErr: `--host: "A.TEST:443" is given twice`,
		},
		{
			name:    "same ipv6 host twice",
			values:  []string{"[::1]", "[0:0::1]:443"},
			wantErr: `--host: "[0:0::1]:443" is given twice`,
		},
		{
			name:    "same https host twice",
			values:  []string{"https://a.test", "HTTPS://a.test:443"},
			wantErr: `--host: "HTTPS://a.test:443" is given twice`,
		},
		{
			name:    "same quic host twice",
			values:  []string{"quic://a.test", "https://a.test", "quic://a.test"},
			wantErr: `--host: "quic://a.test" is given twice`,
		},
		{
			name:   "bare and scheme of one site",
			values: []string{"a.test", "https://a.test"},
			wantErr: `--host: "a.test" and "https://a.test" name the same site: ` +
				`give it once without a scheme, or as https:// and quic:// values`,
		},
		{
			name:    "scheme and bare of one site",
			values:  []string{"quic://a.test:8443", "a.test:8443"},
			wantErr: `--host: "quic://a.test:8443" and "a.test:8443" name the same site`,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := parseHosts(tc.values)
			assert.ErrorContains(t, err, tc.wantErr)
		})
	}
}

func TestCutScheme(t *testing.T) {
	tcs := []struct {
		name   string
		in     string
		scheme string
		rest   string
	}{
		{name: "no scheme", in: "a.test:8443", scheme: SchemeNone, rest: "a.test:8443"},
		{name: "https", in: "https://a.test", scheme: SchemeHTTPS, rest: "a.test"},
		{name: "upper-case quic", in: "QUIC://a.test", scheme: SchemeQUIC, rest: "a.test"},
		{
			name:   "rest unchecked",
			in:     "https://a.test/x",
			scheme: SchemeHTTPS,
			rest:   "a.test/x",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			scheme, rest, err := CutScheme(tc.in)
			require.NoError(t, err)
			assert.Equal(t, tc.scheme, scheme)
			assert.Equal(t, tc.rest, rest)
		})
	}

	_, _, err := CutScheme("http://a.test")
	assert.EqualError(t, err, `"http://a.test": the scheme must be https:// or quic://`)
}

func TestHostSchemes_Add(t *testing.T) {
	s := HostSchemes{}
	require.NoError(t, s.Add(SchemeQUIC, "quic://a.test"))
	require.NoError(t, s.Add(SchemeHTTPS, "https://a.test"))
	assert.Equal(
		t,
		HostSchemes{SchemeQUIC: "quic://a.test", SchemeHTTPS: "https://a.test"},
		s,
	)

	assert.EqualError(t, s.Add(SchemeHTTPS, "HTTPS://a.test"),
		`"HTTPS://a.test" is given twice`)
	assert.EqualError(t, s.Add(SchemeNone, "a.test"),
		`"https://a.test" and "a.test" name the same site: `+
			`give it once without a scheme, or as https:// and quic:// values`,
		"the first value with a scheme, https before quic, is named")

	bare := HostSchemes{}
	require.NoError(t, bare.Add(SchemeNone, "a.test"))
	assert.EqualError(
		t,
		bare.Add(SchemeNone, "a.test:443"),
		`"a.test:443" is given twice`,
	)
	assert.ErrorContains(t, bare.Add(SchemeQUIC, "quic://a.test"),
		`"a.test" and "quic://a.test" name the same site`)
}
