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
	got, err := parseHosts([]string{"a.test", "a.test:8443", "[::1]", "B.test:443"})
	require.NoError(t, err)
	assert.Equal(t, []site{
		{host: "a.test", port: 443},
		{host: "a.test", port: 8443},
		{host: "::1", port: 443},
		{host: "B.test", port: 443},
	}, got, "in order")

	for name, tc := range map[string]struct {
		hosts   []string
		wantErr string
	}{
		"bad host":           {[]string{"a.test", "a.test/x"}, `--host: "a.test/x": give host[:port]`},
		"same host":          {[]string{"a.test", "A.TEST:443"}, `--host: "A.TEST:443" is given twice`},
		"same ipv6 host":     {[]string{"[::1]", "[0:0::1]:443"}, `--host: "[0:0::1]:443" is given twice`},
		"same host and port": {[]string{"a.test:8443", "a.test:8443"}, "is given twice"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := parseHosts(tc.hosts)
			assert.ErrorContains(t, err, tc.wantErr)
		})
	}
}

func TestParseAdds(t *testing.T) {
	got, err := parseAdds([]string{
		"--desync-tls-split mode=chunk:size=17",
		"  --desync-tls-fake-preflight-data 0x16,0x03  --y -10 ",
		"--x 'a b'",
	})
	require.NoError(t, err)
	assert.Equal(t, [][]string{
		{"--desync-tls-split", "mode=chunk:size=17"},
		{"--desync-tls-fake-preflight-data", "0x16,0x03", "--y", "-10"},
		{"--x", "'a", "b'"},
	}, got, "in order, split on white space, commas kept, quotes not interpreted")

	for _, empty := range []string{"", "   "} {
		_, err := parseAdds([]string{"--x", empty})
		assert.EqualError(t, err, `--add "`+empty+`": give the options of the case`)
	}
}
