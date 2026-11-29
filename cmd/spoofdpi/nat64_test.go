package main

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/xvzc/spoofdpi/internal/nat64"
)

func TestTUNNAT64Prefixes(t *testing.T) {
	answer := func(addrs ...string) nat64.LookupFunc {
		return func(context.Context, string) ([]netip.Addr, error) {
			var out []netip.Addr
			for _, a := range addrs {
				out = append(out, netip.MustParseAddr(a))
			}
			return out, nil
		}
	}
	nxdomain := func(context.Context, string) ([]netip.Addr, error) {
		return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
	}

	tcs := []struct {
		name        string
		ipv6Capture bool
		lookup      nat64.LookupFunc
		want        []netip.Prefix
		wantLog     string
	}{
		{
			name:        "prefix found",
			ipv6Capture: true,
			lookup:      answer("64:ff9b::c000:aa", "64:ff9b::c000:ab"),
			want:        []netip.Prefix{netip.MustParsePrefix("64:ff9b::/96")},
			wantLog: `{"level":"info","prefix":"64:ff9b::/96",` +
				`"source":"ipv4only.arpa","message":"nat64"}`,
		},
		{
			name:        "unusable prefix ignored",
			ipv6Capture: true,
			lookup:      answer("fe80::c000:aa"),
			wantLog:     `"message":"nat64 prefix ignored"`,
		},
		{
			name:        "no DNS64",
			ipv6Capture: true,
			lookup:      nxdomain,
			wantLog:     `"level":"debug"`,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			logger := zerolog.New(&buf).Level(zerolog.DebugLevel)

			got := tunNAT64Prefixes(context.Background(), logger, tc.ipv6Capture, tc.lookup)

			assert.Equal(t, tc.want, got)
			assert.Contains(t, buf.String(), tc.wantLog)
		})
	}

	t.Run("no IPv6 capture: no lookup", func(t *testing.T) {
		looked := false
		lookup := func(context.Context, string) ([]netip.Addr, error) {
			looked = true
			return nil, nil
		}
		got := tunNAT64Prefixes(context.Background(), zerolog.Nop(), false, lookup)
		assert.Nil(t, got)
		assert.False(t, looked)
	})
}
