package testutil

import (
	"net"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/proto"
)

// FakeTLSServer listens on loopback and serves every connection with
// serve, which gets the whole ClientHello read first. serve runs in a
// goroutine of its own, so it must not call t.FailNow, as require does; a
// connection whose ClientHello cannot be read is closed without it.
func FakeTLSServer(
	t *testing.T,
	serve func(conn net.Conn, hello *proto.TLSMessage),
) netip.AddrPort {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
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
				hello, err := proto.ReadTLSMessage(conn)
				if err != nil {
					return
				}
				serve(conn, hello)
			}()
		}
	}()
	return netip.MustParseAddrPort(ln.Addr().String())
}
