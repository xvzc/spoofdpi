package livetest

import (
	"bytes"
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/proto"
)

// quicTestOptions returns the options of a QUIC try through listen.
func quicTestOptions(listen string) Options {
	return Options{Repeat: 1, Timeout: 2 * time.Second, listen: listen}
}

func TestQuicTry(t *testing.T) {
	tcs := []struct {
		name    string
		server  *fakeSOCKS5
		timeout time.Duration
		want    string
	}{
		{
			name: "server initial",
			server: &fakeSOCKS5{answer: func(_ int, p []byte) [][]byte {
				return [][]byte{quicServerInitial(t, p)}
			}},
			want: codeOK,
		},
		{
			name: "other datagrams before the answer",
			server: &fakeSOCKS5{answer: func(_ int, p []byte) [][]byte {
				return [][]byte{{1, 2, 3}, p, quicServerInitial(t, p)}
			}},
			want: codeOK,
		},
		{
			name: "version negotiation",
			server: &fakeSOCKS5{answer: func(_ int, p []byte) [][]byte {
				return [][]byte{quicVersionNegotiation(t, p)}
			}},
			want: codeUNK,
		},
		{
			name: "relay at an unspecified address",
			server: &fakeSOCKS5{
				unspecifiedBind: true,
				answer: func(_ int, p []byte) [][]byte {
					return [][]byte{quicServerInitial(t, p)}
				},
			},
			want: codeOK,
		},
		{
			name: "answer from another address than the relay",
			server: &fakeSOCKS5{
				answerFromElsewhere: true,
				answer: func(_ int, p []byte) [][]byte {
					return [][]byte{quicServerInitial(t, p)}
				},
			},
			timeout: 300 * time.Millisecond,
			want:    codeTLE,
		},
		{
			name:    "no answer",
			server:  &fakeSOCKS5{},
			timeout: 300 * time.Millisecond,
			want:    codeTLE,
		},
		{
			name:   "association refused",
			server: &fakeSOCKS5{assocRep: proto.SOCKS5RCodeNotAllowed},
			want:   codeUNK,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			opts := quicTestOptions(tc.server.start(t))
			if tc.timeout > 0 {
				opts.Timeout = tc.timeout
			}

			start := time.Now()
			got := quicTry(context.Background(), opts, at("ok.test"))
			assert.Equal(t, tc.want, got)
			assert.Less(t, time.Since(start), opts.Timeout+time.Second,
				"the timeout bounds the try")

			if tc.server.assocRep != proto.SOCKS5RCodeSuccess {
				return
			}
			tc.server.mu.Lock()
			defer tc.server.mu.Unlock()
			assert.Equal(t, []string{"ok.test:443"}, tc.server.dests)
			require.Len(t, tc.server.initials, 1)
			h, isInitial := proto.IsQUICClientInitial(tc.server.initials[0])
			assert.True(t, isInitial)
			assert.Equal(t, proto.QUICVersion1, h.Version)
		})
	}
}

func TestQuicTry_Port(t *testing.T) {
	server := &fakeSOCKS5{answer: func(_ int, p []byte) [][]byte {
		return [][]byte{quicServerInitial(t, p)}
	}}
	opts := quicTestOptions(server.start(t))

	got := quicTry(context.Background(), opts, site{host: "ok.test", port: 8443})
	assert.Equal(t, codeOK, got)
	server.mu.Lock()
	defer server.mu.Unlock()
	assert.Equal(
		t,
		[]string{"ok.test:8443"},
		server.dests,
		"the Initial goes to the site's port",
	)
}

func TestQuicTry_NotListening(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	listen := ln.Addr().String()
	require.NoError(t, ln.Close())

	assert.Equal(
		t,
		codeUNK,
		quicTry(context.Background(), quicTestOptions(listen), at("ok.test")),
	)
}

func TestQuicTry_NotSOCKS5(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = conn.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
	}()

	assert.Equal(t, codeUNK,
		quicTry(context.Background(), quicTestOptions(ln.Addr().String()), at("ok.test")))
}

func TestCheckQUIC(t *testing.T) {
	server := &fakeSOCKS5{answer: func(n int, p []byte) [][]byte {
		if n == 2 {
			return [][]byte{quicVersionNegotiation(t, p)}
		}
		return [][]byte{quicServerInitial(t, p)}
	}}
	opts := quicTestOptions(server.start(t))
	opts.Repeat = 3

	res := checkQUIC(context.Background(), opts, at("ok.test"))
	assert.Equal(t, 3, res.tries)
	assert.Equal(t, 2, res.ok)
	assert.Equal(t, "UNK(1)", res.failures())

	assert.Equal(t, int64(3), server.assocs.Load(), "each try has its own association")
	server.mu.Lock()
	defer server.mu.Unlock()
	require.Len(t, server.initials, 3)
	dcids := map[string]bool{}
	for _, initial := range server.initials {
		h, err := proto.ParseQUICLongHeader(initial)
		require.NoError(t, err)
		dcids[string(h.DCID)] = true
	}
	assert.Len(t, dcids, 3, "each try sends a new Initial")
}

// quicUDPServer serves QUIC on a local UDP port until the test ends and
// returns the port. answer returns the datagrams to send back for the n-th
// datagram, counted from 1. It records the SNI of each client Initial.
func quicUDPServer(
	t *testing.T,
	answer func(n int, p []byte) [][]byte,
) (int, func() []string) {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		snis []string
	)
	t.Cleanup(func() {
		_ = conn.Close()
		wg.Wait()
	})
	wg.Go(func() {
		buf := make([]byte, 65535)
		for n := 1; ; n++ {
			m, src, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			p := bytes.Clone(buf[:m])
			mu.Lock()
			snis = append(snis, quicInitialSNI(t, p))
			mu.Unlock()
			for _, a := range answer(n, p) {
				_, _ = conn.WriteToUDP(a, src)
			}
		}
	})
	return conn.LocalAddr().(*net.UDPAddr).Port, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(snis)
	}
}

// quicInitialSNI returns the SNI of the ClientHello of the client Initial
// datagram. It runs on the fake server's goroutines, so it reports errors
// with t.Error.
func quicInitialSNI(t *testing.T, datagram []byte) string {
	opened, err := proto.OpenQUICClientInitials(datagram)
	if err != nil || len(opened) == 0 {
		t.Errorf("no client Initial: %v", err)
		return ""
	}
	frames, err := proto.QUICInitialCryptoFrames(opened[0].Payload)
	if err != nil {
		t.Error(err)
		return ""
	}
	stream := proto.NewQUICCryptoStream(1 << 16)
	for _, f := range frames {
		if err := stream.Add(f); err != nil {
			t.Error(err)
			return ""
		}
	}
	hello := stream.Prefix()
	start, end, err := proto.ClientHelloSNIOffset(hello)
	if err != nil {
		t.Error(err)
		return ""
	}
	return string(hello[start:end])
}

func TestQuicSupported(t *testing.T) {
	tcs := []struct {
		name   string
		answer func(t *testing.T, n int, p []byte) [][]byte
		want   bool
		// wantInitials is the number of Initials sent.
		wantInitials int
	}{
		{
			name: "server initial",
			answer: func(t *testing.T, _ int, p []byte) [][]byte {
				return [][]byte{{1, 2, 3}, quicServerInitial(t, p)}
			},
			want:         true,
			wantInitials: 1,
		},
		{
			name: "answer to the second initial",
			answer: func(t *testing.T, n int, p []byte) [][]byte {
				if n == 1 {
					return nil
				}
				return [][]byte{quicServerInitial(t, p)}
			},
			want:         true,
			wantInitials: 2,
		},
		{
			name:         "no answer",
			answer:       func(*testing.T, int, []byte) [][]byte { return nil },
			wantInitials: 2,
		},
		{
			name: "version negotiation",
			answer: func(t *testing.T, _ int, p []byte) [][]byte {
				return [][]byte{quicVersionNegotiation(t, p)}
			},
			wantInitials: 2,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			port, snis := quicUDPServer(t, func(n int, p []byte) [][]byte {
				return tc.answer(t, n, p)
			})
			timeout := 400 * time.Millisecond

			start := time.Now()
			got := quicSupported(
				context.Background(),
				net.DefaultResolver,
				"127.0.0.1",
				port,
				timeout,
			)
			assert.Equal(t, tc.want, got)
			assert.Less(
				t,
				time.Since(start),
				timeout+time.Second,
				"the timeout bounds the check",
			)

			assert.Eventually(t, func() bool { return len(snis()) == tc.wantInitials },
				time.Second, 10*time.Millisecond)
			for _, sni := range snis() {
				assert.Equal(t, "example.com", sni, "a benign name")
			}
		})
	}

	t.Run("nothing listens", func(t *testing.T) {
		conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		require.NoError(t, err)
		port := conn.LocalAddr().(*net.UDPAddr).Port
		require.NoError(t, conn.Close())
		assert.False(
			t,
			quicSupported(
				context.Background(),
				net.DefaultResolver,
				"127.0.0.1",
				port,
				time.Second,
			),
		)
	})

	t.Run("cancelled", func(t *testing.T) {
		port, _ := quicUDPServer(t, func(int, []byte) [][]byte { return nil })
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		start := time.Now()
		assert.False(
			t,
			quicSupported(ctx, net.DefaultResolver, "127.0.0.1", port, 5*time.Second),
		)
		assert.Less(t, time.Since(start), time.Second)
	})
}

// fakeDNS serves DNS on a local UDP port until the test ends, answering
// every A query with a and every AAAA query with aaaa, and returns its
// address.
func fakeDNS(t *testing.T, a, aaaa net.IP) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	server := &dns.Server{
		PacketConn: pc,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
			resp := new(dns.Msg)
			resp.SetReply(req)
			q := req.Question[0]
			header := dns.RR_Header{
				Name:   q.Name,
				Rrtype: q.Qtype,
				Class:  dns.ClassINET,
				Ttl:    60,
			}
			switch q.Qtype {
			case dns.TypeA:
				resp.Answer = append(resp.Answer, &dns.A{Hdr: header, A: a})
			case dns.TypeAAAA:
				resp.Answer = append(resp.Answer, &dns.AAAA{Hdr: header, AAAA: aaaa})
			}
			_ = w.WriteMsg(resp)
		}),
	}
	started := make(chan struct{})
	server.NotifyStartedFunc = func() { close(started) }
	go func() { _ = server.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = server.Shutdown() })
	return pc.LocalAddr().String()
}

func TestQuicSupported_EveryAddress(t *testing.T) {
	// Only the IPv6 address of the server answers; nothing listens on the
	// same port of the IPv4 one.
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Skip("no IPv6 loopback:", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	port := conn.LocalAddr().(*net.UDPAddr).Port
	go func() {
		buf := make([]byte, 65535)
		for {
			n, src, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = conn.WriteToUDP(quicServerInitial(t, bytes.Clone(buf[:n])), src)
		}
	}()
	resolver := quicResolver(
		[]string{"--dns-addr=" + fakeDNS(t, net.IPv4(127, 0, 0, 1), net.IPv6loopback)})

	start := time.Now()
	assert.True(
		t,
		quicSupported(context.Background(), resolver, "quic.test", port, 2*time.Second),
		"the host is looked up through --dns-addr, and every address is tried",
	)
	assert.Less(t, time.Since(start), time.Second, "the answer ends the check")
}

func TestQuicResolver(t *testing.T) {
	tcs := []struct {
		name       string
		args       []string
		wantSystem bool
	}{
		{name: "no dns options", wantSystem: true},
		{name: "dns addr", args: []string{"--dns-addr=192.0.2.1:53"}},
		{
			name: "dns addr and udp mode",
			args: []string{"--dns-mode", "udp", "--dns-addr", "192.0.2.1:53"},
		},
		{
			name:       "dns addr and https mode",
			args:       []string{"--dns-addr=192.0.2.1:53", "--dns-mode=https"},
			wantSystem: true,
		},
		{name: "system mode", args: []string{"--dns-mode=system"}, wantSystem: true},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			got := quicResolver(tc.args)
			assert.Equal(t, tc.wantSystem, got == net.DefaultResolver)
		})
	}
}

func TestOptionValue(t *testing.T) {
	tcs := []struct {
		name   string
		args   []string
		want   string
		wantOK bool
	}{
		{
			name:   "with =",
			args:   []string{"--x=1", "--dns-addr=a:53"},
			want:   "a:53",
			wantOK: true,
		},
		{
			name:   "as the next argument",
			args:   []string{"--dns-addr", "a:53"},
			want:   "a:53",
			wantOK: true,
		},
		{
			name:   "the last one",
			args:   []string{"--dns-addr=a:53", "--dns-addr=b:53"},
			want:   "b:53",
			wantOK: true,
		},
		{name: "a longer name", args: []string{"--dns-addr-x=a:53"}},
		{name: "without a value", args: []string{"--dns-addr"}},
		{name: "none"},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := optionValue(tc.args, "dns-addr")
			assert.Equal(t, tc.wantOK, ok)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestQuicSites(t *testing.T) {
	var mu sync.Mutex
	var asked []site
	sites := []site{
		at("quic.test"), {host: "quic.test", port: 8443}, at("tcp.test"), at("::1"),
	}
	got := quicSites(context.Background(), sites, func(_ context.Context, s site) bool {
		mu.Lock()
		defer mu.Unlock()
		asked = append(asked, s)
		return s.host != "tcp.test"
	})
	assert.Equal(t, []site{at("quic.test"), {host: "quic.test", port: 8443}, at("::1")},
		got, "in the order of the sites")
	assert.ElementsMatch(t, sites, asked, "each site once, with its port")

	assert.Empty(t, quicSites(context.Background(), nil, nil))
}

func TestReadSOCKS5Reply(t *testing.T) {
	tcs := []struct {
		name      string
		reply     []byte
		want      *net.UDPAddr
		wantSOCKS bool
	}{
		{
			name:  "ipv4",
			reply: []byte{5, 0, 0, 1, 127, 0, 0, 1, 0x1f, 0x90},
			want:  &net.UDPAddr{IP: net.IP{127, 0, 0, 1}, Port: 8080},
		},
		{
			name:  "ipv6",
			reply: append(append([]byte{5, 0, 0, 4}, net.IPv6loopback...), 0, 53),
			want:  &net.UDPAddr{IP: net.IPv6loopback, Port: 53},
		},
		{name: "failure", reply: []byte{5, 2, 0, 1, 0, 0, 0, 0, 0, 0}, wantSOCKS: true},
		{name: "not socks5", reply: []byte{4, 0, 0, 1, 0, 0, 0, 0, 0, 0}, wantSOCKS: true},
		{name: "domain name", reply: []byte{5, 0, 0, 3, 1, 'a', 0, 1}, wantSOCKS: true},
		{name: "truncated", reply: []byte{5, 0, 0, 1, 127}},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			got, err := readSOCKS5Reply(bytes.NewReader(tc.reply))
			if tc.want != nil {
				require.NoError(t, err)
				assert.Equal(t, tc.want.String(), got.String())
				return
			}
			require.Error(t, err)
			assert.Equal(t, tc.wantSOCKS, errors.Is(err, errSOCKS))
		})
	}
}

func TestSocks5UDPHeader(t *testing.T) {
	assert.Equal(t,
		[]byte{0, 0, 0, 3, 6, 'a', '.', 't', 'e', 's', 't', 1, 187},
		socks5UDPHeader("a.test", 443))
}

func TestStripSOCKS5UDPHeader(t *testing.T) {
	payload := []byte{0xC0, 1, 2}
	tcs := []struct {
		name   string
		header []byte
		ok     bool
	}{
		{name: "ipv4", header: []byte{0, 0, 0, 1, 192, 0, 2, 1, 1, 187}, ok: true},
		{
			name:   "ipv6",
			header: append(append([]byte{0, 0, 0, 4}, net.IPv6loopback...), 1, 187),
			ok:     true,
		},
		{name: "domain name", header: socks5UDPHeader("a.test", 443), ok: true},
		{name: "fragment", header: []byte{0, 0, 1, 1, 192, 0, 2, 1, 1, 187}},
		{name: "unknown address type", header: []byte{0, 0, 0, 9, 192, 0, 2, 1, 1, 187}},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := stripSOCKS5UDPHeader(append(bytes.Clone(tc.header), payload...))
			assert.Equal(t, tc.ok, ok)
			if tc.ok {
				assert.Equal(t, payload, got)
			}
		})
	}

	_, ok := stripSOCKS5UDPHeader([]byte{0, 0, 0, 1, 192, 0, 2})
	assert.False(t, ok, "truncated")
	_, ok = stripSOCKS5UDPHeader([]byte(strings.Repeat("\x00", 3)))
	assert.False(t, ok, "too short")
}
