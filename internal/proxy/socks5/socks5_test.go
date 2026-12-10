package socks5

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/ipv6/nat64"
	"github.com/xvzc/spoofdpi/internal/proto"
	"github.com/xvzc/spoofdpi/internal/proxy"
)

func TestProxy_HandleConnection_UDPAssociateWithName(t *testing.T) {
	// Neither name resolves: one is too short to be looked up, the other is
	// reserved. UDP ASSOCIATE doesn't use the request's address, so either
	// sets up the association.
	for _, name := range []string{"x", "unresolvable.invalid"} {
		t.Run(name, func(t *testing.T) {
			p := &Proxy{
				logger:     zerolog.Nop(),
				listenAddr: net.TCPAddr{},
				udpAssociateHandler: newRelayingUdpAssociateHandler(
					t,
					baseWithFamily(bothFamilies),
					config.RuleSets{},
				),
			}

			ln, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			defer func() { _ = ln.Close() }()

			client, err := net.Dial("tcp", ln.Addr().String())
			require.NoError(t, err)
			srvConn, err := ln.Accept()
			require.NoError(t, err)

			done := make(chan struct{})
			go func() {
				p.handleConnection(context.Background(), srvConn)
				close(done)
			}()
			t.Cleanup(func() {
				_ = client.Close()
				<-done
			})

			// Negotiation: VER NMETHODS METHODS
			_, err = client.Write([]byte{proto.SOCKSVersion, 1, proto.SOCKS5AuthNone})
			require.NoError(t, err)
			method := make([]byte, 2)
			_, err = client.Read(method)
			require.NoError(t, err)

			// VER CMD RSV ATYP(FQDN) LEN NAME PORT
			req := []byte{
				proto.SOCKSVersion, proto.SOCKS5CmdUDPAssociate, 0,
				proto.SOCKS5AddrTypeFQDN, byte(len(name)),
			}
			req = append(req, name...)
			req = binary.BigEndian.AppendUint16(req, 53)
			_, err = client.Write(req)
			require.NoError(t, err)

			assert.Equal(t, byte(proto.SOCKS5RCodeSuccess), readReply(t, client))
		})
	}
}

// socks5Request performs the negotiation and sends a request for cmd with the
// address 0.0.0.0:0, then returns the address of the server's reply.
func socks5Request(t *testing.T, client net.Conn, cmd byte) *net.TCPAddr {
	t.Helper()

	_, err := client.Write([]byte{proto.SOCKSVersion, 1, proto.SOCKS5AuthNone})
	require.NoError(t, err)
	method := make([]byte, 2)
	_, err = io.ReadFull(client, method)
	require.NoError(t, err)

	// VER CMD RSV ATYP(IPv4) ADDR(4) PORT(2)
	_, err = client.Write([]byte{
		proto.SOCKSVersion, cmd, 0, proto.SOCKS5AddrTypeIPv4, 0, 0, 0, 0, 0, 0,
	})
	require.NoError(t, err)

	require.NoError(t, client.SetReadDeadline(time.Now().Add(5*time.Second)))
	reply := make([]byte, 10)
	_, err = io.ReadFull(client, reply)
	require.NoError(t, err)
	require.NoError(t, client.SetReadDeadline(time.Time{}))
	require.Equal(t, byte(proto.SOCKS5RCodeSuccess), reply[1])

	return &net.TCPAddr{
		IP:   net.IP(reply[4:8]),
		Port: int(binary.BigEndian.Uint16(reply[8:10])),
	}
}

func TestProxy_StopsWithOpenConnection(t *testing.T) {
	tcs := []struct {
		name string
		// open brings the client's connection to the state where its
		// handler waits, and returns a func that reports whether the
		// handler's own socket is released.
		open func(t *testing.T, client net.Conn) func() error
	}{
		{
			name: "idle in negotiation",
			open: func(t *testing.T, client net.Conn) func() error {
				return func() error { return nil }
			},
		},
		{
			name: "idle after negotiation",
			open: func(t *testing.T, client net.Conn) func() error {
				_, err := client.Write(
					[]byte{proto.SOCKSVersion, 1, proto.SOCKS5AuthNone},
				)
				require.NoError(t, err)
				_, err = io.ReadFull(client, make([]byte, 2))
				require.NoError(t, err)
				return func() error { return nil }
			},
		},
		{
			name: "bind waiting for the incoming connection",
			open: func(t *testing.T, client net.Conn) func() error {
				addr := socks5Request(t, client, proto.SOCKS5CmdBind)
				return func() error {
					ln, err := net.ListenTCP("tcp", addr)
					if err == nil {
						_ = ln.Close()
					}
					return err
				}
			},
		},
		{
			name: "udp association",
			open: func(t *testing.T, client net.Conn) func() error {
				addr := socks5Request(t, client, proto.SOCKS5CmdUDPAssociate)
				return func() error {
					conn, err := net.ListenUDP(
						"udp",
						&net.UDPAddr{IP: addr.IP, Port: addr.Port},
					)
					if err == nil {
						_ = conn.Close()
					}
					return err
				}
			},
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			logger := zerolog.New(zerolog.SyncWriter(&logs))
			listenAddr := net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}
			p := &Proxy{
				logger:      logger,
				listenAddr:  listenAddr,
				bindHandler: NewBindHandler(logger),
				udpAssociateHandler: newRelayingUdpAssociateHandler(
					t,
					baseWithFamily(bothFamilies),
					config.RuleSets{},
				),
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			require.NoError(t, p.Start(ctx))

			served := make(chan error, 1)
			go func() { served <- p.Wait() }()

			client, err := net.Dial("tcp", p.listener.Addr().String())
			require.NoError(t, err)
			defer func() { _ = client.Close() }()
			released := tc.open(t, client)
			require.Eventually(t, func() bool { return p.ActiveConns() == 1 },
				time.Second, 5*time.Millisecond)

			start := time.Now()
			cancel()

			select {
			case err := <-served:
				assert.NoError(t, err)
				assert.Less(t, time.Since(start), 2*time.Second)
			case <-time.After(5 * time.Second):
				t.Fatal("Wait did not return after ctx was cancelled")
			}

			require.NoError(t, client.SetReadDeadline(time.Now().Add(time.Second)))
			_, err = client.Read(make([]byte, 1))
			require.Error(t, err)
			var netErr net.Error
			if errors.As(err, &netErr) {
				assert.False(t, netErr.Timeout(), "the client must see the conn closed")
			}

			assert.NoError(t, released(), "the handler's own socket must be closed")
			// Wait has returned, so every handler has finished logging.
			assert.NotContains(t, logs.String(), `"level":"warn"`,
				"closing a conn at shutdown logs no warning")
		})
	}
}

func TestProxy_StartAddressInUse(t *testing.T) {
	taken, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer func() { _ = taken.Close() }()

	listenAddr := *taken.Addr().(*net.TCPAddr)
	p := &Proxy{
		logger:     zerolog.Nop(),
		listenAddr: listenAddr,
	}

	assert.Error(t, p.Start(context.Background()))
	assert.NoError(t, p.Wait(), "Wait returns at once after a failed Start")
}

// A client that sends no greeting or request in time is closed.
func TestProxy_HandleConnection_RequestTimeout(t *testing.T) {
	tcs := []struct {
		name string
		sent []byte
		// timeout is short when the timeout must fire, and long when the
		// greeting must be read before it does, even on a slow machine.
		timeout time.Duration
	}{
		{name: "no greeting", timeout: 50 * time.Millisecond},
		{
			name:    "no request",
			sent:    []byte{proto.SOCKSVersion, 1, proto.SOCKS5AuthNone},
			timeout: time.Second,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			p := &Proxy{
				logger:         zerolog.Nop(),
				listenAddr:     net.TCPAddr{},
				requestTimeout: tc.timeout,
			}
			client, srv := net.Pipe()
			t.Cleanup(func() { _ = client.Close() })
			require.NoError(t, client.SetDeadline(time.Now().Add(5*time.Second)))

			done := make(chan struct{})
			go func() {
				p.handleConnection(context.Background(), srv)
				close(done)
			}()

			if tc.sent != nil {
				_, err := client.Write(tc.sent)
				require.NoError(t, err)
				_, err = io.ReadFull(client, make([]byte, 2))
				require.NoError(t, err)
			}
			_, err := client.Read(make([]byte, 1))
			assert.ErrorIs(t, err, io.EOF)
			<-done
		})
	}
}

// A request with an unknown address type gets the "address type not
// supported" reply before the connection closes, as RFC 1928 asks.
func TestProxy_HandleConnection_UnknownAddrType(t *testing.T) {
	p := &Proxy{logger: zerolog.Nop(), listenAddr: net.TCPAddr{}}
	client, srv := net.Pipe()
	t.Cleanup(func() { _ = client.Close() })
	require.NoError(t, client.SetDeadline(time.Now().Add(5*time.Second)))

	done := make(chan struct{})
	go func() {
		p.handleConnection(context.Background(), srv)
		close(done)
	}()

	_, err := client.Write([]byte{proto.SOCKSVersion, 1, proto.SOCKS5AuthNone})
	require.NoError(t, err)
	_, err = io.ReadFull(client, make([]byte, 2))
	require.NoError(t, err)
	_, err = client.Write([]byte{proto.SOCKSVersion, proto.SOCKS5CmdConnect, 0, 0x05})
	require.NoError(t, err)

	reply := make([]byte, 10)
	_, err = io.ReadFull(client, reply)
	require.NoError(t, err)
	assert.Equal(t, byte(proto.SOCKSVersion), reply[0])
	assert.Equal(t, byte(proto.SOCKS5RCodeAddrNotSupported), reply[1])
	_, err = client.Read(make([]byte, 1))
	assert.ErrorIs(t, err, io.EOF)
	<-done
}

// newHosts returns a HostResolver that looks names up with names, dials
// through translator, which may be nil, and selects settings from rules over
// base.
func newHosts(
	t *testing.T,
	base *config.RuntimeConfig,
	rules config.RuleSets,
	names proxy.NameResolver,
	translator *nat64.Translator,
) *proxy.HostResolver {
	t.Helper()
	policy, err := proxy.NewPolicy(base, rules, translator)
	require.NoError(t, err)
	return &proxy.HostResolver{Policy: policy, Names: names, Translator: translator}
}

// kindRule returns a rule of settings s that matches match and sets every
// option of its kind, so that it applies s whole.
func kindRule[S any](
	name string,
	match config.RuleMatch,
	s S,
) config.Rule[S] {
	return config.Rule[S]{Name: name, Match: match, Settings: s, Keys: allRuleKeys[S]()}
}

// allRuleKeys returns the key of every option of the rules of settings S.
func allRuleKeys[S any]() map[string]bool {
	var options [][]string
	switch any(*new(S)).(type) {
	case config.DNSOptions:
		options = append(options, optionKeys(config.DNSRuleOptions.Options))
	case config.ConnOptions:
		options = append(options, optionKeys(config.ConnRuleOptions.Options))
	case config.DesyncOptions:
		options = append(options,
			optionKeys(config.TLSRuleOptions.Options),
			optionKeys(config.QUICRuleOptions.Options),
			optionKeys(config.UDPRuleOptions.Options),
		)
	}
	set := map[string]bool{}
	for _, keys := range options {
		for _, key := range keys {
			set[key] = true
		}
	}
	return set
}

func optionKeys[S any](options []config.RuleOption[S]) []string {
	keys := make([]string, len(options))
	for i, opt := range options {
		keys[i] = opt.Key
	}
	return keys
}

// domainMatch returns a match of domains.
func domainMatch(domains ...string) config.RuleMatch {
	return config.RuleMatch{Domains: domains}
}

// cidrMatch returns a match of cidrs.
func cidrMatch(cidrs ...string) config.RuleMatch {
	var m config.RuleMatch
	for _, c := range cidrs {
		m.CIDRs = append(m.CIDRs, netip.MustParsePrefix(c))
	}
	return m
}

// connRules returns the rule sets of rules, connection rules alone.
func connRules(rules ...config.Rule[config.ConnOptions]) config.RuleSets {
	return config.RuleSets{Conn: rules}
}

// ipFamilyRule returns a connection rule matching match whose ip-families is
// families, nil when the rule inherits the global one.
func ipFamilyRule(
	match config.RuleMatch,
	families *config.IPFamily,
) config.Rule[config.ConnOptions] {
	s := config.ConnOptions{TCPTimeout: 2 * time.Second}
	if families != nil {
		s.IPFamilies = *families
	}
	r := kindRule("rule", match, s)
	if families == nil {
		delete(r.Keys, "ip-families")
	}
	return r
}

// bothFamilies is the ip-families of both IPv4 and IPv6, the default.
const bothFamilies = config.IPFamilyIPv4 | config.IPFamilyIPv6

// baseWithFamily returns a base config whose ip-families is families, and is
// otherwise zero.
func baseWithFamily(families config.IPFamily) *config.RuntimeConfig {
	return &config.RuntimeConfig{Conn: config.ConnOptions{IPFamilies: families}}
}

var (
	loopback6Match = cidrMatch("::1/128")
	loopback4Match = cidrMatch("127.0.0.0/8")
	dualNameMatch  = domainMatch("dual.test")
)

// wellKnownTranslator returns a Translator for 64:ff9b::/96.
func wellKnownTranslator(t *testing.T) *nat64.Translator {
	t.Helper()
	p, err := nat64.ParsePrefix("64:ff9b::/96")
	require.NoError(t, err)
	return nat64.NewTranslator([]nat64.Prefix{p})
}

// cidrRule returns the connection rule name for cidrs.
func cidrRule(name string, cidrs ...string) config.Rule[config.ConnOptions] {
	return kindRule(
		name,
		cidrMatch(cidrs...),
		config.ConnOptions{IPFamilies: bothFamilies},
	)
}
