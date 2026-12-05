//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"time"
)

// The SOCKS5 client below speaks just enough of RFC 1928 for the proxy mode
// test: no authentication, CONNECT and UDP ASSOCIATE.

const (
	socks5Version         = 5
	socks5CmdConnect      = 1
	socks5CmdUDPAssociate = 3
	socks5AtypIPv4        = 1
	socks5AtypName        = 3
	socks5AtypIPv6        = 4
)

// socks5ReplyError is a SOCKS5 reply other than success.
type socks5ReplyError byte

func (e socks5ReplyError) Error() string {
	return fmt.Sprintf("socks5 request refused: reply %#02x", byte(e))
}

// socks5Connect connects to addr, a host and port, through the SOCKS5 proxy
// at proxyAddr.
func socks5Connect(ctx context.Context, proxyAddr, addr string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, err
	}
	conn, _, err := socks5Request(ctx, proxyAddr, socks5CmdConnect, host, port)
	return conn, err
}

// socks5Request sends the request cmd for host and port to the SOCKS5 proxy
// at proxyAddr, and returns the connection and the address of the reply.
func socks5Request(
	ctx context.Context,
	proxyAddr string,
	cmd byte,
	host string,
	port int,
) (net.Conn, netip.AddrPort, error) {
	dstAddr, err := socks5Addr(host, port)
	if err != nil {
		return nil, netip.AddrPort{}, err
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, netip.AddrPort{}, err
	}
	bound, err := socks5Handshake(ctx, conn, cmd, dstAddr)
	if err != nil {
		_ = conn.Close()
		return nil, netip.AddrPort{}, err
	}
	return conn, bound, nil
}

func socks5Handshake(
	ctx context.Context,
	conn net.Conn,
	cmd byte,
	dstAddr []byte,
) (netip.AddrPort, error) {
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(*fetchTimeoutFlag)
	}
	_ = conn.SetDeadline(deadline)
	defer func() { _ = conn.SetDeadline(time.Time{}) }()

	if _, err := conn.Write([]byte{socks5Version, 1, 0}); err != nil {
		return netip.AddrPort{}, err
	}
	method := make([]byte, 2)
	if _, err := io.ReadFull(conn, method); err != nil {
		return netip.AddrPort{}, fmt.Errorf("socks5 method reply: %w", err)
	}
	if method[0] != socks5Version || method[1] != 0 {
		return netip.AddrPort{}, fmt.Errorf("socks5 method reply %v", method)
	}
	if _, err := conn.Write(
		append([]byte{socks5Version, cmd, 0}, dstAddr...),
	); err != nil {
		return netip.AddrPort{}, err
	}
	head := make([]byte, 3)
	if _, err := io.ReadFull(conn, head); err != nil {
		return netip.AddrPort{}, fmt.Errorf("socks5 reply: %w", err)
	}
	if head[0] != socks5Version {
		return netip.AddrPort{}, fmt.Errorf("socks5 reply version %d", head[0])
	}
	if head[1] != 0 {
		return netip.AddrPort{}, socks5ReplyError(head[1])
	}
	_, bound, err := readSOCKS5Addr(conn)
	return bound, err
}

// socks5Addr encodes host and port as a SOCKS5 address: an IP literal as
// ATYP 1 or 4, a name as ATYP 3.
func socks5Addr(host string, port int) ([]byte, error) {
	var b []byte
	if ip, err := netip.ParseAddr(host); err == nil && ip.Is4() {
		b = append([]byte{socks5AtypIPv4}, ip.AsSlice()...)
	} else if err == nil {
		ip16 := ip.As16()
		b = append([]byte{socks5AtypIPv6}, ip16[:]...)
	} else if len(host) > 0 && len(host) < 256 {
		b = append([]byte{socks5AtypName, byte(len(host))}, host...)
	} else {
		return nil, fmt.Errorf("socks5: bad host %q", host)
	}
	return binary.BigEndian.AppendUint16(b, uint16(port)), nil
}

// readSOCKS5Addr reads a SOCKS5 address of ATYP 1 or 4. A name, which the
// test never gets, is an error.
func readSOCKS5Addr(r io.Reader) (byte, netip.AddrPort, error) {
	atyp := make([]byte, 1)
	if _, err := io.ReadFull(r, atyp); err != nil {
		return 0, netip.AddrPort{}, err
	}
	var ipLen int
	switch atyp[0] {
	case socks5AtypIPv4:
		ipLen = 4
	case socks5AtypIPv6:
		ipLen = 16
	default:
		return atyp[0], netip.AddrPort{}, fmt.Errorf("socks5: address type %d", atyp[0])
	}
	b := make([]byte, ipLen+2)
	if _, err := io.ReadFull(r, b); err != nil {
		return atyp[0], netip.AddrPort{}, err
	}
	ip, _ := netip.AddrFromSlice(b[:ipLen])
	return atyp[0], netip.AddrPortFrom(ip, binary.BigEndian.Uint16(b[ipLen:])), nil
}

// udpDNSReply is a DNS reply received through SOCKS5 UDP ASSOCIATE.
type udpDNSReply struct {
	// relay is the proxy's UDP relay address of the association.
	relay   netip.AddrPort
	atyp    byte
	from    netip.AddrPort
	answers int
}

// dnsQueryID is the ID of the test's DNS query.
const dnsQueryID = 0x5d01

// dnsQueryExampleA is a DNS query for example.com A with recursion desired.
var dnsQueryExampleA = []byte{
	dnsQueryID >> 8, dnsQueryID & 0xff, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
	7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0,
	0, 1, 0, 1,
}

// socks5UDPQuery sends dnsQueryExampleA to host and port through the SOCKS5
// proxy at proxyAddr with UDP ASSOCIATE, and returns the reply. On an error
// after the association is set up, the relay of the returned reply is set.
func socks5UDPQuery(
	proxyAddr, host string,
	port int,
	timeout time.Duration,
) (udpDNSReply, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	control, relay, err := socks5Request(ctx, proxyAddr, socks5CmdUDPAssociate,
		"0.0.0.0", 0)
	if err != nil {
		return udpDNSReply{}, fmt.Errorf("udp associate: %w", err)
	}
	// The association lasts as long as the control connection.
	defer func() { _ = control.Close() }()
	if relay.Addr().IsUnspecified() {
		proxyIP := control.RemoteAddr().(*net.TCPAddr).AddrPort().Addr()
		relay = netip.AddrPortFrom(proxyIP, relay.Port())
	}
	failed := udpDNSReply{relay: relay}

	conn, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(relay))
	if err != nil {
		return failed, err
	}
	defer func() { _ = conn.Close() }()
	dstAddr, err := socks5Addr(host, port)
	if err != nil {
		return failed, err
	}
	datagram := append(append([]byte{0, 0, 0}, dstAddr...), dnsQueryExampleA...)
	if _, err := conn.Write(datagram); err != nil {
		return failed, err
	}
	deadline, _ := ctx.Deadline()
	_ = conn.SetReadDeadline(deadline)
	buf := make([]byte, 65535)
	n, err := conn.Read(buf)
	if err != nil {
		return failed, fmt.Errorf("no reply: %w", err)
	}
	reply, err := parseUDPDNSReply(buf[:n])
	reply.relay = relay
	return reply, err
}

// parseUDPDNSReply parses a SOCKS5 UDP datagram that carries the reply to
// dnsQueryExampleA.
func parseUDPDNSReply(datagram []byte) (udpDNSReply, error) {
	if len(datagram) < 3 {
		return udpDNSReply{}, errors.New("short socks5 udp datagram")
	}
	r := bytes.NewReader(datagram[3:])
	atyp, from, err := readSOCKS5Addr(r)
	if err != nil {
		return udpDNSReply{}, err
	}
	msg := make([]byte, r.Len())
	_, _ = r.Read(msg)
	if len(msg) < 12 {
		return udpDNSReply{}, errors.New("short dns reply")
	}
	if id := binary.BigEndian.Uint16(msg); id != dnsQueryID || msg[2]&0x80 == 0 {
		return udpDNSReply{}, fmt.Errorf("not the reply to the query: id=%#x", id)
	}
	if rcode := msg[3] & 0x0f; rcode != 0 {
		return udpDNSReply{}, fmt.Errorf("dns rcode %d", rcode)
	}
	return udpDNSReply{
		atyp:    atyp,
		from:    from,
		answers: int(binary.BigEndian.Uint16(msg[6:8])),
	}, nil
}
