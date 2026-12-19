package intercept

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/mdlayher/netlink"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/packetio/capture"
	"github.com/xvzc/spoofdpi/internal/packetio/inject"
	"github.com/xvzc/spoofdpi/internal/testutil"
	"golang.org/x/sys/unix"
)

func TestOpenError(t *testing.T) {
	tcs := []struct {
		name    string
		err     error
		root    bool
		want    error
		notWant []error
	}{
		{
			name: "permission denied, not root",
			err:  unix.EPERM,
			want: ErrNeedsRoot,
		},
		{
			name:    "permission denied, root",
			err:     unix.EPERM,
			root:    true,
			want:    ErrBusy,
			notWant: []error{ErrNeedsRoot},
		},
		{
			name:    "busy",
			err:     fmt.Errorf("could not bind: %w", unix.EBUSY),
			want:    ErrBusy,
			notWant: []error{ErrNeedsRoot},
		},
		{
			name:    "another error",
			err:     unix.ENOENT,
			root:    true,
			want:    unix.ENOENT,
			notWant: []error{ErrNeedsRoot, ErrBusy},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			err := openError("bind nfqueue 1", tc.err, tc.root)
			assert.ErrorIs(t, err, tc.want)
			assert.ErrorIs(t, err, tc.err)
			for _, e := range tc.notWant {
				assert.NotErrorIs(t, err, e)
			}
			assert.True(t, strings.HasPrefix(err.Error(), "bind nfqueue 1: "), err.Error())
		})
	}
}

func TestNfqueuePump_ReceiveFailed(t *testing.T) {
	t.Run("a failure is returned by every run", func(t *testing.T) {
		p := &nfqueuePump{failed: make(chan struct{}), closed: make(chan struct{})}
		assert.Equal(t, 1, p.receiveFailed(errors.New("boom")), "stop receiving")
		assert.Equal(t, 1, p.receiveFailed(errors.New("again")))
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		for _, ctx := range []context.Context{context.Background(), ctx, ctx} {
			assert.ErrorContains(t, p.run(ctx, nil), "boom",
				"even with a done context")
		}
	})

	t.Run("a timeout goes on", func(t *testing.T) {
		p := &nfqueuePump{failed: make(chan struct{}), closed: make(chan struct{})}
		timeout := &netlink.OpError{Op: "receive", Err: os.ErrDeadlineExceeded}
		assert.Equal(t, 0, p.receiveFailed(timeout))
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		assert.NoError(t, p.run(ctx, nil))
	})

	t.Run("an error after close stops quietly", func(t *testing.T) {
		p := &nfqueuePump{failed: make(chan struct{}), closed: make(chan struct{})}
		close(p.closed)
		assert.Equal(t, 1, p.receiveFailed(errors.New("closed")))
		assert.NoError(t, p.run(context.Background(), nil))
	})
}

func TestSenderControl_RequireRoot(t *testing.T) {
	testutil.RequireRoot(t)
	ln, err := (&net.ListenConfig{Control: SenderControl(testMark)}).
		Listen(context.Background(), "tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()

	raw, err := ln.(*net.TCPListener).SyscallConn()
	require.NoError(t, err)
	var mark int
	var markErr error
	require.NoError(t, raw.Control(func(fd uintptr) {
		mark, markErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK)
	}))
	require.NoError(t, markErr)
	assert.Equal(t, testMark, mark)
}

// testMark is the mark of the packets the root tests send themselves.
const testMark = 0x30d5

// childEnv, when set, makes the test binary open an Interceptor of
// DefaultPort, print childReady and wait to be killed. It closes the
// Interceptor and exits when its standard input ends, so that a parent
// that dies first leaves no table and queue behind.
const childEnv = "INTERCEPT_TEST_CHILD"

const childReady = "ready"

func TestMain(m *testing.M) {
	if os.Getenv(childEnv) != "" {
		i := New(Options{Port: DefaultPort, QueueNum: DefaultQueueNum, Mark: testMark})
		if err := i.Open(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println(childReady)
		_, _ = io.Copy(io.Discard, os.Stdin)
		i.Close()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// listTable returns the table of the Interceptors, as the kernel holds it,
// read on a connection of its own.
func listTable(t *testing.T) (*nftables.Table, error) {
	t.Helper()
	c, err := nftables.New()
	require.NoError(t, err)
	return c.ListTableOfFamily(tableName, nftables.TableFamilyINet)
}

// requireOwnedTable fails t unless the table exists with the owner flag.
func requireOwnedTable(t *testing.T) {
	t.Helper()
	table, err := listTable(t)
	require.NoError(t, err)
	require.NotZero(t, table.Flags&nftables.TableFlagOwner, "flags %#x", table.Flags)
}

// tableGone reports whether the table does not exist.
func tableGone(t *testing.T) bool {
	_, err := listTable(t)
	return errors.Is(err, unix.ENOENT)
}

func TestInterceptor_OwnerTable_RequireRoot(t *testing.T) {
	testutil.RequireRoot(t)

	t.Run("open and closed", func(t *testing.T) {
		i := New(Options{Port: DefaultPort, QueueNum: DefaultQueueNum, Mark: testMark})
		require.NoError(t, i.Open())
		assert.Equal(t, "nfqueue 12501", i.String())
		requireOwnedTable(t)

		i.Close()
		assert.True(t, tableGone(t), "the table is deleted on Close")
	})

	t.Run("killed", func(t *testing.T) {
		bin, err := os.Executable()
		require.NoError(t, err)
		child := exec.Command(bin, "-test.run=^$")
		child.Env = append(os.Environ(), childEnv+"=1")
		child.Stderr = os.Stderr
		// Both end the child with the test binary, should it die first.
		child.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
		stdin, err := child.StdinPipe()
		require.NoError(t, err)
		stdout, err := child.StdoutPipe()
		require.NoError(t, err)
		require.NoError(t, child.Start())
		t.Cleanup(func() {
			_ = stdin.Close()
			_ = child.Process.Kill()
			_ = child.Wait()
		})

		line, err := bufio.NewReader(stdout).ReadString('\n')
		require.NoError(t, err, "the child failed to open")
		require.Equal(t, childReady+"\n", line)
		requireOwnedTable(t)

		require.NoError(t, child.Process.Signal(syscall.SIGKILL))
		_ = child.Wait()
		assert.Eventually(t, func() bool { return tableGone(t) },
			2*time.Second, 50*time.Millisecond,
			"the kernel deletes the table of a killed process")
	})
}

// listenLoopback listens on 127.0.0.2, so that the SYN/ACKs the server
// sends to a client on 127.0.0.1 come from another address than they go
// to, and serves each connection with serve. It returns the port, and
// closes the listener when t ends.
func listenLoopback(t *testing.T, serve func(net.Conn)) uint16 {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.2:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				serve(c)
			}()
		}
	}()
	return uint16(ln.Addr().(*net.TCPAddr).Port)
}

// echo writes back what it reads.
func echo(c net.Conn) { _, _ = io.Copy(c, c) }

// dialLoopback connects from 127.0.0.1 to port of 127.0.0.2, with control
// on the socket if not nil, and closes the connection when t ends.
func dialLoopback(
	t *testing.T,
	port uint16,
	control func(network, address string, c syscall.RawConn) error,
) net.Conn {
	t.Helper()
	d := net.Dialer{
		LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)},
		Control:   control,
		Timeout:   5 * time.Second,
	}
	c, err := d.Dial("tcp4", netip.AddrPortFrom(
		netip.AddrFrom4([4]byte{127, 0, 0, 2}), port).String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })
	require.NoError(t, c.SetDeadline(time.Now().Add(10*time.Second)))
	return c
}

// localPort returns the local port of c.
func localPort(c net.Conn) uint16 {
	return uint16(c.LocalAddr().(*net.TCPAddr).Port)
}

// openLoopback opens an Interceptor of the loopback traffic to port, runs
// it with h until t ends, and returns once its pump hands packets to h.
func openLoopback(
	t *testing.T,
	port uint16,
	h Handler,
	onSynAck func(capture.SynAck),
) *Interceptor {
	t.Helper()
	i := New(Options{
		Port:     port,
		QueueNum: DefaultQueueNum,
		Mark:     testMark,
		Loopback: true,
	})
	if onSynAck != nil {
		require.NoError(t, i.StartSynAcks(netutil.NewFamilySet(netutil.FamilyV4), onSynAck))
	}
	require.NoError(t, i.Open())

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- i.Run(ctx, h) }()
	t.Cleanup(func() {
		cancel()
		assert.NoError(t, <-done)
		i.Close()
	})

	p, ok := i.pump.(*nfqueuePump)
	require.True(t, ok)
	require.Eventually(t, func() bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.fn != nil
	}, 2*time.Second, time.Millisecond, "the run starts")
	return i
}

// packetLog records the packets a Handler sees.
type packetLog struct {
	mu      sync.Mutex
	packets []TCPPacket
}

func (l *packetLog) add(p TCPPacket) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.packets = append(l.packets, p)
}

// from returns the packets seen from the local port.
func (l *packetLog) from(port uint16) []TCPPacket {
	l.mu.Lock()
	defer l.mu.Unlock()
	var ps []TCPPacket
	for _, p := range l.packets {
		if p.Src.Port() == port {
			ps = append(ps, p)
		}
	}
	return ps
}

// dataFrom returns the packets with a payload seen from the local port.
func (l *packetLog) dataFrom(port uint16) []TCPPacket {
	var ps []TCPPacket
	for _, p := range l.from(port) {
		if len(p.TCP.Payload) > 0 {
			ps = append(ps, p)
		}
	}
	return ps
}

// readFull reads len(want) bytes from c and checks they are want.
func readFull(t *testing.T, c net.Conn, want string) {
	t.Helper()
	buf := make([]byte, len(want))
	_, err := io.ReadFull(c, buf)
	require.NoError(t, err)
	require.Equal(t, want, string(buf))
}

func TestInterceptor_Loopback_RequireRoot(t *testing.T) {
	testutil.RequireRoot(t)

	sender, err := inject.Open(netutil.FamilyV4, inject.Options{
		Control: SenderControl(testMark),
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = sender.Close() })

	// The server reports the first 5 bytes it reads.
	received := make(chan string, 1)
	port := listenLoopback(t, func(c net.Conn) {
		buf := make([]byte, 5)
		if _, err := io.ReadFull(c, buf); err == nil {
			received <- string(buf)
		}
	})

	const resendHopLimit = 63
	var log packetLog
	resendErr := make(chan error, 1)
	synAcks := make(chan capture.SynAck, 1)
	dropped := false
	openLoopback(t, port, func(p TCPPacket) Verdict {
		log.add(p)
		if dropped || len(p.TCP.Payload) == 0 {
			return Accept
		}
		// Drop the first data packet and send another payload of its length
		// at its sequence number in its place, marked: the server reads the
		// payload of the first copy that reaches it.
		dropped = true
		pkt, err := inject.TCPPacket(inject.TCPSegment{
			Src:      p.Src,
			Dst:      p.Dst,
			Seq:      p.TCP.Seq,
			Ack:      p.TCP.Ack,
			HopLimit: resendHopLimit,
			Payload:  bytes.ToUpper(p.TCP.Payload),
		})
		if err == nil {
			err = sender.Send(pkt)
		}
		resendErr <- err
		return Drop
	}, func(sa capture.SynAck) {
		select {
		case synAcks <- sa:
		default: // a retransmitted SYN/ACK
		}
	})

	c := dialLoopback(t, port, nil)
	client := localPort(c)
	_, err = c.Write([]byte("hello"))
	require.NoError(t, err)

	select {
	case err := <-resendErr:
		require.NoError(t, err, "resend")
	case <-time.After(5 * time.Second):
		require.Fail(t, "the handler saw no data packet")
	}
	select {
	case got := <-received:
		assert.Equal(t, "HELLO", got, "the marked resend reaches the server first")
	case <-time.After(5 * time.Second):
		require.Fail(t, "the server read nothing")
	}

	seen := log.from(client)
	require.NotEmpty(t, seen)
	assert.True(t, seen[0].TCP.SYN && !seen[0].TCP.ACK, "the handler sees the SYN first")
	assert.Equal(
		t,
		netip.MustParseAddrPort(fmt.Sprintf("127.0.0.2:%d", port)),
		seen[0].Dst,
	)
	data := log.dataFrom(client)
	require.NotEmpty(t, data)
	assert.Equal(t, "hello", string(data[0].TCP.Payload))
	for _, p := range seen {
		assert.NotEqual(t, uint8(resendHopLimit), p.HopLimit,
			"a marked packet is never queued")
	}

	select {
	case sa := <-synAcks:
		assert.Equal(t, port, sa.SrcPort)
		assert.Equal(t, client, sa.DstPort)
		assert.Equal(t, "127.0.0.2", sa.Src.String())
		assert.Equal(t, "127.0.0.1", sa.Dst.String())
	default:
		assert.Fail(t, "the SYN/ACK did not reach fn")
	}
}

// trackConnections makes conntrack track the connections of this network
// namespace until t ends, as the Interceptor's table would: it installs an
// owned table whose only chain, not a base chain, sees no packets, and
// holds a rule with a ct expression.
func trackConnections(t *testing.T) {
	t.Helper()
	c, err := nftables.New(nftables.AsLasting())
	require.NoError(t, err)
	table := c.AddTable(&nftables.Table{
		Name:   "spoofdpi_track",
		Family: nftables.TableFamilyINet,
		Flags:  nftables.TableFlagOwner,
	})
	chain := c.AddChain(&nftables.Chain{Name: "track", Table: table})
	c.AddRule(&nftables.Rule{Table: table, Chain: chain, Exprs: []expr.Any{
		&expr.Ct{Register: 1, Key: expr.CtKeySTATE},
	}})
	require.NoError(t, c.Flush())
	t.Cleanup(func() {
		c.DelTable(table)
		assert.NoError(t, c.Flush())
		_ = c.CloseLasting()
	})
}

func TestInterceptor_FirstPackets_RequireRoot(t *testing.T) {
	testutil.RequireRoot(t)

	t.Run("a connection opened before Open", func(t *testing.T) {
		// The connection must be tracked from its start, or conntrack picks
		// it up mid-stream once the table needs it, and it is queued.
		trackConnections(t)
		// It must also have no accounting: the table turns accounting on
		// for good, so an earlier test may have left it on.
		const acct = "/proc/sys/net/netfilter/nf_conntrack_acct"
		was, err := os.ReadFile(acct)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(acct, []byte("0\n"), 0o644))
		t.Cleanup(func() { _ = os.WriteFile(acct, was, 0o644) })

		port := listenLoopback(t, echo)
		c := dialLoopback(t, port, nil)

		var log packetLog
		openLoopback(t, port, func(p TCPPacket) Verdict {
			log.add(p)
			return Accept
		}, nil)

		_, err = c.Write([]byte("x"))
		require.NoError(t, err)
		readFull(t, c, "x")
		assert.Empty(t, log.from(localPort(c)))
	})

	t.Run("nothing after the server's first reply", func(t *testing.T) {
		port := listenLoopback(t, echo)
		var log packetLog
		openLoopback(t, port, func(p TCPPacket) Verdict {
			log.add(p)
			return Accept
		}, nil)

		c := dialLoopback(t, port, nil)
		_, err := c.Write([]byte("a"))
		require.NoError(t, err)
		readFull(t, c, "a")
		_, err = c.Write([]byte("b"))
		require.NoError(t, err)
		readFull(t, c, "b")

		var payloads []string
		for _, p := range log.dataFrom(localPort(c)) {
			payloads = append(payloads, string(p.TCP.Payload))
		}
		assert.Equal(t, []string{"a"}, payloads)
	})

	t.Run("a write larger than the MSS", func(t *testing.T) {
		port := listenLoopback(t, func(c net.Conn) { _, _ = io.Copy(io.Discard, c) })
		var log packetLog
		openLoopback(t, port, func(p TCPPacket) Verdict {
			log.add(p)
			return Accept
		}, nil)

		c := dialLoopback(t, port, func(_, _ string, rc syscall.RawConn) error {
			var err error
			ctlErr := rc.Control(func(fd uintptr) {
				err = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_MAXSEG, 1000)
			})
			return errors.Join(ctlErr, err)
		})
		mss, err := netutil.MSS(c)
		require.NoError(t, err)
		_, err = c.Write(make([]byte, 64<<10))
		require.NoError(t, err)

		require.Eventually(t, func() bool {
			return len(log.dataFrom(localPort(c))) >= 2
		}, 5*time.Second, 10*time.Millisecond, "the first flight is queued")
		for _, p := range log.dataFrom(localPort(c)) {
			assert.LessOrEqual(t, len(p.TCP.Payload), mss)
		}
	})

	t.Run("handler calls are serial", func(t *testing.T) {
		port := listenLoopback(t, echo)
		var inFlight, most, calls atomic.Int32
		openLoopback(t, port, func(TCPPacket) Verdict {
			n := inFlight.Add(1)
			for {
				m := most.Load()
				if n <= m || most.CompareAndSwap(m, n) {
					break
				}
			}
			calls.Add(1)
			time.Sleep(time.Millisecond)
			inFlight.Add(-1)
			return Accept
		}, nil)

		conns := make([]net.Conn, 8)
		for n := range conns {
			conns[n] = dialLoopback(t, port, nil)
		}
		var wg sync.WaitGroup
		for _, c := range conns {
			wg.Go(func() {
				_, err := c.Write([]byte("x"))
				assert.NoError(t, err)
				_, err = io.ReadFull(c, make([]byte, 1))
				assert.NoError(t, err)
			})
		}
		wg.Wait()
		assert.GreaterOrEqual(t, calls.Load(), int32(8*3), "SYN, ACK and data of each")
		assert.Equal(t, int32(1), most.Load())
	})
}
