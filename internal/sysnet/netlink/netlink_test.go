//go:build linux

package netlink

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"golang.org/x/sys/unix"
)

// nlMessage encodes a netlink message the way the kernel sends it.
func nlMessage(typ, flags uint16, seq, pid uint32, payload []byte) []byte {
	b := appendHeader(nil, len(payload), typ, flags, seq)
	binary.NativeEndian.PutUint32(b[12:16], pid)
	b = append(b, payload...)
	return append(b, make([]byte, align(len(b))-len(b))...)
}

func nlU32(v uint32) []byte { return binary.NativeEndian.AppendUint32(nil, v) }

func nlAddr(s string) []byte { return netip.MustParseAddr(s).AsSlice() }

// nlRoute encodes an rtmsg of family, dstLen, table and typ, followed by
// attrs.
func nlRoute(family, dstLen, table, typ uint8, attrs ...[]byte) []byte {
	b := []byte{family, dstLen, 0, 0, table, 0, 0, typ, 0, 0, 0, 0}
	for _, a := range attrs {
		b = append(b, a...)
	}
	return b
}

func nlAttr(typ uint16, val []byte) []byte { return appendAttr(nil, typ, val) }

// nlErrorPayload encodes the payload of an NLMSG_ERROR with errno.
func nlErrorPayload(errno int32) []byte {
	b := binary.NativeEndian.AppendUint32(nil, uint32(-errno))
	// The kernel echoes the request header after the code.
	return append(b, make([]byte, unix.SizeofNlMsghdr)...)
}

func TestEncodeRouteGet(t *testing.T) {
	t.Run("ipv4", func(t *testing.T) {
		b := encodeRouteGet(7, netip.MustParseAddr("192.0.2.1"))
		msgs, err := parseMessages(b)
		require.NoError(t, err)
		require.Len(t, msgs, 1)
		m := msgs[0]
		assert.Equal(t, uint16(unix.RTM_GETROUTE), m.typ)
		assert.Equal(t, uint16(unix.NLM_F_REQUEST), m.flags, "a lookup, not a dump")
		assert.Equal(t, uint32(7), m.seq)
		assert.Equal(t, len(b), int(binary.NativeEndian.Uint32(b[0:4])))

		require.Len(t, m.data, unix.SizeofRtMsg+8)
		assert.Equal(t, []byte{unix.AF_INET, 32, 0, 0, 0, 0, 0, 0}, m.data[:8])
		assert.Equal(
			t,
			uint32(unix.RTM_F_LOOKUP_TABLE),
			binary.NativeEndian.Uint32(m.data[8:12]),
		)
		assert.Equal(
			t,
			nlAttr(unix.RTA_DST, nlAddr("192.0.2.1")),
			m.data[unix.SizeofRtMsg:],
		)
	})

	t.Run("ipv6", func(t *testing.T) {
		b := encodeRouteGet(8, netip.MustParseAddr("2001:db8::1"))
		msgs, err := parseMessages(b)
		require.NoError(t, err)
		require.Len(t, msgs, 1)
		data := msgs[0].data
		assert.Equal(t, []byte{unix.AF_INET6, 128}, data[:2])
		assert.Equal(
			t,
			nlAttr(unix.RTA_DST, nlAddr("2001:db8::1")),
			data[unix.SizeofRtMsg:],
		)
	})
}

func TestParseMessages(t *testing.T) {
	b := append(
		nlMessage(unix.RTM_NEWROUTE, 0, 1, 42, []byte{1, 2, 3}),
		nlMessage(unix.NLMSG_DONE, 2, 1, 42, nil)...,
	)
	msgs, err := parseMessages(b)
	require.NoError(t, err)
	require.Len(t, msgs, 2)
	assert.Equal(t, message{
		typ: unix.RTM_NEWROUTE, seq: 1, pid: 42, data: []byte{1, 2, 3},
	}, msgs[0])
	assert.Equal(t, uint16(unix.NLMSG_DONE), msgs[1].typ)
	assert.Equal(t, uint16(2), msgs[1].flags)

	t.Run("length beyond the buffer", func(t *testing.T) {
		bad := nlMessage(unix.RTM_NEWROUTE, 0, 1, 42, []byte{1, 2, 3, 4})
		_, err := parseMessages(bad[:len(bad)-4])
		assert.Error(t, err)
	})
	t.Run("length below the header", func(t *testing.T) {
		bad := nlMessage(unix.RTM_NEWROUTE, 0, 1, 42, nil)
		binary.NativeEndian.PutUint32(bad[0:4], 8)
		_, err := parseMessages(bad)
		assert.Error(t, err)
	})
}

func TestMessageError(t *testing.T) {
	assert.NoError(t, messageError(message{data: nlErrorPayload(0)}))

	err := messageError(message{data: nlErrorPayload(int32(unix.ENETUNREACH))})
	var errno syscall.Errno
	require.ErrorAs(t, err, &errno)
	assert.Equal(t, unix.ENETUNREACH, errno)
	assert.EqualError(t, err, "netlink: "+unix.ENETUNREACH.Error())

	assert.Error(t, messageError(message{data: []byte{1}}))
}

func TestIsNoRoute(t *testing.T) {
	errOf := func(errno int32) error {
		return messageError(message{data: nlErrorPayload(errno)})
	}
	dst4 := netip.MustParseAddr("192.0.2.1")
	dst6 := netip.MustParseAddr("2001:db8::1")
	for _, dst := range []netip.Addr{dst4, dst6} {
		assert.True(t, IsNoRoute(errOf(int32(unix.ENETUNREACH)), dst), dst)
		assert.True(t, IsNoRoute(errOf(int32(unix.EHOSTUNREACH)), dst), dst)
		assert.True(t, IsNoRoute(errOf(int32(unix.EACCES)), dst), dst)
		assert.False(t, IsNoRoute(errOf(1), dst), "EPERM %s", dst)
		assert.False(t, IsNoRoute(nil, dst), dst)
	}
	assert.True(t, IsNoRoute(errOf(int32(unix.EINVAL)), dst4), "EINVAL ipv4: blackhole")
	assert.False(t, IsNoRoute(errOf(int32(unix.EINVAL)), dst6), "EINVAL ipv6")
}

func TestCollectReply(t *testing.T) {
	route := message{typ: unix.RTM_NEWROUTE, seq: 5, pid: 42, data: []byte{1}}
	otherSeq := message{typ: unix.RTM_NEWROUTE, seq: 4, pid: 42}
	otherPid := message{typ: unix.RTM_NEWROUTE, seq: 5, pid: 43}
	done := message{typ: unix.NLMSG_DONE, seq: 5, pid: 42, data: nlU32(0)}
	fail := message{typ: unix.NLMSG_ERROR, seq: 5, pid: 42, data: nlErrorPayload(22)}
	ack := message{typ: unix.NLMSG_ERROR, seq: 5, pid: 42, data: nlErrorPayload(0)}

	t.Run("lookup ends with its first message", func(t *testing.T) {
		got, ok, err := collectReply(
			nil,
			[]message{otherSeq, otherPid, route, route},
			5,
			42,
			false,
		)
		require.NoError(t, err)
		assert.True(t, ok)
		assert.Equal(t, []message{route}, got)
	})
	t.Run("lookup waits for its message", func(t *testing.T) {
		got, ok, err := collectReply(
			nil,
			[]message{otherSeq, otherPid},
			5,
			42,
			false,
		)
		require.NoError(t, err)
		assert.False(t, ok)
		assert.Empty(t, got)
	})
	t.Run("dump collects until done across receives", func(t *testing.T) {
		got, ok, err := collectReply(nil, []message{route, otherSeq}, 5, 42, true)
		require.NoError(t, err)
		assert.False(t, ok)
		got, ok, err = collectReply(got, []message{route, done, route}, 5, 42, true)
		require.NoError(t, err)
		assert.True(t, ok)
		assert.Equal(t, []message{route, route}, got)
	})
	t.Run("done with an errno fails the dump", func(t *testing.T) {
		failedDone := message{
			typ:  unix.NLMSG_DONE,
			seq:  5,
			pid:  42,
			data: nlErrorPayload(int32(unix.EINVAL))[:4],
		}
		_, ok, err := collectReply(nil, []message{route, failedDone}, 5, 42, true)
		assert.True(t, ok)
		var errno syscall.Errno
		require.ErrorAs(t, err, &errno)
		assert.Equal(t, unix.EINVAL, errno)
	})
	t.Run("done without its errno is an error", func(t *testing.T) {
		shortDone := message{typ: unix.NLMSG_DONE, seq: 5, pid: 42}
		_, ok, err := collectReply(nil, []message{shortDone}, 5, 42, true)
		assert.True(t, ok)
		assert.Error(t, err)
	})
	t.Run("interrupted dump", func(t *testing.T) {
		intr := route
		intr.flags = unix.NLM_F_DUMP_INTR
		_, ok, err := collectReply(nil, []message{route, intr}, 5, 42, true)
		assert.True(t, ok)
		assert.ErrorIs(t, err, errDumpInterrupted)

		intrDone := done
		intrDone.flags = unix.NLM_F_DUMP_INTR
		_, _, err = collectReply(nil, []message{intrDone}, 5, 42, true)
		assert.ErrorIs(t, err, errDumpInterrupted)
	})
	t.Run("error ends the reply", func(t *testing.T) {
		_, ok, err := collectReply(nil, []message{fail}, 5, 42, false)
		assert.True(t, ok)
		assert.Error(t, err)
	})
	t.Run("ack ends the reply without messages", func(t *testing.T) {
		got, ok, err := collectReply(nil, []message{ack}, 5, 42, false)
		require.NoError(t, err)
		assert.True(t, ok)
		assert.Empty(t, got)
	})
	t.Run("payloads are copies", func(t *testing.T) {
		buf := []byte{9}
		m := message{typ: unix.RTM_NEWROUTE, seq: 5, pid: 42, data: buf}
		got, _, err := collectReply(nil, []message{m}, 5, 42, false)
		require.NoError(t, err)
		buf[0] = 0
		assert.Equal(t, []byte{9}, got[0].data)
	})
}

func TestEncodeRouteFIBMatch(t *testing.T) {
	t.Run("ipv4", func(t *testing.T) {
		b := encodeRouteFIBMatch(7, netip.MustParseAddr("10.0.0.1"))
		msgs, err := parseMessages(b)
		require.NoError(t, err)
		require.Len(t, msgs, 1)
		m := msgs[0]
		assert.Equal(t, uint16(unix.RTM_GETROUTE), m.typ)
		assert.Equal(t, uint16(unix.NLM_F_REQUEST), m.flags, "a lookup, not a dump")
		assert.Equal(t, uint32(7), m.seq)
		assert.Equal(t, len(b), int(binary.NativeEndian.Uint32(b[0:4])))

		require.Len(t, m.data, unix.SizeofRtMsg+8)
		assert.Equal(t, []byte{unix.AF_INET, 32, 0, 0, 0, 0, 0, 0}, m.data[:8])
		assert.Equal(
			t,
			uint32(unix.RTM_F_FIB_MATCH),
			binary.NativeEndian.Uint32(m.data[8:12]),
		)
		assert.Equal(t, nlAttr(unix.RTA_DST, nlAddr("10.0.0.1")), m.data[unix.SizeofRtMsg:])
	})

	t.Run("ipv6", func(t *testing.T) {
		b := encodeRouteFIBMatch(8, netip.MustParseAddr("2001:db8::1"))
		msgs, err := parseMessages(b)
		require.NoError(t, err)
		require.Len(t, msgs, 1)
		data := msgs[0].data
		assert.Equal(t, []byte{unix.AF_INET6, 128}, data[:2])
		assert.Equal(
			t,
			uint32(unix.RTM_F_FIB_MATCH),
			binary.NativeEndian.Uint32(data[8:12]),
		)
		assert.Equal(
			t,
			nlAttr(unix.RTA_DST, nlAddr("2001:db8::1")),
			data[unix.SizeofRtMsg:],
		)
	})
}

func TestRouteFromReply(t *testing.T) {
	reply := func(payload []byte) []message {
		return []message{{typ: unix.RTM_NEWROUTE, data: payload}}
	}

	tcs := []struct {
		name    string
		payload []byte
		want    RouteMessage
	}{
		{
			name: "ipv4 via gateway in main",
			payload: nlRoute(unix.AF_INET, 32, 254, unix.RTN_UNICAST,
				nlAttr(unix.RTA_TABLE, nlU32(254)),
				nlAttr(unix.RTA_DST, nlAddr("192.0.2.1")),
				nlAttr(unix.RTA_OIF, nlU32(2)),
				nlAttr(unix.RTA_PREFSRC, nlAddr("10.0.2.15")),
				nlAttr(unix.RTA_GATEWAY, nlAddr("10.0.2.2")),
			),
			want: RouteMessage{
				Family:            unix.AF_INET,
				DestinationLength: 32,
				Type:              unix.RTN_UNICAST,
				Table:             254,
				OutputInterface:   2,
				Destination:       netip.MustParseAddr("192.0.2.1"),
				Gateway:           netip.MustParseAddr("10.0.2.2"),
				PreferredSource:   netip.MustParseAddr("10.0.2.15"),
				OtherAttributes:   []uint16{unix.RTA_PREFSRC},
			},
		},
		{
			name: "RTA_TABLE above 255 overrides rtm_table",
			payload: nlRoute(unix.AF_INET, 32, 252, unix.RTN_UNICAST,
				nlAttr(unix.RTA_TABLE, nlU32(51820)),
				nlAttr(unix.RTA_OIF, nlU32(7)),
			),
			want: RouteMessage{
				Family:            unix.AF_INET,
				DestinationLength: 32,
				Type:              unix.RTN_UNICAST,
				Table:             51820,
				OutputInterface:   7,
			},
		},
		{
			name: "rtm_table without RTA_TABLE",
			payload: nlRoute(
				unix.AF_INET,
				32,
				100,
				unix.RTN_UNICAST,
				nlAttr(unix.RTA_OIF, nlU32(3)),
			),
			want: RouteMessage{
				Family:            unix.AF_INET,
				DestinationLength: 32,
				Type:              unix.RTN_UNICAST,
				Table:             100,
				OutputInterface:   3,
			},
		},
		{
			name: "default route has no RTA_DST",
			payload: nlRoute(unix.AF_INET6, 0, 254, unix.RTN_UNICAST,
				nlAttr(unix.RTA_GATEWAY, nlAddr("fe80::1")),
				nlAttr(unix.RTA_OIF, nlU32(2)),
			),
			want: RouteMessage{
				Family:          unix.AF_INET6,
				Type:            unix.RTN_UNICAST,
				Table:           254,
				OutputInterface: 2,
				Gateway:         netip.MustParseAddr("fe80::1"),
			},
		},
		{
			name: "multipath route has no RTA_OIF",
			payload: nlRoute(unix.AF_INET, 12, 254, unix.RTN_UNICAST,
				nlAttr(unix.RTA_DST, nlAddr("172.16.0.0")),
				nlAttr(unix.RTA_MULTIPATH, []byte{8, 0, 0, 0, 2, 0, 0, 0}),
			),
			want: RouteMessage{
				Family:            unix.AF_INET,
				DestinationLength: 12,
				Type:              unix.RTN_UNICAST,
				Table:             254,
				Destination:       netip.MustParseAddr("172.16.0.0"),
				OtherAttributes:   []uint16{unix.RTA_MULTIPATH},
			},
		},
		{
			name: "RTA_VIA",
			payload: nlRoute(unix.AF_INET, 32, 254, unix.RTN_UNICAST,
				nlAttr(unix.RTA_OIF, nlU32(2)),
				nlAttr(unix.RTA_VIA, append([]byte{unix.AF_INET6, 0}, nlAddr("fe80::1")...)),
			),
			want: RouteMessage{
				Family:            unix.AF_INET,
				DestinationLength: 32,
				Type:              unix.RTN_UNICAST,
				Table:             254,
				OutputInterface:   2,
				Via:               true,
				OtherAttributes:   []uint16{unix.RTA_VIA},
			},
		},
		{
			name: "nested and byte-order flags are masked",
			payload: nlRoute(unix.AF_INET, 32, 254, unix.RTN_UNICAST,
				nlAttr(unix.RTA_OIF|0x8000|0x4000, nlU32(2)),
				nlAttr(99, []byte{1, 2, 3}),
			),
			want: RouteMessage{
				Family:            unix.AF_INET,
				DestinationLength: 32,
				Type:              unix.RTN_UNICAST,
				Table:             254,
				OutputInterface:   2,
				OtherAttributes:   []uint16{99},
			},
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			got, err := routeFromReply(reply(tc.payload))
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestRouteFromReply_Errors(t *testing.T) {
	reply := func(payload []byte) []message {
		return []message{{typ: unix.RTM_NEWROUTE, data: payload}}
	}

	tcs := []struct {
		name    string
		reply   []message
		wantMsg string
	}{
		{
			name:    "short route message",
			reply:   reply([]byte{unix.AF_INET}),
			wantMsg: "short route message",
		},
		{
			name: "bad attribute",
			reply: reply(
				append(nlRoute(unix.AF_INET, 32, 254, unix.RTN_UNICAST), 0xff, 0, 4, 0),
			),
			wantMsg: "bad attribute",
		},
		{
			name:    "no message",
			wantMsg: "no route in the reply",
		},
		{
			name:    "not a route message",
			reply:   []message{{typ: unix.NLMSG_DONE}},
			wantMsg: "no route in the reply",
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			_, err := routeFromReply(tc.reply)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantMsg)
		})
	}
}

func TestEncodeRouteDump(t *testing.T) {
	msgs, err := parseMessages(encodeRouteDump(4, netutil.FamilyV6))
	require.NoError(t, err)
	require.Len(t, msgs, 1)
	m := msgs[0]
	assert.Equal(t, uint16(unix.RTM_GETROUTE), m.typ)
	assert.Equal(t, uint16(unix.NLM_F_REQUEST|unix.NLM_F_DUMP), m.flags)
	require.Len(t, m.data, unix.SizeofRtMsg)
	assert.Equal(t, uint8(unix.AF_INET6), m.data[0])
	assert.Equal(t, make([]byte, unix.SizeofRtMsg-1), m.data[1:])
}

// TestMessageError_Errno checks that the error of an NLMSG_ERROR wraps the
// kernel's errno, so that callers can test it with errors.Is against the
// syscall constants, as route.IsNotExist does.
func TestMessageError_Errno(t *testing.T) {
	for _, errno := range []syscall.Errno{
		syscall.ESRCH, syscall.ENOENT, syscall.EEXIST, syscall.EADDRNOTAVAIL, syscall.ENODEV,
	} {
		err := messageError(message{data: nlErrorPayload(int32(errno))})
		assert.True(t, errors.Is(err, errno), errno)
		assert.EqualError(t, err, "netlink: "+errno.Error())
	}
}
