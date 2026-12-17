//go:build linux

package netlink

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// parseOneRequest parses b, an encoded request, as exactly one netlink
// message whose length field covers all of b.
func parseOneRequest(t *testing.T, b []byte) message {
	t.Helper()
	msgs, err := parseMessages(b)
	require.NoError(t, err)
	require.Len(t, msgs, 1)
	assert.Equal(t, len(b), int(binary.NativeEndian.Uint32(b[0:4])))
	return msgs[0]
}

const (
	addFlags = unix.NLM_F_REQUEST | unix.NLM_F_ACK | unix.NLM_F_CREATE | unix.NLM_F_EXCL
	delFlags = unix.NLM_F_REQUEST | unix.NLM_F_ACK
)

func TestEncodeAddressModify(t *testing.T) {
	tcs := []struct {
		name      string
		addr      AddressMessage
		add       bool
		wantTyp   uint16
		wantFlags uint16
		wantHdr   []byte
		wantAttrs []byte
	}{
		{
			name: "add ipv4 with peer",
			addr: AddressMessage{
				Index:        7,
				Local:        netip.MustParseAddr("10.200.0.1"),
				Peer:         netip.MustParseAddr("10.200.0.2"),
				PrefixLength: 32,
			},
			add:       true,
			wantTyp:   unix.RTM_NEWADDR,
			wantFlags: addFlags,
			wantHdr:   append([]byte{unix.AF_INET, 32, 0, 0}, nlU32(7)...),
			wantAttrs: append(
				nlAttr(unix.IFA_LOCAL, nlAddr("10.200.0.1")),
				nlAttr(unix.IFA_ADDRESS, nlAddr("10.200.0.2"))...,
			),
		},
		{
			name: "delete ipv4 without peer",
			addr: AddressMessage{
				Index:        3,
				Local:        netip.MustParseAddr("192.0.2.1"),
				PrefixLength: 24,
			},
			wantTyp:   unix.RTM_DELADDR,
			wantFlags: delFlags,
			wantHdr:   append([]byte{unix.AF_INET, 24, 0, 0}, nlU32(3)...),
			wantAttrs: append(
				nlAttr(unix.IFA_LOCAL, nlAddr("192.0.2.1")),
				nlAttr(unix.IFA_ADDRESS, nlAddr("192.0.2.1"))...,
			),
		},
		{
			name: "add ipv6",
			addr: AddressMessage{
				Index:        4,
				Local:        netip.MustParseAddr("fd00::1"),
				PrefixLength: 64,
			},
			add:       true,
			wantTyp:   unix.RTM_NEWADDR,
			wantFlags: addFlags,
			wantHdr:   append([]byte{unix.AF_INET6, 64, 0, 0}, nlU32(4)...),
			wantAttrs: append(
				nlAttr(unix.IFA_LOCAL, nlAddr("fd00::1")),
				nlAttr(unix.IFA_ADDRESS, nlAddr("fd00::1"))...,
			),
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			m := parseOneRequest(t, encodeAddressModify(9, tc.addr, tc.add))
			assert.Equal(t, tc.wantTyp, m.typ)
			assert.Equal(t, tc.wantFlags, m.flags)
			assert.Equal(t, uint32(9), m.seq)
			require.GreaterOrEqual(t, len(m.data), unix.SizeofIfAddrmsg)
			assert.Equal(t, tc.wantHdr, m.data[:unix.SizeofIfAddrmsg])
			assert.Equal(t, tc.wantAttrs, m.data[unix.SizeofIfAddrmsg:])
		})
	}
}

func TestEncodeLinkSetUp(t *testing.T) {
	tcs := []struct {
		name      string
		up        bool
		wantFlags uint32
	}{
		{name: "up", up: true, wantFlags: unix.IFF_UP},
		{name: "down", up: false, wantFlags: 0},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			m := parseOneRequest(t, encodeLinkSetUp(5, 12, tc.up))
			assert.Equal(t, uint16(unix.RTM_NEWLINK), m.typ)
			assert.Equal(t, uint16(delFlags), m.flags, "no create for an existing link")
			assert.Equal(t, uint32(5), m.seq)
			require.Len(t, m.data, unix.SizeofIfInfomsg)
			assert.Equal(t, []byte{0, 0, 0, 0}, m.data[0:4])
			assert.Equal(t, uint32(12), binary.NativeEndian.Uint32(m.data[4:8]))
			assert.Equal(t, tc.wantFlags, binary.NativeEndian.Uint32(m.data[8:12]))
			assert.Equal(t, uint32(unix.IFF_UP), binary.NativeEndian.Uint32(m.data[12:16]),
				"only IFF_UP changes")
		})
	}
}

func TestEncodeLinkAddrGenModeNone(t *testing.T) {
	m := parseOneRequest(t, encodeLinkAddrGenModeNone(5, 12))
	assert.Equal(t, uint16(unix.RTM_NEWLINK), m.typ)
	assert.Equal(t, uint16(delFlags), m.flags, "no create for an existing link")
	assert.Equal(t, uint32(5), m.seq)

	wantHdr := make([]byte, unix.SizeofIfInfomsg) // no flags, no change
	binary.NativeEndian.PutUint32(wantHdr[4:8], 12)
	require.Greater(t, len(m.data), unix.SizeofIfInfomsg)
	assert.Equal(t, wantHdr, m.data[:unix.SizeofIfInfomsg])

	// IFLA_AF_SPEC (nested) { AF_INET6 (nested) { ADDR_GEN_MODE u8 = 1 } },
	// each attribute padded to 4 bytes.
	var want []byte
	want = binary.NativeEndian.AppendUint16(want, 4+4+4+4) // IFLA_AF_SPEC
	want = binary.NativeEndian.AppendUint16(want, 26|0x8000)
	want = binary.NativeEndian.AppendUint16(want, 4+4+4) // AF_INET6
	want = binary.NativeEndian.AppendUint16(want, 10|0x8000)
	want = binary.NativeEndian.AppendUint16(want, 4+1) // IFLA_INET6_ADDR_GEN_MODE
	want = binary.NativeEndian.AppendUint16(want, 8)
	want = append(want, 1, 0, 0, 0)
	assert.Equal(t, want, m.data[unix.SizeofIfInfomsg:])
}
