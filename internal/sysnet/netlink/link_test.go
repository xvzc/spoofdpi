package netlink

import (
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/netutil"
)

// nlLink encodes an ifinfomsg of arphrd, index and flags, with the name
// and, when kind is not empty, IFLA_LINKINFO/IFLA_INFO_KIND.
func nlLink(arphrd uint16, index int, flags uint32, name, kind string) []byte {
	b := []byte{0, 0}
	b = binary.NativeEndian.AppendUint16(b, arphrd)
	b = binary.NativeEndian.AppendUint32(b, uint32(int32(index)))
	b = binary.NativeEndian.AppendUint32(b, flags)
	b = binary.NativeEndian.AppendUint32(b, 0)
	b = append(b, nlAttr(iflaIfname, append([]byte(name), 0))...)
	if kind != "" {
		info := nlAttr(iflaInfoKind, append([]byte(kind), 0))
		b = append(b, nlAttr(iflaLinkinfo|0x8000, info)...)
	}
	return b
}

func TestEncodeLinkGet(t *testing.T) {
	msgs, err := parseMessages(encodeLinkGet(3, 7))
	require.NoError(t, err)
	require.Len(t, msgs, 1)
	m := msgs[0]
	assert.Equal(t, uint16(rtmGetLink), m.typ)
	assert.Equal(t, uint16(nlmFRequest), m.flags)
	assert.Equal(t, uint32(3), m.seq)
	require.Len(t, m.data, ifinfomsgLen)
	assert.Equal(t, uint32(7), binary.NativeEndian.Uint32(m.data[4:8]))
}

func TestEncodeRouteDump(t *testing.T) {
	msgs, err := parseMessages(encodeRouteDump(4, netutil.FamilyV6))
	require.NoError(t, err)
	require.Len(t, msgs, 1)
	m := msgs[0]
	assert.Equal(t, uint16(rtmGetRoute), m.typ)
	assert.Equal(t, uint16(nlmFRequest|nlmFDump), m.flags)
	require.Len(t, m.data, rtmsgLen)
	assert.Equal(t, uint8(linuxAFInet6), m.data[0])
	assert.Equal(t, make([]byte, rtmsgLen-1), m.data[1:])
}

func TestLinkFromReply(t *testing.T) {
	const up = 0x1
	tcs := []struct {
		name    string
		payload []byte
		want    LinkMessage
	}{
		{
			name:    "ethernet without kind",
			payload: nlLink(arphrdEther, 2, up, "eth0", ""),
			want:    LinkMessage{Index: 2, Name: "eth0", Type: arphrdEther, Flags: up},
		},
		{
			name:    "wireguard kind in IFLA_LINKINFO",
			payload: nlLink(arphrdNone, 7, up|iffPointopoint, "wg0", "wireguard"),
			want: LinkMessage{
				Index: 7,
				Name:  "wg0",
				Type:  arphrdNone,
				Flags: up | iffPointopoint,
				Kind:  "wireguard",
			},
		},
		{
			name:    "loopback",
			payload: nlLink(arphrdLoopback, 1, up|iffLoopback, "lo", ""),
			want: LinkMessage{
				Index: 1, Name: "lo", Type: arphrdLoopback, Flags: up | iffLoopback,
			},
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			reply := []message{{typ: rtmNewLink, data: tc.payload}}
			got, err := linkFromReply(reply, tc.want.Index)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestLinkFromReply_Errors(t *testing.T) {
	eth0 := nlLink(arphrdEther, 2, 0, "eth0", "")
	tcs := []struct {
		name    string
		reply   []message
		wantMsg string
	}{
		{name: "no message", wantMsg: "no link in the reply"},
		{
			name:    "not a link message",
			reply:   []message{{typ: rtmNewRoute, data: eth0}},
			wantMsg: "no link in the reply",
		},
		{
			name: "other link",
			reply: []message{
				{typ: rtmNewLink, data: nlLink(arphrdEther, 3, 0, "eth1", "")},
			},
			wantMsg: "reply for link 3",
		},
		{
			name:    "short message",
			reply:   []message{{typ: rtmNewLink, data: eth0[:8]}},
			wantMsg: "short link message",
		},
		{
			name: "bad nested attribute",
			reply: []message{{typ: rtmNewLink, data: append(
				nlLink(arphrdEther, 2, 0, "eth0", ""),
				nlAttr(iflaLinkinfo, []byte{0xff, 0, 1, 0})...,
			)}},
			wantMsg: "bad attribute",
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			_, err := linkFromReply(tc.reply, 2)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantMsg)
		})
	}
}

func TestLinkTypeName(t *testing.T) {
	assert.Equal(t, "ARPHRD_ETHER", LinkTypeName(arphrdEther))
	assert.Equal(t, "ARPHRD_NONE", LinkTypeName(arphrdNone))
	assert.Equal(t, "ARPHRD_32", LinkTypeName(32))
}
