package inject

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestNewSendError_Kind(t *testing.T) {
	tcs := []struct {
		name string
		err  error
		want Kind
	}{
		{name: "EPERM", err: syscall.EPERM, want: KindBlocked},
		{name: "EACCES", err: syscall.EACCES, want: KindBlocked},
		{name: "EHOSTUNREACH", err: syscall.EHOSTUNREACH, want: KindUnreachable},
		{name: "ENETUNREACH", err: syscall.ENETUNREACH, want: KindUnreachable},
		{name: "EMSGSIZE", err: syscall.EMSGSIZE, want: KindTooBig},
		{name: "ENOBUFS", err: syscall.ENOBUFS, want: KindNoBuffer},
		{name: "other errno", err: syscall.EINVAL, want: KindOther},
		{name: "not an errno", err: errors.New("boom"), want: KindOther},
		{
			name: "errno wrapped in a syscall error",
			err:  os.NewSyscallError("sendto", syscall.EPERM),
			want: KindBlocked,
		},
		{
			name: "errno wrapped with fmt",
			err:  fmt.Errorf("write: %w", syscall.EMSGSIZE),
			want: KindTooBig,
		},
	}

	dst := netip.MustParseAddr("192.0.2.1")
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			got := NewSendError(dst, tc.err)
			assert.Equal(t, tc.want, got.Kind)
			assert.Equal(t, dst, got.Dst)
			assert.ErrorIs(t, got, tc.err)
		})
	}
}

func TestSendError_Error(t *testing.T) {
	err := NewSendError(netip.MustParseAddr("192.0.2.1"), syscall.EPERM)
	assert.Equal(
		t,
		"send to 192.0.2.1 (blocked): "+syscall.EPERM.Error(),
		err.Error(),
	)

	var se *SendError
	assert.ErrorAs(t, fmt.Errorf("fake: %w", err), &se)
}

func TestKind_String(t *testing.T) {
	assert.Equal(t, "other", KindOther.String())
	assert.Equal(t, "blocked", KindBlocked.String())
	assert.Equal(t, "unreachable", KindUnreachable.String())
	assert.Equal(t, "too-big", KindTooBig.String())
	assert.Equal(t, "no-buffer", KindNoBuffer.String())
}

// l4ChecksumValid reports whether the transport checksum of p is valid
// over its IPv4 or IPv6 pseudo-header.
func l4ChecksumValid(p Packet) bool {
	var sum uint32
	add := func(b []byte) {
		for i := 0; i+1 < len(b); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(b[i:]))
		}
		if len(b)%2 == 1 {
			sum += uint32(b[len(b)-1]) << 8
		}
	}
	add(p.Src.AsSlice())
	add(p.Dst.AsSlice())
	sum += uint32(p.Proto) + uint32(len(p.L4))
	add(p.L4)
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return sum == 0xffff
}

// onesComplementValid reports whether b, which carries its own Internet
// checksum, sums to 0xffff.
func onesComplementValid(b []byte) bool {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return sum == 0xffff
}

var familyAddrPorts = map[string][2]string{
	"ipv4": {"192.0.2.1:50000", "203.0.113.1:443"},
	"ipv6": {"[2001:db8::1]:50000", "[2001:db8::2]:443"},
}
