package serve

import (
	"errors"
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestRawPacketCapability_Check(t *testing.T) {
	off4 := errors.New("v4 off")
	off6 := errors.New("v6 off")

	tcs := []struct {
		name   string
		v4, v6 error
		ip     net.IP
		want   string
	}{
		{"ipv4 allowed", nil, off6, net.ParseIP("203.0.113.1"), ""},
		{"ipv4-mapped is ipv4", nil, off6, net.ParseIP("::ffff:203.0.113.1"), ""},
		{
			"ipv6 off", nil, off6, net.ParseIP("2001:db8::1"),
			"fake packets are off for ipv6: v6 off",
		},
		{
			"link-local ipv6 off", nil, off6, net.ParseIP("fe80::1"),
			"fake packets are off for ipv6: v6 off",
		},
		{
			"ipv4 off", off4, nil, net.ParseIP("203.0.113.1"),
			"fake packets are off for ipv4: v4 off",
		},
		{
			"ipv4-mapped is ipv4 when ipv4 is off", off4, nil,
			net.ParseIP("::ffff:203.0.113.1"), "fake packets are off for ipv4: v4 off",
		},
		{"ipv6 allowed", off4, nil, net.ParseIP("2001:db8::1"), ""},
		{"nat64 address is ipv6", off4, nil, net.ParseIP("64:ff9b::102:304"), ""},
		{
			"nat64 address with ipv6 off", nil, off6, net.ParseIP("64:ff9b::102:304"),
			"fake packets are off for ipv6: v6 off",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			err := newRawPacketCapability(tc.v4, tc.v6).Check(tc.ip)

			if tc.want == "" {
				assert.NoError(t, err)
				return
			}
			assert.EqualError(t, err, tc.want)
		})
	}
}

func TestRawPacketCapability_CheckUnwrapsReason(t *testing.T) {
	off4 := errors.New("v4 off")
	off6 := errors.New("v6 off")
	caps := newRawPacketCapability(off4, off6)

	assert.ErrorIs(t, caps.Check(net.ParseIP("192.0.2.1")), off4)
	assert.NotErrorIs(t, caps.Check(net.ParseIP("192.0.2.1")), off6)
	assert.ErrorIs(t, caps.Check(net.ParseIP("2001:db8::1")), off6)
}

func TestRawPacketCapability_CheckInvalidDestination(t *testing.T) {
	caps := newRawPacketCapability(nil, nil)

	for name, ip := range map[string]net.IP{"nil": nil, "invalid": {1, 2, 3}} {
		t.Run(name, func(t *testing.T) {
			assert.EqualError(
				t,
				caps.Check(ip),
				"fake packets need a valid destination address",
			)
		})
	}
}
