//go:build windows && amd64

package windivert

import (
	"testing"
	"unsafe"

	"github.com/stretchr/testify/assert"
)

func TestAddress_Layout(t *testing.T) {
	var a Address
	assert.Equal(t, uintptr(0), unsafe.Offsetof(a.Timestamp))
	assert.Equal(t, uintptr(8), unsafe.Offsetof(a.bits))
	assert.Equal(t, uintptr(16), unsafe.Offsetof(a.data))
	assert.Equal(t, uintptr(8), unsafe.Alignof(a))
}

func TestAddress_Flags(t *testing.T) {
	tcs := []struct {
		name string
		bit  uint
		get  func(*Address) bool
		set  func(*Address, bool)
	}{
		{"sniffed", 16, (*Address).Sniffed, (*Address).SetSniffed},
		{"outbound", 17, (*Address).Outbound, (*Address).SetOutbound},
		{"loopback", 18, (*Address).Loopback, (*Address).SetLoopback},
		{"impostor", 19, (*Address).Impostor, (*Address).SetImpostor},
		{"ipv6", 20, (*Address).IPv6, (*Address).SetIPv6},
		{"ip checksum", 21, (*Address).IPChecksum, (*Address).SetIPChecksum},
		{"tcp checksum", 22, (*Address).TCPChecksum, (*Address).SetTCPChecksum},
		{"udp checksum", 23, (*Address).UDPChecksum, (*Address).SetUDPChecksum},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var a Address
			assert.False(t, tc.get(&a))

			tc.set(&a, true)
			assert.True(t, tc.get(&a))
			assert.Equal(t, uint32(1)<<tc.bit, a.bits)

			tc.set(&a, false)
			assert.False(t, tc.get(&a))
			assert.Zero(t, a.bits)
		})
	}

	t.Run("other bits kept", func(t *testing.T) {
		a := Address{bits: 0xFFFFFFFF}
		for _, tc := range tcs {
			tc.set(&a, false)
		}
		assert.Equal(t, uint32(0xFF00FFFF), a.bits)
		assert.Equal(t, Layer(0xFF), a.Layer())
		assert.Equal(t, uint8(0xFF), a.Event())

		for _, tc := range tcs {
			tc.set(&a, true)
		}
		assert.Equal(t, uint32(0xFFFFFFFF), a.bits)
	})
}

func TestAddress_LayerEvent(t *testing.T) {
	a := Address{bits: 0x00FF0402}
	assert.Equal(t, Layer(2), a.Layer())
	assert.Equal(t, uint8(4), a.Event())

	var zero Address
	assert.Equal(t, LayerNetwork, zero.Layer())
	assert.Zero(t, zero.Event())
}

func TestAddress_IfIdx(t *testing.T) {
	var a Address
	a.SetIfIdx(0x01020304)
	a.SetSubIfIdx(0x0A0B0C0D)

	assert.Equal(t, uint32(0x01020304), a.IfIdx())
	assert.Equal(t, uint32(0x0A0B0C0D), a.SubIfIdx())
	assert.Equal(t, []byte{4, 3, 2, 1, 0x0D, 0x0C, 0x0B, 0x0A}, a.data[:8])
	assert.Equal(t, make([]byte, 56), a.data[8:])
	assert.Zero(t, a.bits)
}
