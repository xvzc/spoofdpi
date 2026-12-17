package ifinfo

import (
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestLookup_Loopback asks the real kernel over netlink, which needs no
// privileges.
func TestLookup_Loopback(t *testing.T) {
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Skip("no lo interface")
	}

	link, err := Lookup(lo.Index)
	require.NoError(t, err)
	assert.Equal(t, Interface{
		Index: lo.Index, Name: "lo", Kind: Loopback, Detail: "ARPHRD_LOOPBACK",
	}, link)

	_, err = Lookup(1 << 30)
	assert.Error(t, err)
}
