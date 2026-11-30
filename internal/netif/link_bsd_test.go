//go:build darwin || freebsd

package netif

import (
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"
)

func TestBSDLinkInfo(t *testing.T) {
	en0 := bsdLinkInfo(4, "en0", unix.IFF_UP|unix.IFF_BROADCAST, syscall.IFT_ETHER)
	assert.Equal(t, LinkInfo{
		Index: 4, Name: "en0", Kind: LinkPhysical, Detail: "IFT_ETHER",
	}, en0)

	ppp := bsdLinkInfo(9, "ppp0", unix.IFF_UP|unix.IFF_POINTOPOINT, syscall.IFT_PPP)
	assert.Equal(t, LinkInfo{
		Index: 9, Name: "ppp0", Kind: LinkOther, Detail: "IFT_PPP p2p",
	}, ppp)

	lo := bsdLinkInfo(1, "lo0", unix.IFF_UP|unix.IFF_LOOPBACK, syscall.IFT_ETHER)
	assert.Equal(t, LinkLoopback, lo.Kind, "the loopback flag wins over the type")

	unknown := bsdLinkInfo(30, "x0", unix.IFF_UP, 0xee)
	assert.Equal(t, LinkOther, unknown.Kind)
	assert.Equal(t, "IFT_0xee", unknown.Detail)

	noType := bsdLinkInfo(31, "x1", unix.IFF_UP, -1)
	assert.Equal(t, LinkOther, noType.Kind)
	assert.Equal(t, "IFT_?", noType.Detail)
}
