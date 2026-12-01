//go:build freebsd

package tun

import "golang.zx2c4.com/wireguard/tun"

// tunIfName is the name of the TUN interface on FreeBSD. It must match the
// name that netconfig finds a crashed run by.
const tunIfName = "tun-spoofdpi"

func createTunDevice() (tun.Device, error) {
	return tun.CreateTUN(tunIfName, 1500)
}
