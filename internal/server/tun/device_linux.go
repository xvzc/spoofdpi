//go:build linux

package tun

import "golang.zx2c4.com/wireguard/tun"

// linuxTUNName is the name of the TUN interface on Linux. It must match the
// name that netconfig finds a crashed run by.
const linuxTUNName = "tun-spoofdpi"

func createTunDevice() (tun.Device, error) {
	return tun.CreateTUN(linuxTUNName, 1500)
}
