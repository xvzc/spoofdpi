//go:build darwin

package tun

import "golang.zx2c4.com/wireguard/tun"

func createTunDevice() (tun.Device, error) {
	return tun.CreateTUN("utun", 1500)
}
