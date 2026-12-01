//go:build darwin || linux || freebsd

package tun

import "golang.zx2c4.com/wireguard/tun"

func createTunDevice(name string) (tun.Device, error) {
	return tun.CreateTUN(name, 1500)
}
