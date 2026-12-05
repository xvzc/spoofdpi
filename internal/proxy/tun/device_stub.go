//go:build !darwin && !linux && !freebsd

package tun

import "golang.zx2c4.com/wireguard/tun"

func createTunDevice(string) (tun.Device, error) {
	return nil, nil
}
