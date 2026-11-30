//go:build !darwin && !freebsd && !linux

package netif

import "runtime"

// Link reports every link as other where the OS cannot be asked.
func Link(index int) (LinkInfo, error) {
	return LinkInfo{
		Index:  index,
		Kind:   LinkOther,
		Detail: "link kinds are not supported on " + runtime.GOOS,
	}, nil
}
