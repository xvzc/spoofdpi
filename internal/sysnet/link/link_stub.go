//go:build !darwin && !freebsd && !linux

package link

import "runtime"

// Lookup reports every link as other where the OS cannot be asked.
func Lookup(index int) (Info, error) {
	return Info{
		Index:  index,
		Kind:   Other,
		Detail: "link kinds are not supported on " + runtime.GOOS,
	}, nil
}
