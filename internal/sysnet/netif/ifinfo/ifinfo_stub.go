//go:build !darwin && !freebsd && !linux

package ifinfo

import "runtime"

// lookup reports every link as other where the OS cannot be asked.
func lookup(index int) (Interface, error) {
	return Interface{
		Index:  index,
		Kind:   Other,
		Detail: "link kinds are not supported on " + runtime.GOOS,
	}, nil
}
