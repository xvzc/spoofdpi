//go:build !darwin && !freebsd && !linux

package route

import (
	"errors"

	"github.com/xvzc/spoofdpi/internal/netutil"
)

// Entry is a route of a kernel routing table, which this system cannot
// read or change.
type Entry struct{}

func addEntry(Entry) error {
	return errors.ErrUnsupported
}

func deleteEntry(Entry) error {
	return errors.ErrUnsupported
}

func listEntries(netutil.Family, int) ([]Entry, error) {
	return nil, errors.ErrUnsupported
}
