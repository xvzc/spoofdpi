//go:build !darwin && !freebsd && !linux && !(windows && amd64)

package inject

import (
	"fmt"
	"runtime"

	"github.com/xvzc/spoofdpi/internal/netutil"
)

// errUnsupported is the error of every Open here. A variable, unlike an
// error built in openSender, does not let static analysis conclude that the
// callers' error checks, written for every system, always hold.
var errUnsupported = fmt.Errorf("open sender: not supported on %s", runtime.GOOS)

// openSender fails where spoofdpi cannot send raw IP packets.
func openSender(_ netutil.Family, _ Options) (Sender, error) {
	return nil, errUnsupported
}
