//go:build !windows

package testutil

import "os"

// notRootSkipReason is why RequireRoot skips a test that does not run as
// root.
const notRootSkipReason = "needs root: run with go test -exec sudo -run RequireRoot"

// isRoot reports whether the test runs as root.
func isRoot() bool {
	return os.Geteuid() == 0
}
