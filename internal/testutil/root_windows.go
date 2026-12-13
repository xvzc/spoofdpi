package testutil

import "golang.org/x/sys/windows"

// notRootSkipReason is why RequireRoot skips a test that does not run
// elevated.
const notRootSkipReason = "needs Administrator: run go test -run RequireRoot " +
	"from an elevated shell"

// isRoot reports whether the test runs elevated, as an Administrator: the
// token of the process is elevated. os.Geteuid is always -1 on Windows.
func isRoot() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}
