// Package testutil holds helpers shared by tests.
package testutil

import "testing"

// RequireRoot skips t unless the test runs as root, or on Windows as an
// elevated Administrator. A test that calls it ends its name in
// RequireRoot, so that the root tests run on their own with:
//
//	go test -exec sudo -tags network -count=1 -run RequireRoot ./internal/...
//
// On Windows, run the same command without -exec sudo from an elevated
// shell.
func RequireRoot(t testing.TB) {
	t.Helper()
	if !isRoot() {
		t.Skip(notRootSkipReason)
	}
}
